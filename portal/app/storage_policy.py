"""Shared retention policy, administration records and disk admission guard."""
import os
import shutil
import tempfile
import uuid
from datetime import datetime
from pathlib import Path
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import BigInteger, DateTime, Integer, JSON, String, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base
from .models import utcnow


DAYS = dict(public=3, failed=1, temporary=1, downloads=1, service=30, patch=7,
            remediation=14, discovery=7, history=90, archives=365)
ROOTS = {
    "scan": ("CATS_PUBLIC_JOB_ROOT", Path(tempfile.gettempdir()) / "cats-public-jobs"),
    "patch": ("CATS_PATCH_JOB_ROOT", Path(tempfile.gettempdir()) / "cats-patch-jobs"),
    "remediation": ("CATS_REMEDIATION_JOB_ROOT", Path(tempfile.gettempdir()) / "cats-remediation-jobs"),
    "export": ("CATS_EXPORT_JOB_ROOT", "/data/export-jobs"),
    "discovery": ("CATS_DISCOVERY_RENDER_CACHE_DIR", Path(tempfile.gettempdir()) / "cats-discovery-render-cache"),
}


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["delete", "archive", "retain"] = "delete"
    days: int = Field(ge=1, le=3650)


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    rules: dict[str, Rule] = Field(default_factory=lambda: {key: Rule(days=value) for key, value in DAYS.items()})
    interval: int = Field(60, ge=5, le=1440)
    warn: int = 75
    accelerate: int = 85
    pause: int = 90
    emergency: int = 95
    backend: Literal["mounted", "s3"] = "mounted"
    prefix: str = Field("cats", max_length=160, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}(/[a-zA-Z0-9][a-zA-Z0-9_-]{0,127})*$")

    @model_validator(mode="after")
    def validate_controls(self):
        if self.rules.keys() != DAYS.keys() or self.rules["archives"].action == "archive":
            raise ValueError("Each storage category needs one valid rule")
        if not 0 < self.warn < self.accelerate < self.pause < self.emergency <= 100:
            raise ValueError("Storage thresholds must increase from warning to emergency")
        return self

    def archive_config(self):
        return {"backend": self.backend, "prefix": self.prefix}


class StorageState(Base):
    __tablename__ = "storage_state"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    policy: Mapped[dict] = mapped_column(JSON, default=dict)
    revision: Mapped[int] = mapped_column(default=1)
    heartbeat: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_run: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_run: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    disks: Mapped[list] = mapped_column(JSON, default=list)
    destinations: Mapped[dict] = mapped_column(JSON, default=dict)
    inventory: Mapped[dict] = mapped_column(JSON, default=dict)


class StorageRun(Base):
    __tablename__ = "storage_runs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=lambda: uuid.uuid4().hex)
    action: Mapped[str] = mapped_column(String(16))
    archive_id: Mapped[str | None] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    actor: Mapped[str] = mapped_column(String(160))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    summary: Mapped[dict] = mapped_column(JSON, default=dict)


class StorageArchive(Base):
    __tablename__ = "storage_archives"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    category: Mapped[str] = mapped_column(String(32))
    source: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(180), index=True)
    config: Mapped[dict] = mapped_column(JSON)
    digest: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    restored_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    removed: Mapped[bool] = mapped_column(default=False)

    @property
    def key(self):
        return f"{self.category}/{self.id}"


def enabled():
    return os.getenv("CATS_STORAGE_WORKER_ENABLED", "").lower() in ("1", "true", "yes")


def roots():
    return {key: Path(os.getenv(var) or default).absolute() for key, (var, default) in ROOTS.items()}


def get_state(db, lock=False):
    state = db.get(StorageState, 1, with_for_update=lock)
    if state is None:
        # Preserve the configured scan window on existing installations.
        policy = Policy()
        if value := os.getenv("CATS_SCAN_RETENTION_DAYS"):
            policy.rules["public"] = Rule(days=int(value))
        state = StorageState(id=1, policy=policy.model_dump())
        try:
            with db.begin_nested():
                db.add(state)
                db.flush()
        except IntegrityError:
            # Portal and scheduler may initialize the policy simultaneously.
            state = db.get(StorageState, 1, with_for_update=lock)
            if state is None:
                raise
    return state


def disks():
    result = {}
    for key, root in roots().items():
        if root.is_dir():
            usage = shutil.disk_usage(root)
            row = result.setdefault(root.stat().st_dev, dict(volumes=[], total=usage.total, free=usage.free,
                percent=round(100 * (1 - usage.free / usage.total), 1) if usage.total else 100))
            row["volumes"].append(key)
    return list(result.values())


def guard_admission(db):
    if not enabled():
        return
    state = db.get(StorageState, 1)
    pause = Policy.model_validate(state.policy if state else {}).pause
    if any(disk["percent"] >= pause for disk in disks()):
        raise HTTPException(507, "Job storage is nearly full. New large jobs are paused. Check Settings → Storage.")


def _iso(stamp):
    from .durable_jobs import aware
    return aware(stamp).isoformat() if stamp else None


def snapshot(db, offset=0):
    state = get_state(db)
    rows = db.scalars(select(StorageRun).order_by(StorageRun.created_at.desc()).limit(20))
    archives = list(db.scalars(select(StorageArchive).order_by(StorageArchive.created_at.desc(), StorageArchive.id)
                               .offset(offset).limit(26)))
    return dict(enabled=enabled(), policy=state.policy, revision=state.revision, heartbeat=_iso(state.heartbeat),
                last_run=_iso(state.last_run), next_run=_iso(state.next_run), disks=state.disks,
                destinations=state.destinations, inventory=state.inventory, more=len(archives) > 25,
                archives=[dict(id=a.id, category=a.category, name=a.name, size=int(a.size), backend=a.config["backend"],
                               created_at=_iso(a.created_at), removed=a.removed, restored_at=_iso(a.restored_at))
                          for a in archives[:25]],
                runs=[dict(id=r.id, action=r.action, status=r.status, actor=r.actor, created_at=_iso(r.created_at),
                           finished_at=_iso(r.finished_at), summary=r.summary) for r in rows])
