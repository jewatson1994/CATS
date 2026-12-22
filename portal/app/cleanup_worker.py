"""Run with python -m app.cleanup_worker. Uses the portal schema, never imports its server."""
import logging
import os
import time
from datetime import timedelta

from sqlalchemy import delete, inspect, select

from .database import SessionLocal
from .delivery_execution import delivery_lock
from .durable_jobs import aware
from .models import utcnow
from .storage_archive import ArchiveError, describe
from .storage_cleanup import restore, sweep, safe_root
from .storage_policy import Policy, StorageRun, StorageState, disks, get_state, roots

log = logging.getLogger("cats.storage")


def tick(db):
    now = utcnow()
    state = get_state(db, lock=True)
    policy = Policy.model_validate(state.policy)
    state.heartbeat = now
    state.disks = disks()
    state.destinations = {backend: describe(dict(backend=backend, prefix=policy.prefix))
                          for backend in ("mounted", "s3")}
    peak = max((disk["percent"] for disk in state.disks), default=0)
    minutes = 1 if peak >= policy.emergency else min(policy.interval, 5) if peak >= policy.accelerate else policy.interval
    last = aware(state.last_run)
    state.next_run = last + timedelta(minutes=minutes) if last else (aware(state.next_run) or now)
    # The process lock is held during each run. A running row here was interrupted.
    for stale in db.scalars(select(StorageRun).where(StorageRun.status == "running")):
        stale.status = "failed"
        stale.finished_at = now
        stale.summary = {"errors": ["Cleanup was interrupted. Preview storage before retrying."]}
    row = db.scalar(select(StorageRun).where(StorageRun.status == "queued")
                    .order_by(StorageRun.created_at).limit(1).with_for_update())
    if not row and now >= state.next_run:
        row = StorageRun(actor="Schedule", action="cleanup" if last else "preview")
        db.add(row)
    if policy.rules["history"].action == "delete":
        db.execute(delete(StorageRun).where(StorageRun.finished_at < now - timedelta(days=policy.rules["history"].days)))
    if not row:
        db.commit()
        return
    row.status = "running"
    db.commit()
    identity = row.id
    try:
        if row.action == "restore":
            restore(db, row.archive_id)
            report = {"restored": 1}
        else:
            report = sweep(db, preview=row.action == "preview")
        status = "partial" if report.get("failed") else "completed"
    except Exception as error:
        db.rollback()
        status = "failed"
        report = {"errors": [str(error) if isinstance(error, ArchiveError) else
                              f"{type(error).__name__}. Check the worker, storage paths and job state."]}
        log.error("Storage run %s failed (%s)", identity, type(error).__name__)
    db.expire_all()
    state = db.get(StorageState, 1, with_for_update=True)
    row = db.get(StorageRun, identity)
    row.status, row.finished_at = status, utcnow()
    if "categories" in report:
        state.inventory = {**report, "checked_at": row.finished_at.isoformat(), "action": row.action}
    row.summary = {k: v for k, v in report.items() if k not in ("categories", "largest")}
    state.heartbeat = row.finished_at
    state.disks = disks()
    if row.action == "cleanup" or row.actor == "Schedule":
        # A failed first inventory must never enable automatic deletion.
        # Keep the retry on the normal interval, including under disk pressure.
        if last or status == "completed":
            state.last_run = row.finished_at
        state.next_run = row.finished_at + timedelta(minutes=minutes)
    db.commit()


def once():
    if os.getenv("CATS_MODE") == "replica":
        return
    with SessionLocal() as db:
        required = {"storage_state", "scan_jobs", "service_images", "executions", "durable_jobs",
                    "patch_executions", "remediation_executions", "storage_runs", "storage_archives"}
        if not required.issubset(inspect(db.connection()).get_table_names()):
            log.info("Waiting for initial portal schema")
            return
        db.commit()
        root = safe_root(roots()["scan"])
        with delivery_lock(root, 1) as acquired:
            if acquired:
                tick(db)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    while True:
        try:
            once()
        except Exception as error:
            log.error("Cleanup worker unavailable (%s)", type(error).__name__)
        time.sleep(10)
