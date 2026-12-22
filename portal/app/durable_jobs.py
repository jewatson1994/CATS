"""Database-backed work for HQ workers, using the scan coordinator's lease pattern.

Only trusted HQ processes use these helpers. No broker, browser credentials or
external command execution is required by the portal. Handler effects must be
idempotent and check the current lease before publishing results.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import logging
import os
import signal
import threading
import time
import uuid

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, JSON, String, Text, func, select, update, text, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Mapped, aliased, mapped_column

from .database import Base, SessionLocal
from .imported_services import is_imported_service
from .diagnostics import build_diagnostic, record_diagnostic, enqueue_diagnostic, sanitize, correlation


def now():
    return datetime.now(timezone.utc)


def aware(value):
    return value.replace(tzinfo=timezone.utc) if value and value.tzinfo is None else value


def setting(name, default):
    return max(1, int(os.getenv(name, str(default))))


class DurableJob(Base):
    __tablename__ = "durable_jobs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    kind: Mapped[str] = mapped_column(String(48), index=True)
    service_id: Mapped[int | None] = mapped_column(ForeignKey("services.id"), index=True)
    requested_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), index=True)
    source_execution_id: Mapped[int | None] = mapped_column(ForeignKey("executions.id"))
    version: Mapped[str] = mapped_column(String(255), default="")
    dedupe_key: Mapped[str | None] = mapped_column(String(255), unique=True)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    result: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(24), default="queued", index=True)
    stage: Mapped[str] = mapped_column(String(160), default="Queued")
    progress: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)
    correlation_id: Mapped[str] = mapped_column(String(32), default=lambda: uuid.uuid4().hex)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3)
    worker_id: Mapped[str | None] = mapped_column(String(128))
    lease_token: Mapped[str | None] = mapped_column(String(32))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)


class JobError(Exception):
    """Handler-authored safe diagnostic, never raw external exception text."""


class JobDeferred(Exception):
    """A prerequisite is busy. Return the lease without spending a failure attempt."""


class LeaseLost(Exception):
    pass


class JobCancelled(Exception):
    pass


SERVICE_MUTATION_KINDS = frozenset({
    "cyber_release_publish", "remediation_plan", "remediation_execute", "remediation_validate",
    "remediation_deliver", "proposal_assessment", "oci_reassessment", "patch_campaign_item",
    "artifact_recommendations", "risk_assessment", "native_vex",
})


def imported_mutation(db, kind, service_id, payload=None):
    if kind not in SERVICE_MUTATION_KINDS:
        return False
    payload = payload if isinstance(payload, dict) else {}
    targets = {service_id, payload.get("service_id")}
    # Old dispatchers and malformed rows may omit the queue's service_id.
    # Check the records the handler actually consumes as well as queue scope.
    references = []
    if kind in {"cyber_release_publish", "oci_reassessment"}:
        from .cyber_approvals import CyberApproval
        references.append((CyberApproval, "approval_id"))
    elif kind.startswith("remediation_"):
        from .models import Execution, RemediationExecution
        references.extend(((RemediationExecution, "record_id"), (Execution, "source_execution_id")))
    elif kind == "proposal_assessment":
        from .release_revisions import ReleaseAmendmentProposal
        references.append((ReleaseAmendmentProposal, "proposal_id"))
    elif kind == "patch_campaign_item":
        from .patch_campaigns import PatchCampaign
        from .models import ServiceImage
        references.extend(((PatchCampaign, "campaign_id"), (ServiceImage, "image_id")))
    elif kind == "artifact_recommendations":
        from .models import DeploymentValidationRun
        references.append((DeploymentValidationRun, "validation_run_id"))
    for model, key in references:
        if payload.get(key) is not None:
            targets.add(db.scalar(select(model.service_id).where(model.id == payload[key])))
    return any(is_imported_service(db, identity) for identity in targets if identity is not None)


def submit(db, *, kind, payload, service_id=None, requested_by_id=None,
           source_execution_id=None, version="", dedupe_key=None, max_attempts=3, commit=True):
    if imported_mutation(db, kind, service_id, payload):
        from fastapi import HTTPException
        raise HTTPException(409, "Imported service evidence is managed by its OCI publisher")
    if dedupe_key:
        existing = db.scalar(select(DurableJob).where(DurableJob.dedupe_key == dedupe_key))
        if existing:
            return existing
    # Serialize queue admission on PostgreSQL; the same database stores scans.
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(73488294)"))
        # Another transaction may have admitted this key while we waited.
        # Recheck before capacity and insertion, including commit=False callers
        # whose surrounding approval transaction must not be rolled back.
        if dedupe_key:
            existing = db.scalar(select(DurableJob).where(DurableJob.dedupe_key == dedupe_key))
            if existing:
                return existing
    if kind in {"discovery", "topic_intake_process", "remediation_execute", "remediation_deliver", "export", "patch_campaign_item"}:
        from .storage_policy import guard_admission
        guard_admission(db)
    count = db.scalar(select(func.count()).select_from(DurableJob).where(
        DurableJob.status.in_(("queued", "running"))))
    if count >= setting("CATS_JOB_QUEUE_CAPACITY", 200):
        from fastapi import HTTPException
        raise HTTPException(429, "Background work queue is full; retry later")
    row = DurableJob(id=uuid.uuid4().hex, kind=kind, payload=payload,
        correlation_id=correlation.get() or uuid.uuid4().hex,
        service_id=service_id, requested_by_id=requested_by_id,
        source_execution_id=source_execution_id, version=version,
        dedupe_key=dedupe_key, max_attempts=max(1, min(5, max_attempts)))
    db.add(row)
    if not commit:
        # Keep job admission atomic with the caller's decision and job binding.
        db.flush()
        return row
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = db.scalar(select(DurableJob).where(DurableJob.dedupe_key == dedupe_key)) if dedupe_key else None
        if existing is None:
            raise
        return existing
    return row


def recover(db, kinds, *, commit=True):
    """Expired owners are fenced; attempts are bounded even after process death."""
    diagnostics = []
    rows = db.scalars(select(DurableJob).where(DurableJob.kind.in_(kinds),
        DurableJob.status == "running", or_(DurableJob.lease_until < now(), DurableJob.lease_until.is_(None)))
        .with_for_update(skip_locked=True)).all()
    for row in rows:
        terminal = row.cancel_requested or row.attempts >= row.max_attempts
        diagnostic = job_diagnostic(row, TimeoutError("Worker lease expired before completion"),
            code="worker_lease_expired", retryable=not terminal)
        row.result = {**(row.result or {}), "diagnostic": diagnostic}
        row.status = "cancelled" if row.cancel_requested else "failed" if terminal else "queued"
        diagnostic["status"] = row.status
        diagnostics.append(diagnostic)
        row.stage = "Worker lease expired" if terminal else "Waiting to retry after worker loss"
        row.error = "Worker stopped before completing this job. Review the result before retrying." if terminal else None
        row.completed_at = now() if terminal else None
        row.available_at = now() + timedelta(seconds=min(300, 5 * 2 ** row.attempts))
        row.lease_token, row.lease_until = None, None
    if commit:
        db.commit()
    else:
        db.flush()
    return diagnostics


def job_diagnostic(row, error, **kwargs):
    family = row.kind.split("_", 1)[0]
    command = getattr(error, "cmd", None)
    tool = getattr(error, "tool", None)
    if tool is None and isinstance(command, (list, tuple)) and command:
        tool = os.path.basename(str(command[0]))
    return build_diagnostic(error, component=family, operation=row.kind,
        correlation_id=row.correlation_id, resource={"job_id": row.id, "jobs_view_id": row.id, "service_id": row.service_id},
        context={"stage": row.stage, "last_successful_stage": (row.result or {}).get("last_successful_stage"),
                 "worker_id": row.worker_id, "attempts": row.attempts, "max_attempts": row.max_attempts,
                 "heartbeat_at": row.heartbeat_at.isoformat() if row.heartbeat_at else None,
                 "tool": tool, "exit_code": getattr(error, "exit_code", getattr(error, "returncode", None)),
                 "timeout_seconds": getattr(error, "timeout_seconds", getattr(error, "timeout", None)) or
                                    int(os.getenv("CATS_JOB_MAX_RUNTIME_SECONDS", "0")) or None}, **kwargs)


def _available_topic_origin():
    """A running poll reserves the origin of its persisted source, including legacy jobs."""
    from .topic_intake_models import GitLabTopicSource

    active = aliased(DurableJob)
    candidate_origin = (select(GitLabTopicSource.origin)
        .where(GitLabTopicSource.id == DurableJob.payload["source_id"].as_integer())
        .correlate(DurableJob).scalar_subquery())
    occupied = (select(active.id)
        .join(GitLabTopicSource, GitLabTopicSource.id == active.payload["source_id"].as_integer())
        .where(active.kind == "gitlab_topic_poll", active.status == "running",
               GitLabTopicSource.origin == candidate_origin).exists())
    return or_(DurableJob.kind != "gitlab_topic_poll", ~occupied)


def claim(kinds, worker_id, session_factory=SessionLocal):
    topic_claim = "gitlab_topic_poll" in kinds
    with session_factory() as db:
        if topic_claim:
            # Serialize only the claim decision. The running job row holds the
            # origin reservation through HTTP work; no transaction stays open.
            if db.get_bind().dialect.name == "postgresql":
                db.execute(text("SELECT pg_advisory_xact_lock(73488369)"))
            else:
                from .replica_models import reserve_sqlite_writer
                reserve_sqlite_writer(db)
        diagnostics = recover(db, kinds, commit=not topic_claim)
        candidates = select(DurableJob).where(DurableJob.kind.in_(kinds),
            DurableJob.status == "queued", DurableJob.available_at <= now(),
            DurableJob.cancel_requested.is_(False))
        if topic_claim:
            candidates = candidates.where(_available_topic_origin())
        row = db.scalar(candidates.order_by(DurableJob.created_at).with_for_update(skip_locked=True).limit(1))
        result = None
        if row is not None and imported_mutation(db, row.kind, row.service_id, row.payload):
            row.status, row.completed_at = "cancelled", now()
            row.stage = row.error = "Imported service evidence is managed by its OCI publisher"
            db.commit()
        elif row is not None:
            token = uuid.uuid4().hex
            changed = db.execute(update(DurableJob).where(DurableJob.id == row.id,
                DurableJob.status == "queued").values(status="running", stage="Starting",
                lease_token=token, worker_id=worker_id, heartbeat_at=now(),
                lease_until=now() + timedelta(seconds=setting("CATS_JOB_LEASE_SECONDS", 120)),
                started_at=row.started_at or now(), attempts=DurableJob.attempts + 1))
            db.commit()
            if changed.rowcount:
                db.refresh(row)
                db.expunge(row)
                result = row
        elif topic_claim:
            db.commit()  # Persist expiry recovery even if no job is ready.
    for diagnostic in diagnostics:
        if session_factory is SessionLocal:
            enqueue_diagnostic(diagnostic)
        else:
            record_diagnostic(diagnostic, session_factory=session_factory)
    return result


class JobContext:
    def __init__(self, job, session_factory=None):
        self.record_factory = session_factory
        self.job, self.session_factory = job, session_factory or SessionLocal
        self.lost = threading.Event()

    def _owned(self, db):
        row = db.scalar(select(DurableJob).where(DurableJob.id == self.job.id).with_for_update())
        if (self.lost.is_set() or not row or row.status != "running" or
                row.lease_token != self.job.lease_token or not row.lease_until or aware(row.lease_until) <= now()):
            raise LeaseLost()
        return row

    def check(self):
        with self.session_factory() as db:
            if self._owned(db).cancel_requested:
                raise JobCancelled()

    def stage(self, stage, progress=None):
        with self.session_factory() as db:
            row = self._owned(db)
            if row.cancel_requested:
                raise JobCancelled()
            previous = row.stage
            row.stage = sanitize(stage)[:160]
            if previous != row.stage:
                row.result = {**(row.result or {}), "last_successful_stage": previous,
                    "stage_history": [*(row.result or {}).get("stage_history", [])[-19:],
                        {"stage": row.stage, "at": now().isoformat()}]}
            if progress is not None:
                row.progress = max(0, min(99, int(progress)))
            db.commit()

    def checkpoint(self, result):
        with self.session_factory() as db:
            row = self._owned(db)
            if row.cancel_requested:
                raise JobCancelled()
            row.result = {**row.result, **result}
            db.commit()
            self.job.result = dict(row.result)

    def heartbeat(self):
        with self.session_factory() as db:
            row = self._owned(db)
            row.heartbeat_at = now()
            row.lease_until = now() + timedelta(seconds=setting("CATS_JOB_LEASE_SECONDS", 120))
            db.commit()

    def defer(self, stage):
        with self.session_factory() as db:
            row = self._owned(db)
            if row.cancel_requested:
                raise JobCancelled()
            row.status, row.stage = "queued", sanitize(stage)[:160]
            row.attempts = max(0, row.attempts - 1)
            row.available_at = now() + timedelta(minutes=1)
            row.error = None
            row.lease_token, row.lease_until = None, None
            db.commit()

    def finish(self, result=None, error=None, cancelled=False, retry=False, diagnostic=None):
        with self.session_factory() as db:
            row = self._owned(db)
            cancelled = cancelled or row.cancel_requested
            retry = retry and not cancelled and row.attempts < row.max_attempts
            status = "cancelled" if cancelled else "queued" if retry else "failed" if error else "completed"
            if error and diagnostic is None:
                diagnostic = job_diagnostic(row, error, retryable=retry)
            if diagnostic:
                diagnostic = {**diagnostic, "status": status, "retryable": retry}
                row.result = {**(row.result or {}), "diagnostic": diagnostic}
            row.stage = "Waiting to retry" if retry else status.capitalize()
            row.error = error
            if result is not None:
                row.result = {**row.result, **result}
            if status == "completed" and row.kind == "patch_campaign_item":
                from .patch_campaigns import complete_inventory
                # Inventory and completion commit together under the job lock.
                row.result = {**row.result, **complete_inventory(db, row)}
            row.status = status
            row.progress = 100 if row.status == "completed" else row.progress
            row.completed_at = None if retry else now()
            row.available_at = now() + timedelta(seconds=min(300, 5 * 2 ** row.attempts))
            row.lease_token, row.lease_until = None, None
            db.commit()
        if diagnostic:
            if self.record_factory is None:
                enqueue_diagnostic(diagnostic)
            else:
                record_diagnostic(diagnostic, session_factory=self.record_factory)


def execute(job, handler, session_factory=None):
    ctx = JobContext(job, session_factory)
    session_factory = session_factory or SessionLocal
    done = threading.Event()
    runtime_limit = max(0, int(os.getenv("CATS_JOB_MAX_RUNTIME_SECONDS", "0")))
    deadline = time.monotonic() + runtime_limit if runtime_limit else None
    def renew():
        while not done.wait(max(1, min(setting("CATS_JOB_LEASE_SECONDS", 120) // 3,
                                      runtime_limit or 120))):
            try:
                if deadline is not None and time.monotonic() >= deadline:
                    with session_factory() as db:
                        row = ctx._owned(db)
                        diagnostic = job_diagnostic(row, TimeoutError("Worker operation timed out"),
                            code="worker_timeout", retryable=False)
                    ctx.finish(error=diagnostic["summary"], diagnostic=diagnostic)
                    ctx.lost.set()
                    return
                ctx.heartbeat()
            except Exception:
                ctx.lost.set()
                return
    thread = threading.Thread(target=renew, daemon=True)
    thread.start()
    correlation_token = correlation.set(job.correlation_id)
    try:
        ctx.check()
        with session_factory() as db:
            if imported_mutation(db, job.kind, job.service_id, job.payload):
                raise JobError("Imported service evidence is managed by its OCI publisher")
        try:
            result = handler(ctx, job.payload)
        except JobDeferred as exc:
            ctx.defer(str(exc))
            return
        ctx.finish(result or {})
    except LeaseLost:
        pass
    except JobCancelled:
        try:
            ctx.finish(cancelled=True)
        except LeaseLost:
            pass
    except Exception as exc:
        safe = str(exc) if isinstance(exc, JobError) else "Operation failed; inspect worker configuration and retry."
        logging.getLogger(__name__).error("job_failure kind=%s correlation_id=%s exception_type=%s",
            job.kind, job.correlation_id, type(exc).__name__)
        try:
            with session_factory() as db:
                row = ctx._owned(db)
                diagnostic = job_diagnostic(row, exc, summary=sanitize(safe) if isinstance(exc, JobError) else None,
                    retryable=not isinstance(exc, JobError))
            ctx.finish(error=f"{sanitize(safe)} Reference: {job.correlation_id}",
                diagnostic=diagnostic, retry=not isinstance(exc, JobError))
        except LeaseLost:
            pass
    finally:
        correlation.reset(correlation_token)
        done.set()
        thread.join(timeout=2)


def run_worker(kinds, handler, *, maintenance=None, max_workers=1, maintenance_interval=60, stop_event=None):
    """Claim only available execution slots; active jobs keep their own leases."""
    if isinstance(max_workers, bool) or not isinstance(max_workers, int) or not 1 <= max_workers <= 32:
        raise ValueError("max_workers must be an integer from 1 to 32")
    stop = stop_event
    if stop is None:
        stop = threading.Event()
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: stop.set())
    worker_id = os.getenv("HOSTNAME", "worker") + "-" + uuid.uuid4().hex[:8]
    last_maintenance = float("-inf")
    # The single-worker path retains its main-thread database routing. Other
    # worker services keep that default and their existing connection budgets.
    with ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="cats-job") as pool:
        active = set()
        while not stop.is_set():
            try:
                completed = {future for future in active if future.done()}
                active -= completed
                for future in completed:
                    try:
                        future.result()
                    except Exception as exc:
                        logging.getLogger(__name__).error("worker_job_failure exception_type=%s", type(exc).__name__)
                        enqueue_diagnostic(build_diagnostic(exc, component="worker", operation="job_dispatch",
                            context={"worker_id": worker_id, "kinds": list(kinds)}))
                if maintenance and time.monotonic() - last_maintenance >= maintenance_interval:
                    # Failed reconciliation must neither busy-loop nor prevent
                    # already queued work from running until the next interval.
                    last_maintenance = time.monotonic()
                    try:
                        maintenance()
                    except Exception as exc:
                        logging.getLogger(__name__).error("worker_maintenance_failure exception_type=%s", type(exc).__name__)
                        enqueue_diagnostic(build_diagnostic(exc, component="worker", operation="maintenance",
                            context={"worker_id": worker_id, "kinds": list(kinds)}))
                if len(active) < max_workers and not stop.is_set():
                    job = claim(kinds, worker_id)
                    if job:
                        if max_workers == 1:
                            execute(job, handler)
                        else:
                            active.add(pool.submit(execute, job, handler))
                        continue
                stop.wait(2)
            except Exception as exc:
                logging.getLogger(__name__).error("worker_loop_failure exception_type=%s", type(exc).__name__)
                enqueue_diagnostic(build_diagnostic(exc, component="worker", operation="claim",
                    context={"worker_id": worker_id, "kinds": list(kinds)}))
                stop.wait(5)
        # Executor shutdown waits for active handlers; their heartbeat threads
        # remain alive while they finish. No queued job is claimed on shutdown.
