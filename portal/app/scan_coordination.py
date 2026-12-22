"""Durable scan coordination. Scanner workers never import this module."""
import hashlib
import os
import secrets
import re
import json
from datetime import datetime, timedelta, timezone
from collections.abc import MutableMapping

from fastapi import HTTPException
from sqlalchemy import Boolean, DateTime, Integer, JSON, String, Text, select, update, func, text, inspect, delete, or_
from sqlalchemy.orm import Mapped, mapped_column
from .database import Base, SessionLocal
from .schema_migrations import create_index_if_missing
from .imported_services import imported_service_predicate
from .diagnostics import build_diagnostic, record_diagnostic, enqueue_diagnostic, correlation

_DEFAULT_SESSION_FACTORY = SessionLocal


def publish_diagnostic(diagnostic):
    if SessionLocal is _DEFAULT_SESSION_FACTORY:
        enqueue_diagnostic(diagnostic)
    else:
        record_diagnostic(diagnostic, session_factory=SessionLocal)


def now():
    return datetime.now(timezone.utc)


def setting(name, default):
    return max(1, int(os.getenv(name, str(default))))


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    status: Mapped[str] = mapped_column(String(24), index=True)
    payload: Mapped[dict] = mapped_column(JSON)
    service_key: Mapped[str] = mapped_column(String(120), default="")
    service_version: Mapped[str] = mapped_column(String(120), default="")
    input_digest: Mapped[str] = mapped_column(String(64), default="")
    attempt_id: Mapped[str | None] = mapped_column(String(32))
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    definition_pending: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"), index=True)
    anonymous: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"), index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)


def lock_scan_workspace(db, job_id):
    """Serialize manual attachment and final cleanup until their transaction ends."""
    if db.get_bind().dialect.name == "sqlite":
        # SQLite ignores SELECT FOR UPDATE. Reserve its writer before reading
        # evidence or deciding that there are no new execution references.
        db.execute(update(ScanJob).where(ScanJob.id == job_id).values(status=ScanJob.status)
                   .execution_options(synchronize_session=False))
    return db.get(ScanJob, job_id, with_for_update=True, populate_existing=True)


class ScanAttempt(Base):
    __tablename__ = "scan_attempts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(32), index=True)
    worker_id: Mapped[str] = mapped_column(String(120))
    token_hash: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(24))
    manifest_digest: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


TERMINAL = {"complete", "incomplete", "error", "cancelled"}


def scan_diagnostic(job, error, *, code=None, retryable=False, worker_id=None):
    return build_diagnostic(error, component="scanner", operation="scan",
        correlation_id=job.payload.get("correlation_id") or job.id, status=job.status, code=code, retryable=retryable,
        resource={"job_id": job.id, "service_key": job.service_key},
        context={"stage": job.payload.get("phase"), "last_successful_stage": job.payload.get("last_successful_stage"),
            "worker_id": worker_id or job.payload.get("worker_id"), "attempts": job.attempts,
            "attempt_id": job.attempt_id, "max_attempts": setting("CATS_SCAN_MAX_ATTEMPTS", 3)})


def imported_scan_target(db, service_key):
    """Worker credentials never authorize replacing publisher-managed evidence."""
    if not service_key:
        return False
    from .models import Service
    return db.scalar(select(Service.id).where(Service.service_key == service_key,
        imported_service_predicate(Service.id))) is not None


def local_image_update(job_id):
    from .models import ServiceImage
    return update(ServiceImage).where(ServiceImage.scan_job_id == job_id,
        ~imported_service_predicate(ServiceImage.service_id))


class DistributionScanInProgress(Exception):
    def __init__(self, job_id):
        self.job_id = job_id


def _reserve_distribution(db, key, payload):
    from .discovery_models import DiscoveryDistribution, DiscoveryDistributionScan, service_distributions
    from .models import Service
    context = payload.get("definition_context") or {}
    service_id = select(Service.id).where(Service.service_key == payload.get("ingest_service_id")).scalar_subquery()
    distribution = db.scalar(service_distributions(service_id)
        .where(DiscoveryDistribution.id == context.get("distribution_id"),
               DiscoveryDistribution.selection_digest == context.get("selection_digest")))
    if (not distribution or distribution.scan_context() != context
            or distribution.selection["images"] != payload["image_list"].splitlines()):
        raise HTTPException(409, "Scan input does not match the saved distribution")
    active = db.scalar(select(ScanJob.id).join(DiscoveryDistributionScan,
        DiscoveryDistributionScan.scan_job_id == ScanJob.id).where(
        DiscoveryDistributionScan.distribution_id == distribution.id, ScanJob.status.not_in(TERMINAL)).limit(1))
    if active:
        raise DistributionScanInProgress(active)
    db.add(DiscoveryDistributionScan(distribution_id=distribution.id, scan_job_id=key))


def enqueue_job(db, key, payload):
    """Reserve normal worker capacity and stage a job in the caller's transaction."""
    from .storage_policy import guard_admission
    guard_admission(db)
    payload = {**payload, "correlation_id": payload.get("correlation_id") or correlation.get() or key}
    if imported_scan_target(db, payload.get("ingest_service_id")):
        raise HTTPException(409, "Imported service evidence is managed by its OCI publisher")
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(73488292)"))
    elif payload.get("ingest_scope") == "distribution" and db.get_bind().dialect.name == "sqlite":
        db.execute(text("BEGIN IMMEDIATE"))
    if payload.get("ingest_scope") == "distribution":
        _reserve_distribution(db, key, payload)
    count = db.scalar(select(func.count()).select_from(ScanJob).where(ScanJob.status.not_in(TERMINAL)))
    if count >= setting("CATS_SCAN_QUEUE_CAPACITY", 100):
        raise HTTPException(429, "Scan queue is full")
    anonymous = not (payload.get("owner_user_id") or payload.get("ingest_service_id") or payload.get("definition_context"))
    if anonymous:
        anonymous_count = db.scalar(select(func.count()).select_from(ScanJob).where(ScanJob.status.not_in(TERMINAL), ScanJob.anonymous.is_(True)))
        if anonymous_count >= min(setting("CATS_SCAN_ANONYMOUS_QUEUE_CAPACITY", 10), setting("CATS_SCAN_QUEUE_CAPACITY", 100) - 1):
            raise HTTPException(429, "Anonymous scan queue is full")
    row = ScanJob(id=key, status=payload["status"], payload=dict(payload),
                   anonymous=anonymous, definition_pending=bool(payload.get("definition_context")),
                   service_key=payload.get("ingest_service_id", ""),
                   service_version=payload.get("ingest_service_version", ""),
                   input_digest=payload.get("input_digest", ""), available_at=now())
    db.add(row)
    return row


class DurableJobs(MutableMapping):
    """Compatibility read interface for the existing public job endpoints."""
    def __getitem__(self, key):
        with SessionLocal() as db:
            row = db.get(ScanJob, key)
            if row is None:
                raise KeyError(key)
            return dict(row.payload)

    def __setitem__(self, key, payload):
        with SessionLocal() as db:
            enqueue_job(db, key, payload)
            db.commit()

    def reserve(self, key, payload):
        self[key] = {**payload, "status": "preparing", "phase": "prepare"}

    def __delitem__(self, key):
        raise TypeError("Scan history is retained")

    def __iter__(self):
        with SessionLocal() as db:
            return iter(list(db.scalars(select(ScanJob.id))))

    def __len__(self):
        with SessionLocal() as db:
            return db.scalar(select(func.count()).select_from(ScanJob))

    def update_job(self, key, values):
        diagnostic = None
        with SessionLocal() as db:
            row = db.scalar(select(ScanJob).where(ScanJob.id == key).with_for_update())
            if row:
                if row.status in TERMINAL and values.get("status", row.status) != row.status:
                    return
                if values.get("status") == "cancelled" and row.status in TERMINAL:
                    return
                if values.get("status") in {"error", "incomplete"} and not values.get("diagnostic"):
                    diagnostic = scan_diagnostic(row, values.get("error") or "Scan did not complete",
                        code="scan_incomplete" if values["status"] == "incomplete" else None)
                    diagnostic["status"] = values["status"]
                    values = {**values, "diagnostic": diagnostic}
                row.payload = {**row.payload, **values}
                row.status = row.payload["status"]
                row.input_digest = row.payload.get("input_digest", row.input_digest)
                row.definition_pending = bool(row.payload.get("definition_context")) and not bool(row.payload.get("definition_notified"))
                if row.status in TERMINAL:
                    row.finished_at = now()
                    row.lease_until = None
                    attempt = db.get(ScanAttempt, row.attempt_id) if row.attempt_id else None
                    if attempt and attempt.state not in {"received", "failed", "expired"}:
                        attempt.state = row.status
                if row.status in {"cancelled", "error"}:
                    db.execute(local_image_update(key)
                               .values(scan_status="failed", scan_error=row.payload.get("error") or "Scan cancelled"))
                db.commit()
        if diagnostic:
            publish_diagnostic(diagnostic)


def recover(db):
    diagnostics = []
    abandoned = list(db.scalars(select(ScanJob).where(
        ScanJob.status == "preparing",
        ScanJob.created_at < now() - timedelta(seconds=setting("CATS_SCAN_PREPARATION_TTL_SECONDS", 900)))
        .with_for_update(skip_locked=True).limit(setting("CATS_SCAN_CLEANUP_BATCH_SIZE", 20))))
    for job in abandoned:
        diagnostic = scan_diagnostic(job, TimeoutError("Scan input preparation expired before submission"), code="scan_preparation_timeout")
        job.status = "error"
        job.finished_at = now()
        job.payload = {**job.payload, "status": "error", "phase": "error", "error": "Scan input preparation expired before submission",
            "diagnostic": {**diagnostic, "status": "error"}}
        diagnostics.append(job.payload["diagnostic"])
        db.execute(local_image_update(job.id)
                   .values(scan_status="failed", scan_error=job.payload["error"]))
    expired = list(db.scalars(select(ScanJob).where(
        ScanJob.status.in_(["running", "claimed"]), or_(ScanJob.lease_until < now(), ScanJob.lease_until.is_(None)))
        .with_for_update(skip_locked=True)))
    for job in expired:
        attempt = db.get(ScanAttempt, job.attempt_id)
        if attempt:
            attempt.state = "expired"
        exhausted = job.attempts >= setting("CATS_SCAN_MAX_ATTEMPTS", 3)
        diagnostic = scan_diagnostic(job, TimeoutError("Worker lease expired"),
            code="worker_lease_expired", retryable=not exhausted, worker_id=attempt.worker_id if attempt else None)
        job.status = "error" if exhausted else "queued"
        job.available_at = now() + timedelta(seconds=min(300, 2 ** job.attempts))
        job.lease_until = None
        if exhausted:
            job.finished_at = now()
        job.payload = {**job.payload, "status": job.status, "phase": "error" if exhausted else "recovering",
                       "diagnostic": {**diagnostic, "status": job.status},
                       "error": "Worker lease expired; retry limit reached" if exhausted else "Worker lease expired; queued for recovery"}
        diagnostics.append(job.payload["diagnostic"])
        if exhausted:
            db.execute(local_image_update(job.id)
                       .values(scan_status="failed", scan_error=job.payload["error"]))
    return diagnostics


def claim(worker_id, *, helm_assessment_values=False):
    with SessionLocal() as db:
        diagnostics = recover(db)
        db.commit()
        for diagnostic in diagnostics:
            publish_diagnostic(diagnostic)
        eligible = select(ScanJob).where(ScanJob.status == "queued", ScanJob.available_at <= now())
        if not helm_assessment_values:
            eligible = eligible.where(ScanJob.payload["helm_values_configured"].as_boolean().is_not(True))
        row = db.scalar(eligible.order_by(ScanJob.anonymous, ScanJob.created_at).with_for_update(skip_locked=True).limit(1))
        if row is None:
            db.commit()
            return None
        if imported_scan_target(db, row.service_key):
            row.status, row.finished_at, row.definition_pending = "cancelled", now(), False
            row.payload = {**row.payload, "status": "cancelled", "phase": "cancelled",
                "error": "Imported service evidence is managed by its OCI publisher"}
            db.commit()
            return None
        topic_verified = False
        if row.payload.get("credential_policy") == "topic" or row.payload.get("topic_intake"):
            from .models import Service
            from .topic_intake_processing import verify_scan
            service = db.get(Service, row.payload.get("ingest_service_db_id"))
            try:
                if (not service or service.service_key != row.service_key or row.payload.get("credential_policy") != "topic"
                        or row.service_version != row.payload.get("ingest_service_version")):
                    raise HTTPException(409, "Invalid GitLab topic service binding")
                verify_scan(db, row.id, row.payload, service)
                topic_verified = True
            except HTTPException:
                row.status, row.finished_at = "cancelled", now()
                row.payload = {**row.payload, "status": "cancelled", "phase": "cancelled",
                               "error": "The GitLab topic scan no longer matches its authorized revision."}
                db.commit()
                return None
        if row.payload.get("pipeline_input_kind"):
            from .pipeline_scan_dispatch import active_owner_id
            from .models import Service
            target = db.get(Service, row.payload.get("ingest_service_db_id"))
            if (not target or target.service_key != row.service_key or target.lifecycle_status != "active"
                    or row.payload.get("ingest_service_version") != row.service_version
                    or not row.payload.get("pipeline_owning_group_id")
                    or active_owner_id(db, target.id) != row.payload["pipeline_owning_group_id"]):
                row.status, row.finished_at = "error", now()
                row.payload = {**row.payload, "status": "error", "phase": "prepare",
                               "error": "The bound project service or version is unavailable"}
                db.commit()
                return None
        if row.payload.get("runtime_candidate_artifact"):
            from .runtime_candidate_assessment import claim_allowed
            if not claim_allowed(db, row):
                row.status, row.finished_at = "cancelled", now()
                row.payload = {**row.payload, "status": "cancelled", "phase": "cancelled",
                               "error": "Runtime assignment or trusted registry mapping changed"}
                db.commit()
                return None
        if row.payload.get("schedule_context"):
            from .service_scan_schedule import claim_error
            reason = claim_error(db, row, now())
            if reason:
                finished = now()
                db.execute(update(ScanJob).where(ScanJob.id == row.id, ScanJob.status == "queued").values(
                    status="cancelled", finished_at=finished, payload={**row.payload, "status": "cancelled",
                    "phase": "cancelled", "error": reason, "finished_at": finished.isoformat()}))
                db.commit()
                return None
        private = {}
        if row.payload.get("helm_values_configured"):
            from .helm_assessment_values import load_job_values
            from .main import PUBLIC_JOB_ROOT
            try:
                private["helm_values_yaml"] = load_job_values(PUBLIC_JOB_ROOT / row.id, row.id)
            except (OSError, ValueError):
                row.status, row.finished_at = "error", now()
                row.payload = {**row.payload, "status": "error", "phase": "prepare",
                               "error": "Saved Helm assessment values are unavailable"}
                db.commit()
                return None
        attempt_id, token = secrets.token_hex(16), secrets.token_urlsafe(32)
        # The conditional update also fences SQLite tests and concurrent callers.
        changed = db.execute(update(ScanJob).where(ScanJob.id == row.id, ScanJob.status == "queued")
                             .values(status="claimed", attempt_id=attempt_id, attempts=ScanJob.attempts + 1,
                                     lease_until=now() + timedelta(seconds=setting("CATS_SCAN_LEASE_SECONDS", 90))))
        if changed.rowcount != 1:
            db.rollback()
            return None
        row.payload = {**row.payload, "status": "running", "phase": "prepare", "attempt_id": attempt_id,
                       "started_at": now().isoformat(), "error": "", "worker_id": worker_id, "attempts": row.attempts}
        db.add(ScanAttempt(id=attempt_id, job_id=row.id, worker_id=worker_id,
                           token_hash=hashlib.sha256(token.encode()).hexdigest(), state="running"))
        db.commit()
        from .helm_coverage import admitted_assessments
        receipts = admitted_assessments(row.payload)
        return {**private, **({"helm_assessments": receipts} if receipts else {}),
                **({"topic_intake_verified": True} if topic_verified else {}),
                "job_id": row.id, "attempt_id": attempt_id, "attempt_token": token,
                "lease_until": row.lease_until.isoformat(), "input_digest": row.input_digest, "service_key": row.service_key,
                "service_version": row.service_version, "job": {key: value for key, value in row.payload.items() if key in {"job_kind", "image_list", "chart_url", "skipped_charts", "sbom_formats", "cyclonedx_spec_version", "definition_component", "definition_components", "compose_enabled", "compose_files", "compose_profiles", "compose_preview", "credential_policy"}}}


def fenced(db, job_id, attempt_id, token, *, completed=False, worker_id=None):
    job = db.scalar(select(ScanJob).where(ScanJob.id == job_id).with_for_update())
    attempt = db.get(ScanAttempt, attempt_id)
    if not job or not attempt or attempt.job_id != job_id or job.attempt_id != attempt_id:
        raise HTTPException(409, "Stale or unrelated scan attempt")
    if worker_id is not None and attempt.worker_id != worker_id:
        raise HTTPException(403, "Attempt belongs to another worker")
    if not token or not secrets.compare_digest(attempt.token_hash, hashlib.sha256(token.encode()).hexdigest()):
        raise HTTPException(403, "Invalid attempt credential")
    if imported_scan_target(db, job.service_key):
        raise HTTPException(409, "Imported service evidence is managed by its OCI publisher")
    if completed and attempt.state == "received":
        return job, attempt
    lease = job.lease_until
    if lease and lease.tzinfo is None:
        lease = lease.replace(tzinfo=timezone.utc)
    if job.status not in {"running", "claimed"} or not lease or lease <= now():
        raise HTTPException(409, "Scan attempt is no longer active")
    return job, attempt


def heartbeat(job_id, attempt_id, token, phase, log_tail="", worker_id=None):
    with SessionLocal() as db:
        job, _ = fenced(db, job_id, attempt_id, token, worker_id=worker_id)
        job.status = "running"
        job.lease_until = now() + timedelta(seconds=setting("CATS_SCAN_LEASE_SECONDS", 90))
        previous = job.payload.get("phase")
        job.payload = {**job.payload, "status": "running", "phase": str(phase)[:32],
            "heartbeat_at": now().isoformat(),
            "last_successful_stage": previous if previous != phase else job.payload.get("last_successful_stage"),
            "log_tail": sanitize_diagnostic(log_tail, 8192)}
        lease_until = job.lease_until.isoformat()
        db.commit()
    return {"cancelled": False, "lease_until": lease_until}


FAILURE_POLICY = {
    "artifact_acquisition": True, "registry_authorization": False,
    "scanner_execution": False, "scanner_timeout": True,
    "invalid_output": False, "insufficient_storage": True,
    "evidence_transfer": True, "evidence_integrity": False,
    "evidence_ingestion": False, "worker_infrastructure": True,
}


def sanitize_diagnostic(value, limit=1024):
    value = str(value or "")
    # Remove configured credentials and common credential-bearing diagnostic fields.
    tokens = [os.getenv("CATS_SCAN_WORKER_TOKEN", "")]
    try:
        credentials = json.loads(os.getenv("CATS_SCAN_WORKER_CREDENTIALS", "{}"))
        for record in credentials.values():
            tokens.extend(record.values() if isinstance(record, dict) else [record])
    except (ValueError, AttributeError):
        pass
    for token in tokens:
        if isinstance(token, str) and token:
            value = value.replace(token, "[redacted]")
    value = re.sub(r"(?i)(bearer\s+)\S+", r"\1[redacted]", value)
    value = re.sub(r"(?i)(password|token|secret|authorization|credential)(\s*[:=]\s*)[^\s,;]+", r"\1\2[redacted]", value)
    value = re.sub(r"(https?://)[^/@\s]+:[^/@\s]+@", r"\1[redacted]@", value)
    return "".join(c for c in value if c.isprintable() or c in "\n\t")[:limit]


def report_failure(job_id, attempt_id, token, category, reason="", log_tail="", worker_id=None, context=None):
    if category not in FAILURE_POLICY:
        raise HTTPException(422, "Invalid failure category")
    with SessionLocal() as db:
        job, attempt = fenced(db, job_id, attempt_id, token, worker_id=worker_id)
        retry = FAILURE_POLICY[category] and job.attempts < setting("CATS_SCAN_MAX_ATTEMPTS", 3)
        reason = sanitize_diagnostic(reason)
        diagnostic = scan_diagnostic(job, reason or category.replace("_", " "), code=category,
            retryable=retry, worker_id=attempt.worker_id)
        # Worker-authored evidence never overrides coordinator identity or fencing.
        if isinstance(context, dict):
            from .diagnostics import sanitize
            diagnostic["context"].update(sanitize({key: value for key, value in context.items()
                if key in {"exit_code", "tool", "timeout_seconds", "stage", "exception_type"}}))
        failure = {"category": category, "reason": reason, "retryable": FAILURE_POLICY[category],
                   "attempt_id": attempt_id, "reported_at": now().isoformat()}
        attempt.state = "failed"
        job.status = "queued" if retry else "error"
        job.lease_until = None
        job.available_at = now() + timedelta(seconds=min(300, 2 ** job.attempts))
        if not retry:
            job.finished_at = now()
        job.payload = {**job.payload, "status": job.status, "phase": "recovering" if retry else "error",
                       "error": reason or category.replace("_", " ").capitalize(), "failure": failure,
                       "diagnostic": {**diagnostic, "status": job.status},
                       "failure_history": [*job.payload.get("failure_history", []), failure][-10:],
                       "log_tail": sanitize_diagnostic(log_tail, 8192)}
        if not retry:
            job.payload = {**job.payload, "finished_at": job.finished_at.isoformat()}
            db.execute(local_image_update(job_id)
                       .values(scan_status="failed", scan_error=job.payload["error"]))
        db.commit()
    publish_diagnostic({**diagnostic, "status": "queued" if retry else "error"})
    return {"accepted": True, "retry": retry, "status": "queued" if retry else "error"}


def upgrade_connection(connection):
    """Add indexed scheduling state to existing deployments in their migration lock."""
    inspector = inspect(connection)
    if not inspector.has_table("scan_jobs"):
        return
    columns = {column["name"] for column in inspector.get_columns("scan_jobs")}
    additions = {"definition_pending": "BOOLEAN NOT NULL DEFAULT false", "anonymous": "BOOLEAN NOT NULL DEFAULT false",
                 "finished_at": "TIMESTAMP"}
    for name, declaration in additions.items():
        if name not in columns:
            connection.execute(text(f"ALTER TABLE scan_jobs ADD COLUMN {name} {declaration}"))
    # One-time migration backfill, never a maintenance history sweep.
    if "definition_pending" not in columns:
        if connection.dialect.name == "postgresql":
            condition = "COALESCE((payload->'definition_context')::text, '{}') NOT IN ('{}', 'null') AND COALESCE((payload->>'definition_notified')::boolean, false) = false"
        else:
            condition = "json_extract(payload, '$.definition_context') IS NOT NULL AND json_extract(payload, '$.definition_context') <> '{}' AND COALESCE(json_extract(payload, '$.definition_notified'), 0) = 0"
        connection.execute(text(f"UPDATE scan_jobs SET definition_pending = true WHERE {condition}"))
    if "anonymous" not in columns:
        if connection.dialect.name == "postgresql":
            condition = "COALESCE(payload->>'owner_user_id', '') = '' AND COALESCE(service_key, '') = '' AND COALESCE(payload->'definition_context', '{}'::json)::text = '{}'"
        else:
            condition = "COALESCE(json_extract(payload, '$.owner_user_id'), '') = '' AND COALESCE(service_key, '') = '' AND COALESCE(json_extract(payload, '$.definition_context'), '{}') = '{}'"
        connection.execute(text(f"UPDATE scan_jobs SET anonymous = true WHERE {condition}"))
    if "finished_at" not in columns:
        connection.execute(text("UPDATE scan_jobs SET finished_at = CURRENT_TIMESTAMP WHERE status IN ('complete','incomplete','error','cancelled')"))
    for name in additions:
        create_index_if_missing(connection, "scan_jobs", f"ix_scan_jobs_{name}",
            f"CREATE INDEX IF NOT EXISTS ix_scan_jobs_{name} ON scan_jobs ({name})")


def admin_remove_job(key):
    """Explicit terminal-only administrative deletion; never part of public mapping."""
    with SessionLocal() as db:
        row = db.get(ScanJob, key)
        if row is None:
            raise KeyError(key)
        if row.status not in TERMINAL:
            raise ValueError("Active scan history cannot be removed")
        db.execute(delete(ScanAttempt).where(ScanAttempt.job_id == key))
        db.delete(row)
        db.commit()
