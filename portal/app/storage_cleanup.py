"""Conservative job workspace retention. Never sweep arbitrary files by age."""
import hashlib
import json
import os
import re
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import delete, func, inspect, select, text

from . import storage_archive
from .durable_jobs import DurableJob, aware
from .models import PatchExecution, RemediationExecution, utcnow
from .remediation_retention import _unsafe, _inventory
from .scan_coordination import ScanJob, ScanAttempt, TERMINAL, lock_scan_workspace
from .storage_policy import DAYS, Policy, StorageArchive, StorageState, roots

ID = r"[0-9a-f]{32}"
PATTERNS = {
    "scan": ID + r"(?:(?:-sboms)?\.zip)?",
    "export": ID, "patch": ID, "remediation": r"(?:R-[A-F0-9]{12}|[a-f0-9]{32})",
    "discovery": ID + r"-(?:[0-9a-f]{64}\.cache|[a-zA-Z0-9_-]+\.pending)",
}
REFERENCES = {
    "executions": ("execution_key", "public:"),
    "service_images": ("scan_job_id", ""),
    "topic_revisions": ("scan_job_id", ""),
    "discovery_scans": ("scan_job_id", ""),
    "discovery_distribution_scans": ("scan_job_id", ""),
    "project_artifact_submissions": ("id", ""),
    "service_scan_schedules": ("last_job_id", ""),
    "oci_reassessment_events": ("scan_id", ""),
    "proposal_assessments": ("execution_key", "proposal:"),
    "proposal_assessment_versions": ("execution_key", "proposal:"),
}


def referenced(db, tables, key):
    for table, (column, prefix) in REFERENCES.items():
        if table in tables and db.scalar(text(f"SELECT 1 FROM {table} WHERE {column}=:key LIMIT 1"),
                                         {"key": prefix + key}):
            return True
    return "runtime_release_candidates" in tables and db.scalar(text(
        "SELECT 1 FROM runtime_release_candidates WHERE CAST(jobs AS TEXT) LIKE :key LIMIT 1"),
        {"key": f"%{key}%"}) is not None


def eligible_scan(db, tables, job, now):
    if not job or job.status not in TERMINAL or not job.finished_at or job.definition_pending:
        return False
    if job.lease_until and aware(job.lease_until) > now:
        return False
    # Ordinary public submissions also carry ingest_scope="auto".
    if job.payload.get("ingest_scope") not in (None, "", "auto", "service"):
        return False
    if job.payload.get("ingest_service_id") and job.payload["ingest_service_id"] != job.service_key:
        return False
    if any(job.payload.get(key) for key in ("definition_context", "ingested", "proposal_context",
            "topic_intake", "runtime_candidate_artifact", "runtime_project_source", "pipeline_input_kind",
            "schedule_context", "reassessment_event_id")):
        return False
    return not referenced(db, tables, job.id)


def safe_root(root):
    if root == Path(root.anchor) or any(_unsafe(p) for p in (root, *root.parents)):
        raise ValueError("Unsafe storage root")
    return root.resolve()


def measure(path, root):
    if _unsafe(path) or path.resolve().parent != root:
        raise ValueError("Invalid job path")
    if path.is_dir():
        size, files, folders = _inventory(path, root)
    elif path.is_file():
        size, files, folders = path.stat().st_size, [path], []
    else:
        raise ValueError("Unsupported job file")
    stamp = 0
    device = root.stat().st_dev
    fingerprint = hashlib.sha256()
    for child in sorted(files + folders):
        info = child.lstat()
        if info.st_dev != device or (info.st_nlink > 1 and child.is_file()) or (child.is_dir() and child.is_mount()):
            raise ValueError("Linked file or mount")
        stamp = max(stamp, info.st_mtime_ns)
        fingerprint.update(repr((str(child.relative_to(path)), info.st_ino, info.st_mode, info.st_size,
                                 info.st_mtime_ns, info.st_ctime_ns)).encode("utf-8", "surrogatepass"))
    return size, stamp, files, folders, fingerprint.digest()


@dataclass(frozen=True)
class Item:
    source: str
    name: str
    category: str
    size: int
    stamp: int
    since: datetime | None
    fingerprint: bytes = b""

    def expired(self, policy, now):
        rule = policy.rules[self.category]
        return self.since and rule.action != "retain" and self.since <= now - timedelta(days=rule.days)


def classify(db, tables, source, path, now):
    key = path.name[:32]
    size, stamp, _, _, fingerprint = measure(path, path.parent)
    modified = datetime.fromtimestamp(stamp / 1e9, timezone.utc)
    since = None
    category = source
    if source == "scan":
        job = db.get(ScanJob, key, with_for_update=True)
        if path.name.endswith(".zip") and path.is_file():
            category = "downloads"
            # ZIP downloads are regenerated from the source evidence on demand.
            if (not job and not referenced(db, tables, key)) or (job and job.status in TERMINAL
                    and job.finished_at and not job.definition_pending
                    and (not job.lease_until or aware(job.lease_until) <= now)):
                since = max(modified, aware(job.finished_at)) if job else modified
        elif not job:
            category = "temporary"
            if path.is_dir() and not (path / "output").exists() and not referenced(db, tables, key):
                since = modified
        else:
            category = ("service" if job.service_key or job.payload.get("ingested")
                        else "failed" if job.status in ("error", "cancelled") else "public")
            if path.is_dir() and eligible_scan(db, tables, job, now):
                since = aware(job.finished_at)
    elif source == "export":
        job = db.get(DurableJob, key, with_for_update=True)
        category = "downloads" if job else "temporary"
        if not job:
            since = modified
        elif (job.kind == "export" and job.status in ("completed", "failed", "cancelled")
              and (not job.lease_until or aware(job.lease_until) <= now)):
            since = aware(job.completed_at)
    elif source == "discovery":
        if path.name.endswith(".pending"):
            category = "temporary"
        siblings = list(db.scalars(select(DurableJob).where(DurableJob.kind == "discovery",
            DurableJob.payload["source_id"].as_string() == key).with_for_update()))
        if siblings and all(j.status in ("completed", "failed", "cancelled") and j.completed_at
                            and (not j.lease_until or aware(j.lease_until) <= now) for j in siblings):
            since = max(aware(j.completed_at) for j in siblings)
    elif source == "patch":
        job = db.scalar(select(PatchExecution).where(PatchExecution.job_key == key).with_for_update())
        if not job and (path / "public-job.json").is_file():
            public = json.loads((path / "public-job.json").read_text(encoding="utf-8"))
            if (public.get("job_id") == key and not public.get("patch_execution_id")
                    and public.get("status") in ("complete", "failed", "cancelled")
                    and not (path / "public-job.json.tmp").exists()):
                since = modified
        elif job and job.status in ("complete", "failed", "cancelled", "error"):
            since = aware(job.completed_at)
        state = path / "output" / "patch-state.json"
        if since and ((job and db.scalar(select(DurableJob.id).where(
                DurableJob.service_id == job.service_id, DurableJob.status.in_(("queued", "running"))).limit(1)))
                or state.with_suffix(".json.tmp").exists() or
                (state.exists() and json.loads(state.read_text(encoding="utf-8")).get("status")
                 not in ("complete", "failed", "cancelled", "error")) or
                db.scalar(text("SELECT 1 FROM remediation_executions WHERE CAST(patched_images AS TEXT) LIKE :key LIMIT 1"),
                          {"key": f"%{key}%"})):
            since = None
    elif source == "remediation":
        job = db.scalar(select(RemediationExecution).where(RemediationExecution.job_key == key).with_for_update())
        if (job and job.status in ("complete", "completed", "failed", "error", "cancelled", "bundle_ready",
                                   "bundle_partial", "validated", "validation_failed")
                and job.delivery_status in ("not_delivered", "failed", "cancelled")
                and job.verification_status not in ("queued", "running", "in_progress")
                and job.signing_status not in ("queued", "running", "in_progress")
                and not (path / "release-documentation").exists()
                and not any(db.scalar(text(f"SELECT 1 FROM {table} WHERE remediation_id=:id LIMIT 1"),
                                      {"id": job.id}) for table in ("cyber_approvals", "remediation_delivery_attempts")
                            if table in tables)
                and not db.scalar(select(DurableJob.id).where(DurableJob.service_id == job.service_id,
                            DurableJob.status.in_(("queued", "running"))).limit(1))):
            since = aware(job.completed_at)
    if since:
        since = max(modified, since)
        restored = db.scalar(select(StorageArchive.restored_at).where(StorageArchive.name == path.name,
            StorageArchive.source == source, StorageArchive.restored_at.is_not(None))
            .order_by(StorageArchive.restored_at.desc()).limit(1))
        if restored:
            since = max(since, aware(restored))
    return Item(source, path.name, category, size, stamp, since, fingerprint)


def _save(db, policy, item, path):
    receipt = StorageArchive(id=uuid.uuid4().hex, category=item.category, source=item.source,
        name=item.name, config=policy.archive_config(), size=item.size)
    if item.source == "remediation":
        job = db.scalar(select(RemediationExecution).where(RemediationExecution.job_key == item.name))
        candidate = path / "remediation-candidate.zip"
        if job and job.artifact_path and Path(job.artifact_path) == candidate and candidate.is_file():
            receipt.config = {**receipt.config, "candidate_id": job.id, "candidate_digest": job.artifact_digest}
    receipt.digest = storage_archive.store(receipt.config, path, receipt.key)
    db.add(receipt)
    db.commit()  # A restore receipt must be durable BEFORE the first local unlink.
    return receipt


def _remove(db, tables, policy, revision, item, path, now):
    receipt = _save(db, policy, item, path) if policy.rules[item.category].action == "archive" else None
    db.expire_all()
    if item.source == "scan":
        lock_scan_workspace(db, item.name[:32])
    if (safe_root(path.parent) != path.parent or classify(db, tables, item.source, path, now) != item
            or db.get(StorageState, 1, with_for_update=True).revision != revision):
        raise ValueError("Workspace or policy changed")
    size, stamp, files, folders, fingerprint = measure(path, path.parent)
    if (size, stamp, fingerprint) != (item.size, item.stamp, item.fingerprint):
        raise ValueError("Workspace changed")
    for child in files + list(reversed(folders)):
        if _unsafe(child) or not child.resolve().is_relative_to(path):
            raise ValueError("Workspace changed")
        if child.is_dir():
            child.rmdir()
        else:
            child.unlink()
    if item.source == "scan" and re.fullmatch(ID, item.name):
        job = db.get(ScanJob, item.name)
        if job:
            job.payload = {**job.payload, "files_expired": True}
    elif item.source == "remediation":
        job = db.scalar(select(RemediationExecution).where(RemediationExecution.job_key == item.name))
        if job and job.artifact_path and Path(job.artifact_path).is_relative_to(path):
            job.artifact_path = None
    if receipt:
        receipt.removed = True
    db.commit()


def _history_job(db, tables, key, root, now, exclude=""):
    job = db.get(ScanJob, key, with_for_update=True)
    if not eligible_scan(db, tables, job, now) or job.service_key:
        return None
    if any(os.path.lexists(root / (key + suffix)) for suffix in ("", ".zip", "-sboms.zip")):
        return None
    if db.scalar(select(StorageArchive.id).where(StorageArchive.name.like(key + "%"), StorageArchive.id != exclude).limit(1)):
        return None
    return job


def _remove_history(db, tables, policy, revision, item, root, now):
    def summary(job):
        # Never copy the scan payload, capability hash or worker credentials.
        owner = job.payload.get("owner_user_id")
        if owner is not None and (type(owner) is not int or owner <= 0):
            raise ValueError("Invalid history owner")
        started = job.payload.get("started_at")
        return dict(id=job.id, status=job.status, owner_user_id=owner, attempts=job.attempts,
                    created=aware(job.created_at).isoformat(), finished=aware(job.finished_at).isoformat(),
                    started=aware(datetime.fromisoformat(started)).isoformat() if started else None)

    receipt = archived = None
    if policy.rules["history"].action == "archive":
        job = _history_job(db, tables, item.name, root, now)
        if not job:
            raise ValueError("History is protected")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "history.json"
            archived = summary(job)
            path.write_text(json.dumps(archived), encoding="utf-8")
            receipt = _save(db, policy, item, path)
    db.expire_all()
    job = _history_job(db, tables, item.name, root, now, receipt.id if receipt else "")
    if (not job or aware(job.finished_at) != item.since or (archived is not None and summary(job) != archived)
            or db.get(StorageState, 1, with_for_update=True).revision != revision):
        raise ValueError("History changed")
    db.execute(delete(ScanAttempt).where(ScanAttempt.job_id == job.id))
    db.delete(job)
    if receipt:
        receipt.removed = True
    db.commit()


def restore(db, identity):
    row = db.get(StorageArchive, identity, with_for_update=True)
    if not row or row.restored_at:
        raise ValueError("No available archive to restore")
    if row.source == "history":
        if not re.fullmatch(ID, row.name) or db.get(ScanJob, row.name):
            raise ValueError("History already exists")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "history.json"
            storage_archive.restore(row.config, row.key, row.digest, path)
            data = json.loads(path.read_text(encoding="utf-8"))
            owner = data.get("owner_user_id")  # Older receipts have no owner or start time.
            if (data["id"] != row.name or data["status"] not in TERMINAL
                    or (owner is not None and (type(owner) is not int or owner <= 0))):
                raise ValueError("Invalid history")
            created = aware(datetime.fromisoformat(data["created"]))
            finished = aware(datetime.fromisoformat(data["finished"]))
            payload = dict(job_id=row.name, status=data["status"], owner_user_id=owner, attempts=data["attempts"],
                           created_at=created.isoformat(), finished_at=finished.isoformat(),
                           files_expired=True, history_only=True)
            if data.get("started"):
                payload["started_at"] = aware(datetime.fromisoformat(data["started"])).isoformat()
            db.add(ScanJob(id=row.name, status=data["status"], created_at=created, finished_at=finished,
                attempts=data["attempts"], anonymous=owner is None, payload=payload, available_at=utcnow()))
    else:
        if not re.fullmatch(PATTERNS[row.source], row.name):
            raise ValueError("Invalid restore path")
        root = safe_root(roots()[row.source])
        target = root / row.name
        if os.path.lexists(target):
            raise ValueError("Restore would overwrite a live job")
        key = row.name[:32]
        if row.source == "scan":
            job = db.get(ScanJob, key, with_for_update=True)
            if job and (job.status not in TERMINAL or job.definition_pending or
                        (job.lease_until and aware(job.lease_until) > utcnow())):
                raise ValueError("Active job")
        elif row.source in ("export", "discovery"):
            criterion = DurableJob.id == key if row.source == "export" else DurableJob.payload["source_id"].as_string() == key
            for job in db.scalars(select(DurableJob).where(criterion).with_for_update()):
                if job.status not in ("completed", "failed", "cancelled") or (job.lease_until and aware(job.lease_until) > utcnow()):
                    raise ValueError("Active job")
        else:
            model = PatchExecution if row.source == "patch" else RemediationExecution
            job = db.scalar(select(model).where(model.job_key == key).with_for_update())
            if job and (not job.completed_at or job.status in ("queued", "running", "pending", "preparing", "delivering")
                        or db.scalar(select(DurableJob.id).where(DurableJob.service_id == job.service_id,
                            DurableJob.status.in_(("queued", "running"))).limit(1))):
                raise ValueError("Active job")
        storage_archive.restore(row.config, row.key, row.digest, target)
        if row.source == "scan" and row.name == key and job:
            job.payload = {k: v for k, v in job.payload.items() if k != "files_expired"}
        if (row.source == "remediation" and job and not job.artifact_path
                and row.config.get("candidate_id") == job.id
                and row.config.get("candidate_digest") == job.artifact_digest):
            candidate = target / "remediation-candidate.zip"
            if candidate.is_file():
                job.artifact_path = str(candidate)
        if row.source == "discovery" and hasattr(os, "chown"):
            owner = root.stat()
            os.chown(target, owner.st_uid, owner.st_gid, follow_symlinks=False)
    row.restored_at = utcnow()
    row.removed = False
    db.commit()


def sweep(db, *, preview, now=None):
    now = now or utcnow()
    state = db.get(StorageState, 1)
    policy, revision = Policy.model_validate(state.policy), state.revision
    tables = set(inspect(db.connection()).get_table_names())
    stats = {k: dict(count=0, size=0, eligible=0, reclaimable=0, protected=0) for k in DAYS}
    summary = dict(categories=stats, largest=[], errors=[], failed=0, removed=0, archived=0, freed=0,
                   eligible=0, reclaimable=0, revision=revision)
    locations = roots()

    def failure(source, name, error):
        db.rollback()
        summary["failed"] += 1
        if len(summary["errors"]) < 10:
            detail = str(error) if isinstance(error, storage_archive.ArchiveError) else type(error).__name__
            summary["errors"].append(f"{source} {name[:12]} · {detail}")

    def consider(item, remove):
        group = stats[item.category]
        group["count"] += 1
        group["size"] += item.size
        eligible = bool(item.expired(policy, now))
        if item.source != "archives":
            summary["largest"] = sorted(summary["largest"] + [dict(name=item.name, category=item.category,
                size=item.size, eligible=eligible)], key=lambda x: -x["size"])[:10]
        if not item.since:
            group["protected"] += 1
        if eligible:
            group["eligible"] += 1
            summary["eligible"] += 1
            group["reclaimable"] += item.size
            summary["reclaimable"] += item.size
            if not preview:
                remove()
                summary["removed"] += 1
                summary["freed"] += item.size
                if policy.rules[item.category].action == "archive":
                    summary["archived"] += 1
        db.commit()

    for source, root in locations.items():
        if not root.exists():
            continue
        try:
            root = safe_root(root)
            for path in root.iterdir():
                if not re.fullmatch(PATTERNS[source], path.name):
                    continue
                try:
                    item = classify(db, tables, source, path, now)
                    if item.since and db.scalar(select(StorageArchive.id).where(
                            StorageArchive.source == source, StorageArchive.name == path.name,
                            StorageArchive.removed.is_(False), StorageArchive.restored_at.is_(None)).limit(1)):
                        raise storage_archive.ArchiveError("Review the interrupted archive before retrying cleanup.")
                    consider(item, lambda: _remove(db, tables, policy, revision, item, path, now))
                except Exception as error:
                    failure(source, path.name, error)
        except Exception as error:
            failure(source, "", error)

    scan_root = locations["scan"]
    if scan_root.exists():
        scan_root = safe_root(scan_root)
        history = policy.rules["history"]
        cutoff = now - timedelta(days=history.days)
        recent = select(ScanJob.id).where(ScanJob.service_key == "", ScanJob.status.in_(TERMINAL),
                                         ScanJob.finished_at.is_not(None))
        stats["history"]["count"] = db.scalar(select(func.count()).select_from(
            (recent if history.action == "retain" else recent.where(ScanJob.finished_at > cutoff)).subquery()))
        cursor = ""
        while history.action != "retain" and (keys := list(db.scalars(select(ScanJob.id).where(ScanJob.id > cursor, ScanJob.service_key == "",
                ScanJob.status.in_(TERMINAL), ScanJob.finished_at <= cutoff).order_by(ScanJob.id).limit(200)))):
            cursor = keys[-1]
            for key in keys:
                if not re.fullmatch(ID, key):
                    continue
                try:
                    job = _history_job(db, tables, key, scan_root, now)
                    item = Item("history", key, "history", 0, 0, aware(job.finished_at) if job else None)
                    consider(item, lambda: _remove_history(db, tables, policy, revision, item, scan_root, now))
                except Exception as error:
                    failure("history", key, error)

    for identity in list(db.scalars(select(StorageArchive.id))):
        try:
            row = db.get(StorageArchive, identity, with_for_update=True)
            # An interrupted or partially removed workspace needs operator review.
            since = aware(row.restored_at or row.created_at) if row.removed or row.restored_at else None
            item = Item("archives", identity, "archives", 0, 0, since)
            def expire():
                if db.scalar(select(StorageState.revision).where(StorageState.id == 1).with_for_update()) != revision:
                    raise ValueError("Policy changed")
                storage_archive.delete(row.config, row.key, row.digest)
                db.delete(row)
                db.commit()
            consider(item, expire)
        except Exception as error:
            failure("archives", identity, error)
    return summary
