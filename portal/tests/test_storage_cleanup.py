"""Exercise retention against disposable job roots and a private database."""
from datetime import timedelta
import json
import os
import uuid

from fastapi import HTTPException
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app import main  # Register the same reference tables as the portal.
from app import jobs_view, scan_access, storage_archive, storage_cleanup as cleanup, storage_policy as storage
from app.database import Base
from app.durable_jobs import DurableJob
from app.models import PatchExecution, RemediationExecution, Role, ServiceImage, User, UserRoleAssignment, utcnow
from app.scan_coordination import ScanAttempt, ScanJob
from app.storage_policy import StorageArchive


@pytest.fixture
def db(tmp_path, monkeypatch):
    for name, (variable, _) in storage.ROOTS.items():
        directory = tmp_path / name
        directory.mkdir()
        monkeypatch.setenv(variable, str(directory))
    mount = tmp_path / "mount"
    mount.mkdir()
    monkeypatch.setenv("CATS_ARCHIVE_MOUNT", str(mount))
    monkeypatch.delenv("CATS_SCAN_RETENTION_DAYS", raising=False)
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        with Session(engine) as session:
            storage.get_state(session)
            session.commit()
            yield session
    finally:
        engine.dispose()


def policy(db, **actions):
    state = storage.get_state(db)
    value = storage.Policy.model_validate(state.policy)
    for category, action in actions.items():
        value.rules[category].action = action
    state.policy = value.model_dump()
    state.revision += 1
    db.commit()


def workspace(root, name=None):
    path = storage.roots()[root] / (name or uuid.uuid4().hex)
    path.mkdir()
    (path / "result").write_bytes(b"evidence")
    return path


def scan(db, *, status="complete", payload=None, **fields):
    key = uuid.uuid4().hex
    db.add(ScanJob(id=key, status=status, payload=payload or {}, available_at=utcnow(),
                   finished_at=utcnow() - timedelta(days=30), **fields))
    return key


def sweep(db, *, days=40, preview=False):
    return cleanup.sweep(db, preview=preview, now=utcnow() + timedelta(days=days))


def test_preview_and_cleanup_respect_ownership_leases_and_references(db):
    public = workspace("scan", scan(db))
    failed = workspace("scan", scan(db, status="error"))
    service = workspace("scan", scan(db, service_key="accounts"))
    orphan = workspace("scan")
    evidence = workspace("scan")
    (evidence / "output").mkdir()
    reference = scan(db)
    db.add(ServiceImage(service_id=1, image_reference="example/app", scan_job_id=reference))
    protected = [
        evidence, workspace("scan", "notes"), workspace("scan", reference),
        workspace("scan", scan(db, status="running")),
        workspace("scan", scan(db, definition_pending=True)),
        workspace("scan", scan(db, payload={"ingested": True})),
        workspace("scan", scan(db, lease_until=utcnow() + timedelta(days=60))),
    ]
    db.commit()
    candidates = [public, failed, service, orphan]
    preview = sweep(db, preview=True)
    assert preview["failed"] == preview["removed"] == 0
    assert preview["eligible"] == len(candidates)
    assert preview["reclaimable"] == sum((p / "result").stat().st_size for p in candidates)
    assert all(p.is_dir() for p in protected + candidates)
    result = sweep(db)
    assert result["failed"] == 0 and result["removed"] == len(candidates)
    assert result["freed"] == preview["reclaimable"]
    assert all(p.is_dir() for p in protected) and all(not p.exists() for p in candidates)
    assert db.get(ScanJob, public.name) and db.get(ScanJob, reference)
    assert sweep(db)["removed"] == 0


def test_archive_receipt_precedes_removal_restore_is_exclusive_and_expiry_is_separate(db, tmp_path):
    policy(db, public="archive")
    path = workspace("scan", scan(db))
    db.commit()
    result = sweep(db)
    assert result["failed"] == 0 and result["archived"] == result["removed"] == 1
    receipt = db.scalars(select(StorageArchive)).one()
    assert receipt.removed and not path.exists()
    assert db.get(ScanJob, path.name).payload["files_expired"]
    assert jobs_view.scan_dto(db, db.get(ScanJob, path.name))["result_url"] is None
    # Simulate a crash between unlink and receipt finalization.
    receipt.removed = False
    db.commit()
    saved = tmp_path / "mount" / receipt.config["prefix"] / f"{receipt.key}.tar.gz"
    assert saved.is_file()
    path.mkdir()
    with pytest.raises(ValueError):
        cleanup.restore(db, receipt.id)
    path.rmdir()
    db.get(ScanJob, path.name).status = "running"
    db.commit()
    with pytest.raises(ValueError):
        cleanup.restore(db, receipt.id)
    db.get(ScanJob, path.name).status = "complete"
    db.commit()
    cleanup.restore(db, receipt.id)
    assert not receipt.removed and receipt.restored_at
    assert not db.get(ScanJob, path.name).payload.get("files_expired")
    assert jobs_view.scan_dto(db, db.get(ScanJob, path.name))["result_url"] == f"/api/public/jobs/{path.name}/results/view"
    assert (path / "result").read_bytes() == b"evidence"
    # Restoring an older workspace must reset the retention clock.
    old = (utcnow() - timedelta(days=30)).timestamp()
    for entry in (path / "result", path):
        os.utime(entry, (old, old))
    assert sweep(db, days=1)["removed"] == 0
    policy(db, public="retain")
    assert sweep(db, days=400)["removed"] == 1
    assert not saved.exists() and path.exists() and not db.scalar(select(StorageArchive))


def test_archive_failure_keeps_live_workspace_and_no_receipt(db, monkeypatch):
    policy(db, failed="archive")
    path = workspace("scan", scan(db, status="cancelled"))
    db.commit()
    monkeypatch.delenv("CATS_ARCHIVE_MOUNT")
    summary = sweep(db)
    assert summary["failed"] == 1 and summary["removed"] == summary["archived"] == 0
    assert (path / "result").read_bytes() == b"evidence"
    assert not db.scalar(select(StorageArchive))


@pytest.mark.parametrize("change", ["policy", "content"])
def test_revalidation_after_archiving_prevents_stale_deletion(db, monkeypatch, change):
    policy(db, public="archive")
    path = workspace("scan", scan(db))
    db.commit()
    save = storage_archive.store

    def changed(*args):
        digest = save(*args)
        if change == "policy":
            policy(db, public="retain")
        else:
            (path / "result").write_bytes(b"updated evidence")
        return digest

    monkeypatch.setattr(storage_archive, "store", changed)
    result = sweep(db)
    assert result["failed"] == 1 and result["removed"] == 0 and path.is_dir()
    assert not db.scalars(select(StorageArchive)).one().removed
    assert sweep(db)["removed"] == 0
    assert len(list(db.scalars(select(StorageArchive)))) == 1


def scan_reader(db, name, *permissions):
    user = User(username=name, display_name=name, must_change_password=False)
    if permissions:
        user.role_assignments.append(UserRoleAssignment(role=Role(name=name, permissions=list(permissions))))
    db.add(user)
    db.flush()
    return main.AuthContext(user, None)


def test_history_archive_roundtrip_and_referenced_history_protection(db, tmp_path):
    policy(db, history="archive")
    owner = scan_reader(db, "scan-owner")
    created = utcnow() - timedelta(days=31)
    started = (created + timedelta(seconds=5)).isoformat()
    key = scan(db, attempts=2, created_at=created, payload={"private_input": "must not be exported",
               "owner_user_id": owner.user.id, "started_at": started, "access_token_hash": "secret"})
    attempt = uuid.uuid4().hex
    db.add(ScanAttempt(id=attempt, job_id=key, worker_id="scan", token_hash="private", state="done"))
    protected = scan(db)
    db.add(ServiceImage(service_id=1, image_reference="example/ref", scan_job_id=protected))
    db.commit()
    finished = cleanup.aware(db.get(ScanJob, key).finished_at).isoformat()
    result = sweep(db, days=120)
    assert result["failed"] == 0 and result["archived"] == 1
    assert not db.get(ScanJob, key) and not db.get(ScanAttempt, attempt)
    assert db.get(ScanJob, protected)
    receipt = db.scalars(select(StorageArchive)).one()
    summary = tmp_path / "summary.json"
    storage_archive.restore(receipt.config, receipt.key, receipt.digest, summary)
    assert json.loads(summary.read_text()) == dict(id=key, status="complete", owner_user_id=owner.user.id,
        attempts=2, created=created.isoformat(), started=started, finished=finished)
    cleanup.restore(db, receipt.id)
    restored = db.get(ScanJob, key)
    assert restored.attempts == 2 and restored.status == "complete"
    assert "private_input" not in restored.payload and not db.get(ScanAttempt, attempt)
    assert restored.payload == dict(job_id=key, status="complete", owner_user_id=owner.user.id, attempts=2,
        created_at=created.isoformat(), started_at=started, finished_at=finished, files_expired=True, history_only=True)
    scan_access.authorize_job(restored.payload, owner)
    public = main._public_job_projection(restored.payload)
    assert public["job_id"] == key and public["files_expired"] and "owner_user_id" not in public
    detail = json.loads(jobs_view.job_detail("scan:" + key, db, owner).body)
    assert detail["requested_by"] == "scan-owner" and detail["result_url"] is None
    assert detail["completed_at"] == finished and detail["attempts"] == 2
    assert json.loads(jobs_view.jobs(db, owner).body)["jobs"] == [detail]
    other = scan_reader(db, "storage-admin", "config.manage", "role.manage")
    with pytest.raises(HTTPException) as denied:
        scan_access.authorize_job(restored.payload, other)
    assert denied.value.status_code == 403
    with pytest.raises(HTTPException) as denied:
        jobs_view.job_detail("scan:" + key, db, other)
    assert denied.value.status_code == 404
    assert json.loads(jobs_view.jobs(db, other).body)["counts"]["completed"] == 0


def test_history_archive_does_not_remove_scan_if_owner_changes(db, monkeypatch):
    policy(db, history="archive")
    key = scan(db, payload={"owner_user_id": 1})
    db.commit()
    save = storage_archive.store

    def change_owner(*args):
        digest = save(*args)
        db.get(ScanJob, key).payload = {"owner_user_id": 2}
        return digest

    monkeypatch.setattr(storage_archive, "store", change_owner)
    result = sweep(db, days=120)
    assert result["failed"] == 1 and result["removed"] == 0
    assert db.get(ScanJob, key).payload["owner_user_id"] == 2
    assert not db.scalars(select(StorageArchive)).one().removed


@pytest.mark.parametrize("legacy", [False, True])
def test_ownerless_restored_scan_is_summary_only_for_storage_admins(db, tmp_path, legacy):
    if legacy:
        key = uuid.uuid4().hex
        receipt = StorageArchive(id=uuid.uuid4().hex, name=key, source="history", category="history",
                                 size=0, config=storage.Policy().archive_config(), removed=True)
        path = tmp_path / "history.json"
        stamp = utcnow().isoformat()
        path.write_text(json.dumps(dict(id=key, status="error", attempts=1, created=stamp, finished=stamp)))
        receipt.digest = storage_archive.store(receipt.config, path, receipt.key)
        db.add(receipt)
        db.commit()
    else:
        policy(db, history="archive")
        key = scan(db, status="error", attempts=1, anonymous=True,
                   payload={"access_token_hash": "private", "worker_id": "private", "phase": "private"})
        db.commit()
        assert sweep(db, days=120)["archived"] == 1
        receipt = db.scalars(select(StorageArchive)).one()
    cleanup.restore(db, receipt.id)
    restored = db.get(ScanJob, key)
    assert restored.anonymous and restored.payload["files_expired"]
    assert "access_token_hash" not in restored.payload
    # A live anonymous job, even with expired files, is still private.
    scan(db, status="error", anonymous=True, payload={"files_expired": True, "access_token_hash": "private"})
    admin = scan_reader(db, "storage-admin", "config.manage", "role.manage")
    listing = json.loads(jobs_view.jobs(db, admin).body)
    assert listing["counts"]["failed"] == 1
    detail = json.loads(jobs_view.job_detail("scan:" + key, db, admin).body)
    assert listing["jobs"] == [detail] and detail["status"] == "failed"
    assert detail["requested_by"] == "Unknown"
    assert detail["result_url"] is None and "private" not in json.dumps(detail)
    assert "expired" in detail["error"] and not detail["can_retry"]
    for auth in (None, admin):
        with pytest.raises(HTTPException) as denied:
            scan_access.authorize_job(restored.payload, auth)
        assert denied.value.status_code == 403
    for auth in (scan_reader(db, "config", "config.manage"), scan_reader(db, "roles", "role.manage")):
        assert json.loads(jobs_view.jobs(db, auth).body)["counts"]["failed"] == 0
        with pytest.raises(HTTPException) as denied:
            jobs_view.job_detail("scan:" + key, db, auth)
        assert denied.value.status_code == 404


def test_patch_and_remediation_use_real_job_names_and_protect_release_evidence(db):
    patch, linked = workspace("patch"), workspace("patch")
    for path in (patch, linked):
        db.add(PatchExecution(job_key=path.name, service_id=1, requested_by_id=1, status="complete",
                              completed_at=utcnow(), source_mode="upload", output_mode="download"))
    disposable = workspace("remediation", "R-AB1234567890")
    retained = workspace("remediation", "R-CD1234567890")
    (retained / "release-documentation").mkdir()
    for path in (disposable, retained):
        db.add(RemediationExecution(job_key=path.name, service_id=1, requested_by_id=1, status="complete",
                                    completed_at=utcnow(), patched_images=[{"patch_job_id": linked.name}]))
    db.commit()
    result = sweep(db)
    assert result["failed"] == 0 and result["removed"] == 2
    assert not patch.exists() and not disposable.exists()
    assert linked.exists() and retained.exists()


def test_expired_candidate_link_tracks_archive_and_restore(db):
    policy(db, remediation="archive")
    path = workspace("remediation", "R-123456ABCDEF")
    candidate = path / "remediation-candidate.zip"
    candidate.write_bytes(b"candidate")
    job = RemediationExecution(job_key=path.name, service_id=1, requested_by_id=1, status="complete",
                                completed_at=utcnow(), artifact_path=str(candidate))
    db.add(job)
    db.commit()
    assert sweep(db)["archived"] == 1
    assert job.artifact_path is None and not candidate.exists()
    cleanup.restore(db, db.scalars(select(StorageArchive.id)).one())
    assert job.artifact_path == str(candidate) and candidate.read_bytes() == b"candidate"


def test_download_zip_expires_while_ingested_source_is_retained(db):
    key = scan(db, payload={"ingested": True})
    source = workspace("scan", key)
    download = source.with_suffix(".zip")
    download.write_bytes(b"generated")
    db.commit()
    assert sweep(db)["removed"] == 1
    assert not download.exists() and source.exists()


def test_patch_is_protected_while_parent_is_active(db):
    path = workspace("patch")
    db.add(PatchExecution(job_key=path.name, service_id=1, requested_by_id=1, status="complete",
                          completed_at=utcnow(), source_mode="upload", output_mode="download"))
    job = DurableJob(id=uuid.uuid4().hex, kind="remediation", service_id=1, status="running")
    db.add(job)
    db.commit()
    assert sweep(db)["removed"] == 0 and path.exists()
    job.status = "completed"
    db.commit()
    assert sweep(db)["removed"] == 1 and not path.exists()


def test_terminal_exports_and_discovery_siblings(db):
    done, active = workspace("export"), workspace("export")
    for path, status in [(done, "completed"), (active, "running")]:
        db.add(DurableJob(id=path.name, kind="export", status=status, completed_at=utcnow()))
    source = uuid.uuid4().hex
    cache = storage.roots()["discovery"] / f"{source}-{'a' * 64}.cache"
    cache.write_bytes(b"encrypted")
    for status in ("completed", "queued"):
        job = DurableJob(id=uuid.uuid4().hex, kind="discovery", status=status,
                         completed_at=utcnow(), payload={"source_id": source})
        db.add(job)
    db.commit()
    assert sweep(db)["removed"] == 1
    assert not done.exists() and active.exists() and cache.exists()
    job.status = "completed"
    db.commit()
    assert sweep(db)["removed"] == 1 and not cache.exists()


def test_leased_downloads_and_exports_are_protected_until_release(db):
    expires = utcnow() + timedelta(days=10)
    key = scan(db, lease_until=expires)
    export = workspace("export")
    db.add(DurableJob(id=export.name, kind="export", status="completed", completed_at=utcnow(),
                      lease_until=expires))
    downloads = [storage.roots()["scan"] / (key + suffix) for suffix in (".zip", "-sboms.zip")]
    for path in downloads:
        path.write_bytes(b"download")
    db.commit()
    assert sweep(db, days=5)["removed"] == 0
    assert all(p.exists() for p in [export, *downloads])
    assert sweep(db, days=15)["removed"] == 3
    assert all(not p.exists() for p in [export, *downloads])


def test_restore_cannot_resurrect_files_for_an_active_export_or_read_corrupt_data(db, tmp_path):
    policy(db, downloads="archive")
    path = workspace("export")
    job = DurableJob(id=path.name, kind="export", status="completed", completed_at=utcnow())
    db.add(job)
    db.commit()
    assert sweep(db)["archived"] == 1
    receipt = db.scalars(select(StorageArchive)).one()
    job.status = "queued"
    db.commit()
    with pytest.raises(ValueError):
        cleanup.restore(db, receipt.id)
    assert not path.exists() and receipt.removed
    job.status = "completed"
    db.commit()
    saved = tmp_path / "mount" / receipt.config["prefix"] / f"{receipt.key}.tar.gz"
    saved.write_bytes(b"corrupted")
    with pytest.raises(storage_archive.ArchiveError):
        cleanup.restore(db, receipt.id)
    assert not path.exists() and receipt.removed
    assert sweep(db, days=400)["failed"] == 1
    assert saved.is_file() and db.scalar(select(StorageArchive))


def test_storage_admission_when_enabled_uses_policy_threshold(db, monkeypatch):
    monkeypatch.setattr(storage, "disks", lambda: [{"percent": 90}])
    monkeypatch.setenv("CATS_STORAGE_WORKER_ENABLED", "false")
    storage.guard_admission(db)
    monkeypatch.setenv("CATS_STORAGE_WORKER_ENABLED", "true")
    with pytest.raises(HTTPException) as error:
        storage.guard_admission(db)
    assert error.value.status_code == 507
    monkeypatch.setattr(storage, "disks", lambda: [{"percent": 89}])
    storage.guard_admission(db)
