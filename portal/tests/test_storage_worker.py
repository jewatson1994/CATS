"""Exercise the portal, scheduler, deployment isolation and admission controls."""
from datetime import timedelta
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from app import cleanup_worker as worker, storage_policy as storage
from app.database import SessionLocal
from app.models import AuditEvent, Role, utcnow
from test_initial_setup import INITIAL, admin, client, login, page  # noqa: F401
from test_portal import add_user, csrf, setup_function  # noqa: F401


API = "/api/admin/storage"


@pytest.fixture
def configured(tmp_path, monkeypatch):
    monkeypatch.setenv("CATS_STORAGE_WORKER_ENABLED", "true")
    monkeypatch.setenv("CATS_SCAN_RETENTION_DAYS", "4")
    for variable, _ in storage.ROOTS.values():
        folder = tmp_path / variable
        folder.mkdir()
        monkeypatch.setenv(variable, str(folder))
    monkeypatch.setenv("CATS_ARCHIVE_MOUNT", str(tmp_path / "offline"))
    (tmp_path / "offline").mkdir()
    monkeypatch.delenv("CATS_ARCHIVE_S3_BUCKET", raising=False)
    monkeypatch.setattr(worker, "disks", lambda: [dict(percent=20)])


def test_real_public_submission_expires_files_before_status(configured, monkeypatch):
    from app import main, storage_cleanup
    monkeypatch.setattr(main, "PUBLIC_JOB_ROOT", storage.roots()["scan"])
    monkeypatch.setenv("CATS_SCAN_ALLOW_ANONYMOUS", "true")
    key = main._start_public_scan("registry.invalid/example:v1", capability_token="private-test-only")
    main._public_job_update(key, status="complete", phase="complete", finished_at=utcnow().isoformat())
    assert main.PUBLIC_JOBS[key]["ingest_scope"] == "auto"
    with SessionLocal() as db:
        storage.get_state(db)
        db.commit()
        result = storage_cleanup.sweep(db, preview=False, now=utcnow() + timedelta(days=5))
    assert result["failed"] == 0 and result["removed"] == 1
    assert not (main.PUBLIC_JOB_ROOT / key).exists()
    projected = main._public_job_projection(main.PUBLIC_JOBS[key])
    assert projected["status"] == "complete" and projected["files_expired"]
    assert "access_token_hash" not in projected


def test_administration_requires_both_global_permissions(client):
    with SessionLocal.begin() as db:
        db.add(Role(name="Role manager", permissions=["role.manage", "service.view"]))
    add_user("config-only", "Cybersecurity")
    add_user("roles-only", "Role manager")
    for name in ("config-only", "roles-only"):
        client.cookies.clear()
        assert login(client, name, INITIAL).status_code == 303
        assert client.get(API).status_code == 403
        assert client.get("/admin/storage").status_code == 403
        assert client.post(API, data=dict(action="cleanup", csrf_token=csrf(client), revision=1)).status_code == 403


def test_preview_queue_conflict_and_policy_validation(admin, configured):
    token = csrf(admin)
    def send(action, revision=1, **extra):
        return admin.post(API, data={"csrf_token": token, "revision": revision, "action": action, **extra})

    assert page(admin, "/admin/storage")["may_manage_storage"]
    assert page(admin, "/admin/initial-setup?step=review")["may_manage_storage"]
    assert send("preview").status_code == 409
    worker.once()
    data = admin.get(API).json()
    assert data["runs"][0]["action"] == "preview"
    assert data["runs"][0]["status"] == "completed"
    assert data["policy"]["rules"]["public"]["days"] == 4
    assert data["destinations"]["mounted"]["configured"]
    assert not data["destinations"]["s3"]["configured"]
    assert send("cleanup", csrf_token="invalid").status_code == 403
    policy = data["policy"]
    for changes in ({"warn": 85}, {"interval": 0}, {"prefix": "../jobs"}, {"rules": {}}):
        assert send("save", policy=json.dumps({**policy, **changes})).status_code == 422
    policy["rules"]["public"]["action"] = "archive"
    assert send("save", policy=json.dumps({**policy, "backend": "s3"})).status_code == 409
    assert send("save", policy=json.dumps(policy)).status_code == 200
    assert send("preview").status_code == 409
    assert send("restore", revision=2, archive_id="invalid").status_code == 409
    assert send("cleanup", revision=2).status_code == 200
    assert send("preview", revision=2).status_code == 409
    worker.once()
    data = admin.get(API).json()
    assert data["runs"][0]["action"] == "cleanup"
    assert data["runs"][0]["status"] == "completed"
    assert data["inventory"]["revision"] == 2
    with SessionLocal() as db:
        assert set(db.scalars(select(AuditEvent.action).where(AuditEvent.action.like("storage.%")))) == {
            "storage.save", "storage.cleanup"}
        db.get(storage.StorageState, 1).heartbeat = utcnow() - timedelta(minutes=5)
        db.commit()
    assert send("cleanup", revision=2).status_code == 409


@pytest.mark.parametrize("failure", ["failed", "partial"])
def test_scheduler_retries_first_preview_before_automatic_cleanup(configured, monkeypatch, failure):
    calls = []
    def simulate(db, *, preview):
        calls.append(preview)
        if len(calls) == 1:
            if failure == "failed":
                raise OSError("Unavailable storage")
            return {"failed": 1}
        return {"failed": 0}

    monkeypatch.setattr(worker, "sweep", simulate)
    monkeypatch.setattr(worker, "disks", lambda: [dict(percent=96)])
    with SessionLocal() as db:
        worker.tick(db)
        state = db.get(storage.StorageState, 1)
        assert state.last_run is None
        assert db.scalar(select(storage.StorageRun)).status == failure
        worker.tick(db)
        assert calls == [True]
        state.next_run = utcnow() - timedelta(minutes=1)
        db.commit()
        worker.tick(db)
        assert calls == [True, True]
        state.last_run = utcnow() - timedelta(minutes=2)
        db.commit()
        worker.tick(db)
        assert calls == [True, True, False]


def test_pressure_increases_frequency_and_recovers_interrupted_runs(configured, monkeypatch):
    worker.once()
    with SessionLocal() as db:
        for used, minutes in ((74, 60), (85, 5), (94, 5), (95, 1), (50, 60)):
            monkeypatch.setattr(worker, "disks", lambda: [dict(percent=used)])
            worker.tick(db)
            state = db.get(storage.StorageState, 1)
            assert worker.aware(state.next_run) - worker.aware(state.last_run) == timedelta(minutes=minutes)
        interrupted = storage.StorageRun(action="preview", actor="test", status="running")
        db.add(interrupted)
        state.last_run = utcnow() - timedelta(hours=2)
        db.commit()
        worker.tick(db)
        assert interrupted.status == "failed"
        assert interrupted.finished_at
        assert db.scalar(select(storage.StorageRun).where(storage.StorageRun.action == "cleanup")).status == "completed"


@pytest.mark.parametrize("mode", ["main", "local"])
def test_isolated_worker_uses_current_image_and_only_its_own_secrets(mode):
    yaml = pytest.importorskip("yaml")
    root = Path(__file__).resolve().parents[2]
    services = yaml.safe_load((root / f"templates/compose.{mode}.yaml").read_text(encoding="utf-8-sig"))["services"]
    service = services["cleanup-worker"]
    assert service["image"] == services["portal"]["image"]
    assert service["command"] == ["python", "-m", "app.cleanup_worker"]
    assert set(service["depends_on"]) == {"db"}
    assert service["read_only"] and service["cap_drop"] == ["ALL"]
    assert set(service["cap_add"]) == {"DAC_OVERRIDE", "CHOWN"}
    assert "CATS_CONFIG_ENCRYPTION_KEY" not in service["environment"]
    assert services["portal"]["environment"]["CATS_STORAGE_WORKER_ENABLED"] == "true"
    assert all("CATS_ARCHIVE_S3_SECRET_KEY" not in (s.get("environment") or {}) for key, s in services.items()
               if key != "cleanup-worker")
