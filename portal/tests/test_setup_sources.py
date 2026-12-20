from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app import daily_security_data as daily, security_data
from app.main import _set_config_value
from app.models import AuditEvent, SecurityDataSource, User
from test_portal import SessionLocal, setup_function


DEFAULTS = dict.fromkeys(security_data.SOURCE_KEYS, "")


def test_setup_validates_every_source_before_writing():
    proposed = {**DEFAULTS, "kev": "https://mirror.example/kev.json"}
    invalid = [
        {"trivy": "https://mirror.example/db"},
        {"trivy": "user:secret@mirror.example/db"},
        {"trivy": "mirror.example:65536/db"},
        {"trivy": "mirror.example"},
        {"trivy": "mirror.example/../db"},
        {"trivy": "mirror.example/db --other"},
        {"grype": "https://[invalid/v6/latest.json"},
        {"grype": "https://mirror.example:port/v6/latest.json"},
        {"epss": "https://mirror.example/feed?key=secret"},
        {"epss": "https://user:secret@mirror.example/feed"},
        {"kev": "https://mirror.example/kev#secret"},
        {"kev": "http://mirror.example/kev.json"},
        {"other": ""},
    ]
    with SessionLocal() as db:
        for sources in [{"kev": ""}, *({**proposed, **bad} for bad in invalid)]:
            with pytest.raises(HTTPException) as exc:
                daily.save_setup_sources(db, None, sources, False, _set_config_value)
            assert exc.value.status_code == 422 and "secret" not in exc.value.detail
        db.flush()
        assert not db.scalar(select(SecurityDataSource))
        assert not db.scalar(select(AuditEvent).where(AuditEvent.action.like("security_data.%")))
        assert daily.enabled(db)


def test_setup_changes_only_selected_mirrors_and_refresh_preference():
    sources = {**DEFAULTS, "kev": "http://localhost:8080/kev.json", "trivy": "mirror.local:5000/team/trivy-db:2"}
    with SessionLocal() as db:
        auth = SimpleNamespace(user=db.scalar(select(User)))
        db.add(SecurityDataSource(key="kev", source=sources["kev"], status="FAILED", failure_reason="offline"))
        db.commit()
        for _ in range(2):
            daily.save_setup_sources(db, auth, sources, False, _set_config_value)
            db.flush()
        failed = db.get(SecurityDataSource, "kev")
        assert (failed.status, failed.failure_reason) == ("FAILED", "offline")
        trivy = db.get(SecurityDataSource, "trivy")
        assert (trivy.source, trivy.status) == (sources["trivy"], "CONFIGURED")
        assert db.get(SecurityDataSource, "epss") is None and db.get(SecurityDataSource, "grype") is None
        assert not daily.enabled(db)
        events = db.scalars(select(AuditEvent).where(AuditEvent.action.like("security_data.%"))).all()
        assert sorted((e.action, e.target_id) for e in events) == [
            ("security_data.automatic_refresh_changed", "global"), ("security_data.source_changed", "trivy")]
        db.rollback()
        assert daily.enabled(db) and db.get(SecurityDataSource, "trivy") is None


def test_single_source_save_and_setup_clear_keep_installed_version():
    with SessionLocal() as db:
        daily.save_source(db, None, "grype", "  http://[::1]:8000/v6/latest.json  ")
        db.flush()
        row = db.get(SecurityDataSource, "grype")
        assert row.source == "http://[::1]:8000/v6/latest.json"
        row.installed_version = "previous"
        row.last_success_at = daily.now()
        row.status, row.failure_reason = "FAILED", "offline"
        db.flush()
        daily.save_setup_sources(db, None, DEFAULTS, True, _set_config_value)
        db.flush()
        assert (row.source, row.status, row.installed_version, row.failure_reason) == ("", "READY", "previous", None)
        assert not db.scalar(select(AuditEvent).where(AuditEvent.action == "security_data.automatic_refresh_changed"))
