from datetime import timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session
from starlette.requests import Request

from app import main
from app.database import Base
from app.models import (Service, ServiceArtifact, ServiceArtifactRevision, DeploymentValidationRun,
                        Execution, ServiceChartAssessmentValues, ServiceImage, utcnow)


def test_artifacts_route_loads_latest_revision_and_validation_only(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    now = utcnow()
    monkeypatch.setattr(main, "configuration_for_service", lambda *args: main.CONFIG_DEFAULTS)
    monkeypatch.setattr(main, "page_context", lambda auth, **context: context)
    monkeypatch.setattr(main.templates, "TemplateResponse", lambda request, name, context: context)
    with Session(engine) as db:
        service = Service(service_key="artifacts", name="Artifacts"); db.add(service); db.flush()
        artifact = ServiceArtifact(service_id=service.id, artifact_type="helm", artifact_name="Chart")
        db.add(artifact); db.flush()
        for number in range(100):
            revision = ServiceArtifactRevision(artifact_id=artifact.id, revision_number=number,
                files={"Chart.yaml": str(number)}, checksum=str(number))
            db.add(revision); db.flush()
            for attempt in range(3):
                db.add(DeploymentValidationRun(service_id=service.id, artifact_revision_id=revision.id,
                    run_key=f"{number}-{attempt}", status="VERIFIED" if attempt == 2 else "ERROR",
                    created_at=now+timedelta(seconds=attempt)))
            db.add(Execution(service_id=service.id, execution_key=f"scan-{number}",
                scanned_at=now+timedelta(minutes=number), complete=True, scan_scope="service",
                raw_payload={"artifact_type":"helm", "helm_source_files":{"Chart.yaml":str(number)}}))
        db.add_all([
            Execution(service_id=service.id, execution_key="empty-newer", scanned_at=now+timedelta(days=1),
                complete=True, scan_scope="service", raw_payload={"artifact_type":"helm", "helm_source_files":{}}),
            Execution(service_id=service.id, execution_key="image-newer", scanned_at=now+timedelta(days=2),
                complete=True, scan_scope="image", raw_payload={"artifact_type":"helm", "helm_source_files":{"Chart.yaml":"excluded"}}),
        ])
        db.add(ServiceImage(service_id=service.id, image_reference="image:tag", image_digest="digest"))
        db.commit(); db.expunge_all()
        statements = []
        event.listen(engine, "before_cursor_execute", lambda *args: statements.append(args[2]))
        request = Request({"type":"http", "method":"GET", "path":"/", "query_string":b"", "headers":[]})
        result = main.service_detail("artifacts", request, artifacts=True, db=db,
            auth=SimpleNamespace(has=lambda *args: True))
        assert result["original_files"] == {"Chart.yaml":"99"}
        assert len(result["artifact_rows"]) == 1
        row = result["artifact_rows"][0]
        assert row["revision"].revision_number == 99
        assert row["validation"]["run_key"] == "99-2"
        assert row["validation"]["key"] == "validated"
        assert len(result["image_inventory"]) == 1
        assert sum(isinstance(item, ServiceArtifactRevision) for item in db.identity_map.values()) == 1
        assert not any(isinstance(item, DeploymentValidationRun) for item in db.identity_map.values())
        assert sum(isinstance(item, Execution) for item in db.identity_map.values()) <= 2
        assert "revisions" not in row["artifact"].__dict__
        assert len(statements) < 20


@pytest.mark.parametrize("can_scan", [True, False])
def test_artifact_tab_limits_profile_visibility_to_scannable_charts(monkeypatch, can_scan):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    monkeypatch.setattr(main, "configuration_for_service", lambda *args: main.CONFIG_DEFAULTS)
    monkeypatch.setattr(main, "page_context", lambda auth, **context: context)
    monkeypatch.setattr(main.templates, "TemplateResponse", lambda request, name, context: context)
    with Session(engine) as db:
        local = Service(service_key="local", name="Local")
        other = Service(service_key="other", name="Other")
        db.add_all([local, other])
        db.flush()
        service_id = local.id
        for service, name, status, digest in [
            (local, "simple", "active", None), (local, "binary", "active", "a" * 64),
            (local, "removed", "removed", "b" * 64), (other, "external", "active", "c" * 64),
        ]:
            artifact = ServiceArtifact(service_id=service.id, artifact_name=name, artifact_type="helm_chart",
                                       lifecycle_status=status)
            db.add(artifact)
            db.flush()
            db.add(ServiceChartAssessmentValues(artifact_id=artifact.id, ciphertext="private-canary",
                                                required_archive_digest=digest))
        db.commit()
        db.expunge_all()
        statements = []
        event.listen(engine, "before_cursor_execute", lambda *args: statements.append(args[2]))
        request = Request({"type": "http", "method": "GET", "path": "/", "query_string": b"", "headers": []})
        def has(permission, scope=None):
            return permission != "scan.ingest" or (scope == service_id and can_scan)

        result = main.service_detail("local", request, artifacts=True, db=db, auth=SimpleNamespace(has=has))
        flags = {row["artifact"].artifact_name: (row["assessment_saved"], row["assessment_archive_required"])
                 for row in result["artifact_rows"]}
        assert flags == {"simple": (can_scan, False), "binary": (can_scan, can_scan), "removed": (False, False)}
        profile_queries = [sql for sql in statements if "service_chart_assessment_values" in sql]
        assert len(profile_queries) == int(can_scan)
        assert all("ciphertext" not in sql.lower() and "join" in sql.lower() for sql in profile_queries)
