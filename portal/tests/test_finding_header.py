"""Scoped findings requests with distinct service metadata, on SQLite or PostgreSQL."""
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models import PortalSetting, Service, ServiceArchiveEvent, User, WorkflowRequest, utcnow
from app.poam_compliance import SETTING, service_policy_enabled
from app.service_tab_queries import findings_header, header_evidence
from test_portal import add_user, ingest, new_client, setup_function  # noqa: F401


def test_findings_header_and_effective_export_policy_are_service_scoped():
    admin = new_client()
    assert ingest(admin, "first-scan", ["CVE-2026-0001"]).status_code == 201
    assert ingest(admin, "second-scan", ["CVE-2026-0002"], service_id="other-service").status_code == 201
    with SessionLocal() as db:
        first = db.scalar(select(Service).where(Service.service_key == "payments-service"))
        second = db.scalar(select(Service).where(Service.service_key == "other-service"))
        first_id, second_id, group_id = first.id, second.id, first.groups[0].id
        second.groups = []
        timestamp = utcnow()
        for action in ("archive", "restore"):
            db.add(ServiceArchiveEvent(service_id=first.id, action=action, created_at=timestamp,
                                       reason="test", performed_by="admin"))
            db.flush()
        db.add(WorkflowRequest(service_id=first.id, request_type="archive", justification="test",
            requested_by_id=db.scalar(select(User.id).where(User.username == "admin"))))
        db.commit()

        def policies():
            return dict(db.execute(select(Service.id, service_policy_enabled())).all())

        assert policies() == {first_id: False, second_id: False}
        db.add(PortalSetting(key=SETTING, value="true"))
        db.flush()
        assert policies() == {first_id: True, second_id: True}
        db.add(PortalSetting(group_id=group_id, key=f"group:{group_id}:{SETTING}", value="false"))
        db.commit()
        assert policies() == {first_id: False, second_id: True}
        db.expunge_all()

        first = findings_header(db, select(Service).where(Service.id == first_id))
        second = findings_header(db, select(Service).where(Service.id == second_id))
        assert first.archive_pending and not second.archive_pending
        assert first.ServiceArchiveEvent.action == "restore" and second.ServiceArchiveEvent is None
        assert first.Execution.execution_key == "first-scan" and second.Execution.execution_key == "second-scan"
        assert "raw_payload" not in vars(first.Execution) and "raw_payload" not in vars(second.Execution)
        assert [group.id for group in first.Service.groups] == [group_id] and second.Service.groups == []
        with pytest.raises(ValueError, match="different service"):
            header_evidence(db, second.Service, header=first)

    add_user("first-reader", "Service Manager", first_id)
    add_user("second-reader", "Service Manager", second_id)
    one, two = new_client("first-reader"), new_client("second-reader")
    for view in ("raw", "simplified"):
        first = f"/services/payments-service?findings_view={view}"
        second = f"/services/other-service?findings_view={view}"
        assert one.get(first).status_code == 200
        assert two.get(first).status_code == 403
        assert two.get(second).status_code == 200
        assert one.get(second).status_code == 403
