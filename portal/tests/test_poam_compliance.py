from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import select, update

from test_portal import (SessionLocal, add_user, csrf, ingest, new_client, page_data, payload,
                         pipeline_headers, setup_function)
from test_oci_compliance import NOW, PIN, POLICY, finding, local, payload as image_payload
from app import dashboard_portfolio, finding_classification, main, oci_compliance, poam_compliance, service_posture
from app.execution_summaries import payload_digest
from app.models import (Finding, FindingObservation, Group, PoamEntry, PolicyFinding, PortalSetting,
                        Service, User, WorkflowRequest)
from app.purpose_exports import _poam_rows
from app.service_exports import _service_findings_book


def save(client, mode, group=None):
    query = f"?group_id={group}" if group else ""
    return client.post("/admin/poam-policy" + query, follow_redirects=False, data={
        "csrf_token": csrf(client), "group_id": group or "", poam_compliance.SETTING: mode})


def test_global_group_and_inherited_poam_settings():
    admin = new_client()
    assert ingest(admin).status_code == 201
    with SessionLocal() as db:
        service = db.scalar(select(Service))
        group_id, service_id = service.groups[0].id, service.id
        assert main.configuration_for_service(db, service)[poam_compliance.SETTING] == "false"
    assert save(admin, "inherit").status_code == 422
    assert save(admin, "yes", group_id).status_code == 422
    assert save(admin, "true").status_code == 303
    assert save(admin, "false", group_id).status_code == 303
    data = page_data(admin.get(f"/admin/general-policy?group_id={group_id}"))
    assert data["global_poam_policy"] == "true" and data["group_poam_policy"] == "false"
    with SessionLocal() as db:
        service = db.get(Service, service_id)
        assert main.configuration_for_service(db, service)[poam_compliance.SETTING] == "false"
        assert main.configurations_for_services(db, [service])[service_id][poam_compliance.SETTING] == "false"
    assert save(admin, "inherit", group_id).status_code == 303
    with SessionLocal() as db:
        assert main.configuration_for_service(db, db.get(Service, service_id))[poam_compliance.SETTING] == "true"
    add_user("manager", "Service Manager", service_id)
    manager = new_client("manager")
    assert save(manager, "false").status_code == 403
    assert save(manager, "false", group_id).status_code == 403


def test_reviewed_poams_apply_to_live_classified_dashboard_and_report_readers_until_due(monkeypatch):
    admin = new_client()
    stamp = datetime.now(timezone.utc)
    data = payload("scan", stamp - timedelta(days=120), ["CVE-2026-1234"])
    data["policy_findings"] = [{"finding": "KSV014", "fingerprint": "ksv014", "severity": "High"}]
    assert admin.post("/api/v1/pipeline-results", json=data, headers=pipeline_headers).status_code == 201
    with SessionLocal() as db:
        sid = db.scalar(select(Service.id))
        fid = db.scalar(select(Finding.id))
        pid = db.scalar(select(PolicyFinding.id))
        group_id = db.get(Service, sid).groups[0].id
    add_user("manager", "Service Manager", sid)
    manager = new_client("manager")
    due = stamp + timedelta(minutes=30)
    for path in (f"/findings/{fid}/poams", f"/policy-findings/{pid}/poams"):
        response = manager.post(path, follow_redirects=False, data={
            "title": "Patch image", "remediation": "Redeploy", "csrf_token": csrf(manager), "due_date": due.isoformat()})
        assert response.status_code == 303, response.text
    with SessionLocal() as db:
        requests = list(db.scalars(select(WorkflowRequest.id).where(WorkflowRequest.request_type == "poam")))
        assert len(requests) == 2
        assert poam_compliance.approved_poams(db, sid, stamp) == ({}, {})
    add_user("cyber", "Cybersecurity")
    cyber = new_client("cyber")
    for wid in requests:
        assert cyber.post(f"/requests/{wid}/review", follow_redirects=False, data={
            "csrf_token": csrf(cyber), "decision": "approved"}).status_code == 303
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        service = db.get(Service, sid)
        assert not main.service_view(service, now, main.configuration_for_service(db, service))["compliant"]
    assert save(admin, "true", group_id).status_code == 303
    with SessionLocal() as db:
        service = db.get(Service, sid)
        base = main.get_configuration(db)
        cfg = main.configuration_for_service(db, service)
        configs = {sid: cfg}
        assert service_posture.valid_until(db, [sid], configs.values(), now)[sid] == due
        assert finding_classification.refresh(db.get_bind(), sid, now, configuration=cfg, full=True)
        for instant, compliant in ((now, True), (due, False)):
            view = main.service_view(service, instant, cfg)
            assert view["compliant"] is compliant
            assert not view["excepted"] and not view["policy_excepted"]
            assert len(view["approved_poams"]) == len(view["approved_policy_poams"]) == int(compliant)
            risk = dict(cfg, compliance_mode="risk_based", minimum_severity="High")
            assert main.service_view(service, instant, risk)["compliant"] is compliant
            auth = SimpleNamespace(accessible_service_ids=lambda _: None)
            detailed, _ = main.service_overview_rows_detailed(db, auth, instant, base)
            aggregated, _ = main.service_overview_rows_aggregated(db, auth, instant, base, [service], configs)
            for row in (detailed[0], aggregated[0]):
                assert row["compliant"] is compliant
                assert len(row["noncompliant"]) == len(row["policy_noncompliant"]) == int(not compliant)
            portfolio = dashboard_portfolio.compute_rows(db, [service], configs, base, instant)[sid]
            assert portfolio["noncompliant"] == int(not compliant)
            assert (portfolio["status"] != "RED") is compliant
            _, _, failing = finding_classification.predicates(configs, instant)
            assert db.scalar(select(failing).select_from(finding_classification.FC)) is not compliant
        rows = list(_service_findings_book(service.service_key, db).active.values)[1:]
        assert len(rows) == 2 and all(row[-1] == "Cyber-approved POA&M" for row in rows)
        assert {row["effective_disposition"] for row in _poam_rows(db, service)} == {"Cyber-approved POA&M"}
        # A delayed worker must never serve stale relief beyond its deadline,
        # or after a setting is disabled while the old approval is still valid.
        assert service_posture.rebuild(db.get_bind(), "services", [sid], now=now)
        stored, _ = service_posture._load(db, "services", [sid], configs, now)
        assert stored[sid]["compliant"]
        with monkeypatch.context() as patch:
            patch.setattr(service_posture, "background_enabled", lambda _: True)
            patch.setattr(service_posture, "schedule", lambda *args, **kwargs: None)
            patch.setattr(service_posture, "sync_limit", lambda: 0)
            for current, instant in ((configs, due), ({sid: base}, now)):
                stored, meta = service_posture._load(db, "services", [sid], current, instant)
                assert not stored and meta["preparing"] == 1
    for kind, key in (("vulnerability", "findings"), ("configuration", "policy_findings")):
        page = page_data(manager.get(f"/services/payments-service?finding_type={kind}&finding_state=active"))
        row = page[key][0]
        assert row["active"] and row["approved_poam"]["id"] and row["exception"] is None


@pytest.fixture
def reviewed(local):
    db = local.db
    owner, cyber = (User(username=name, display_name=name) for name in ("owner", "cyber"))
    db.add_all([owner, cyber])
    raw = image_payload(findings=[finding()])
    local.scan.raw_payload = raw
    local.scan.payload_digest = payload_digest(raw)
    item = Finding(service_id=local.service.id, cve=finding()["cve"], severity="Critical",
                   first_seen=NOW, episode_started=NOW, last_seen=NOW)
    db.add(item)
    db.flush()
    observation = FindingObservation(finding_id=item.id, execution_id=local.scan.id, image=finding()["image"],
                                     image_digest=PIN, evidence={})
    plan = PoamEntry(service_id=local.service.id, item_type="vulnerability", finding_id=item.id,
                     title="Patch", description="Update", remediation="Redeploy", status="active",
                     created_by_id=owner.id, approved_by_id=cyber.id, approved_at=NOW, due_date=NOW + timedelta(days=1))
    db.add_all([observation, plan])
    db.flush()
    review = WorkflowRequest(request_type="poam", service_id=local.service.id, finding_id=item.id,
                             poam_id=plan.id, requested_by_id=owner.id, reviewed_by_id=cyber.id,
                             reviewed_at=NOW, status="approved", justification="Approved by Cyber")
    db.add(review)
    db.commit()
    local.review, local.item, local.plan, local.observation = review, item, plan, observation
    return local


def test_only_the_approved_scope_and_episode_qualify(reviewed):
    db, plan, review = reviewed.db, reviewed.plan, reviewed.review
    sid = reviewed.service.id
    other = Service(service_key="other", name="Other")
    db.add(other)
    db.flush()
    for obj, attr, invalid in (
        (plan, "status", "pending_approval"), (plan, "status", "revoked"), (plan, "status", "completed"),
        (plan, "item_type", "configuration"), (plan, "service_id", other.id), (plan, "due_date", None),
        (plan, "approved_at", None), (plan, "approved_by_id", None), (plan, "due_date", NOW),
        (plan, "service_version", "other"), (review, "status", "pending"), (review, "service_id", other.id),
        (review, "reviewed_by_id", review.requested_by_id), (review, "finding_id", None),
        (review, "reviewed_at", NOW - timedelta(days=1)), (reviewed.item, "active", False),
        (reviewed.item, "episode_started", NOW + timedelta(minutes=1)),
    ):
        original = getattr(obj, attr)
        setattr(obj, attr, invalid)
        db.flush()
        assert poam_compliance.approved_poams(db, sid, NOW + timedelta(hours=1)) == ({}, {}), attr
        setattr(obj, attr, original)
        db.flush()
    assert poam_compliance.approved_poams(db, sid, NOW - timedelta(seconds=1)) == ({}, {})
    plan.service_version = "1.0"
    reviewed.service.manual_version = "1.0"
    db.flush()
    assert poam_compliance.approved_poams(db, sid, NOW) == ({reviewed.item.id: plan}, {})
    assert poam_compliance.approved_poams(db, sid, NOW, version=None) == ({}, {})
    assert poam_compliance.approved_poams(db, sid, NOW, version="1.0") == ({reviewed.item.id: plan}, {})


def test_oci_severity_requires_opt_in_and_matching_observations(reviewed):
    db = reviewed.db
    group = Group(name="Team")
    reviewed.service.groups.append(group)
    db.commit()
    def check(instant=NOW):
        return oci_compliance.authorize_compliance(db, reviewed.mapping, PIN, POLICY, instant)
    assert check().reason == "compliance_blocked_severity"
    setting = PortalSetting(key=main.scoped_setting_key(poam_compliance.SETTING, group.id),
                            group_id=group.id, value="true")
    db.add(setting)
    db.commit()
    decision = check()
    assert decision.allowed and decision.effective_policy[poam_compliance.SETTING]
    assert check(NOW + timedelta(days=1)).reason == "compliance_blocked_severity"
    reviewed.observation.image = "unrelated"
    db.commit()
    assert check().reason == "compliance_blocked_severity"
    reviewed.observation.image = finding()["image"]
    db.flush()
    # A long-lived pull session must pick up a policy change from another writer.
    assert setting.value == "true"
    db.execute(update(PortalSetting).where(PortalSetting.id == setting.id).values(value="false"),
               execution_options={"synchronize_session": False})
    assert check().reason == "compliance_blocked_severity"
