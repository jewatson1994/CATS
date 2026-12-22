"""Attach retained temporary scan results after choosing a destination in the UI."""
import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app import main
from app.auth import AuthContext
from app.models import Execution, Finding, Service, ServiceImage
from app.oci_compliance import payload_covers_image
from test_portal import setup_function, new_client, payload, pipeline_headers, SessionLocal


@pytest.fixture
def completed_scan(monkeypatch, tmp_path):
    client = new_client()
    monkeypatch.setattr(AuthContext, "accessible_service_ids", lambda self, permission: {1})
    monkeypatch.setattr(AuthContext, "has", lambda self, permission, service_id=None: True)
    now = datetime.now(timezone.utc)
    baseline = payload("before-manual-ingest", now - timedelta(days=1), ["CVE-OLD"])
    baseline["service"]["version"] = "1.0"
    assert client.post("/api/v1/pipeline-results", json=baseline, headers=pipeline_headers).status_code == 201
    job_id = "completed-temporary-scan"
    output = tmp_path / job_id / "output"
    output.mkdir(parents=True)
    (output / "portal-result.json").write_text(json.dumps(payload("temporary", now, ["CVE-NEW"])), encoding="utf-8")
    monkeypatch.setattr(main, "PUBLIC_JOB_ROOT", tmp_path)
    main.PUBLIC_JOBS[job_id] = {"job_id": job_id, "status": "complete", "owner_user_id": 1,
                               "image_list": "registry/payments:2", "ingest_scope": "auto"}
    yield client, f"/api/public/jobs/{job_id}/ingest"
    client.close()


def test_index_scan_reconciles_only_the_scanned_platform(completed_scan, tmp_path):
    client, url = completed_scan
    job_id = "completed-temporary-scan"
    repository = "registry.example/app"
    index, digest, sibling = ("sha256:" + letter * 64 for letter in "abc")
    requested, child = repository + "@" + index, repository + "@" + digest
    before = payload("two-platforms", datetime.now(timezone.utc) - timedelta(hours=1), ["CVE-A", "CVE-B"])
    before["service"]["version"] = "1.0"
    before["findings"][0]["image"] = child
    before["findings"][1]["image"] = repository + "@" + sibling
    assert client.post("/api/v1/pipeline-results", json=before, headers=pipeline_headers).status_code == 201

    main.PUBLIC_JOBS.update_job(job_id, {"image_list": requested})
    path = tmp_path / job_id / "output" / "portal-result.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data.update(findings=[], sbom_images=[child], service_overview={"images": [{
        "image": child, "digest": digest, "platform": "linux/amd64", "media_type": "application/vnd.oci.image.manifest.v1+json",
        "index_digest": index, "requested_reference": requested}]})
    path.write_text(json.dumps(data), encoding="utf-8")
    response = client.post(url, params={"service_id": "payments-service"})
    assert response.status_code == 200, response.text
    with SessionLocal() as db:
        execution = db.scalar(select(Execution).where(Execution.execution_key == "public:" + job_id))
        assert execution.scan_scope == "image" and execution.scope_image == child
        assert payload_covers_image(execution.raw_payload, repository, digest)
        assert not payload_covers_image(execution.raw_payload, repository, index)
        assert set(db.scalars(select(ServiceImage.image_digest).where(
            ServiceImage.image_reference == repository))) == {digest, sibling}
        active = {row.cve for row in db.scalars(select(Finding)) if row.active}
        assert active == {"CVE-B"}


def test_index_scope_requires_matching_request_and_single_platform_sbom():
    index, digest = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    parent, child = "registry.example/app@" + index, "registry.example/app@" + digest
    row = {"image": child, "digest": digest, "index_digest": index, "requested_reference": parent}
    data = {"service_overview": {"images": [row]}, "sbom_images": [child]}
    with pytest.raises(ValueError):
        main._scanned_scope_image("registry.example/other@" + index, data)
    with pytest.raises(ValueError):
        main._scanned_scope_image(parent, {**data, "sbom_images": [child, parent]})


def test_manual_ingest_rechecks_expiry_after_waiting_for_cleanup(completed_scan, monkeypatch):
    client, url = completed_scan
    authorize = main._authorized_public_job

    def expire_after_authorization(job_id, auth, request):
        job = authorize(job_id, auth, request)
        main.PUBLIC_JOBS.update_job(job_id, {"files_expired": True})
        return job

    monkeypatch.setattr(main, "_authorized_public_job", expire_after_authorization)
    response = client.post(url, params={"service_id": "payments-service"})
    assert response.status_code == 409 and "expired" in response.json()["detail"]
    with SessionLocal() as db:
        assert len(list(db.scalars(select(Execution)))) == 1


def test_completed_scan_uses_selected_version_and_scope_and_retries_without_duplicates(completed_scan):
    client, url = completed_scan
    params = {"service_id": "payments-service", "service_version": " 2.0 ", "scan_scope": "service"}
    response = client.post(url, params=params)
    assert response.status_code == 200, response.text
    assert response.json()["accepted"] and not response.json()["duplicate"]
    with SessionLocal() as db:
        service = db.scalar(select(Service))
        assert service.current_version.version == "2.0"
        execution = db.scalar(select(Execution).where(Execution.execution_key == "public:completed-temporary-scan"))
        assert execution.service_id == service.id
        assert execution.service_version.version == "2.0" and execution.scan_scope == "service"
        assert {row.cve: row.active for row in db.scalars(select(Finding))} == {"CVE-OLD": False, "CVE-NEW": True}
    repeated = client.post(url, params=params)
    assert repeated.status_code == 200 and repeated.json()["duplicate"]
    changed = client.post(url, params={**params, "service_version": "3.0"})
    assert changed.status_code == 409
    with SessionLocal() as db:
        assert len(list(db.scalars(select(Execution)))) == 2
        assert db.scalar(select(Service)).current_version.version == "2.0"


@pytest.mark.parametrize("version", ["", "   ", "x" * 121, "2.0\ninvalid"])
def test_invalid_selected_version_does_not_change_service(completed_scan, version):
    client, url = completed_scan
    response = client.post(url, params={"service_id": "payments-service", "service_version": version})
    assert response.status_code == 422
    with SessionLocal() as db:
        assert db.scalar(select(Service)).current_version.version == "1.0"
        assert len(list(db.scalars(select(Execution)))) == 1
