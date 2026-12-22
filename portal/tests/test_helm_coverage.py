"""Regression tests across scanner report ingestion, reviewer evidence and release admission."""
from datetime import datetime, timedelta, timezone
import json
import tarfile

import pytest
from sqlalchemy import select

from app import cyber_approval_evidence
from app.execution_summaries import payload_digest
from app.helm_assessment_sources import retained_tree_digest
from app.helm_coverage import bind_job_handoff, coverage_gaps, public_assessments
from app.main import _current_removable_evidence_keys, _missing_evidence_key
from app.models import Execution, Finding, Service
from test_cyber_approval_evidence import seeded
from test_portal import SessionLocal, new_client, payload, pipeline_headers, setup_function


IMAGE = "registry.example/app:1"


def receipt(**updates):
    return {
        "chart": "app", "status": "exact", "complete": True, "coverage": "complete",
        "synthetic_paths": [], "images": [{"reference": IMAGE, "source": "exact_render", "path": "rendered"}],
        **updates,
    }


@pytest.mark.parametrize("row,scanned", [
    (receipt(status="assessment", synthetic_paths=["existingSecret"]), [IMAGE]),
    (receipt(status="static", coverage="partial", complete=False), [IMAGE]),
    (receipt(), []),
])
def test_ingest_partial_discovery_is_idempotent_and_preserves_posture(row, scanned):
    client = new_client()
    now = datetime.now(timezone.utc)
    previous = payload("baseline", now, ["CVE-BASELINE"])
    path = "/api/v1/pipeline-results"
    assert client.post(path, json=previous, headers=pipeline_headers).status_code == 201
    body = payload("configured", now + timedelta(minutes=1), [])
    body.update(sbom_images=scanned, service_overview={"helm_assessments": [row]})
    assert client.post(path, json=body, headers=pipeline_headers).status_code == 201
    replay = client.post(path, json=body, headers=pipeline_headers)
    assert replay.status_code == 201 and replay.json()["duplicate"]
    with SessionLocal() as db:
        execution = db.scalar(select(Execution).where(Execution.execution_key == "configured"))
        assert not execution.complete and not execution.raw_payload["complete"]
        assert db.scalar(select(Finding).where(Finding.cve == "CVE-BASELINE")).active
        overview = execution.raw_payload["service_overview"]
        gap, = coverage_gaps(overview)
        assert gap["item"] == "app"
        assert _missing_evidence_key(gap) not in _current_removable_evidence_keys(execution.raw_payload, False)
        if not scanned:
            assert public_assessments(overview)[0]["unscanned_images"] == [IMAGE]


@pytest.mark.parametrize("change,ready", [("none", True), ("chart", False), ("sbom", False), ("temporary", False)])
def test_private_render_release_binds_original_chart_content_and_handoff(change, ready):
    seeded()
    with SessionLocal() as db:
        execution = db.scalar(select(Execution))
        body = json.loads(json.dumps(execution.raw_payload))
        files = body["helm_source_files"]
        chart_files = {key.removeprefix("app/"): content for key, content in files.items()}
        identity = dict(name="app", version="1.0.0", digest=retained_tree_digest(chart_files))
        row = receipt(private_operator_values=True, chart_identity=identity)
        body["service_overview"].update(rendered_resources=[], helm_assessments=[row])
        body["sbom_images"] = [IMAGE]
        if change == "chart":
            files["app/values.yaml"] += "# modified after rendering\n"
        elif change == "sbom":
            body["sbom_images"] = []
        elif change == "temporary":
            row["synthetic_paths"] = ["existingSecret"]
        execution.raw_payload = body
        execution.payload_digest = payload_digest(body)
        db.commit()
        decision = cyber_approval_evidence.readiness(db, db.scalar(select(Service)))
        assert decision["ready"] is ready, decision["blockers"]


def test_release_packages_original_archive_members_and_checks_retained_projection(tmp_path):
    originals = {
        "Chart.yaml": b"apiVersion: v2\nname: app\nversion: 1.0.0\n",
        "values.yaml": b"\xef\xbb\xbfimage: internal/app:1\r\n",
        "values.schema.json": b'{"type":"object"}',
        "assets/start.bin": b"\x00\xff\x01",
        "templates/pod.yaml": b"# original\n",
    }
    source = tmp_path / "source.tgz"
    cyber_approval_evidence._package_chart({"name": "app", "sources": originals}, source)
    files = {"app/Chart.yaml": originals["Chart.yaml"].decode(), "app/values.yaml": "image: internal/app:1\r\n"}
    chart, = cyber_approval_evidence._charts(files, original_archive=source, verify_tree=True)
    assert chart["tree_digest"] == retained_tree_digest(originals)
    rebuilt = tmp_path / "package.tgz"
    cyber_approval_evidence._package_chart(chart, rebuilt)
    with tarfile.open(rebuilt) as archive:
        assert {m.name.removeprefix("app/"): archive.extractfile(m).read() for m in archive} == originals
    files["app/values.yaml"] = "image: another/app:1\n"
    with pytest.raises(ValueError, match="differs"):
        cyber_approval_evidence._charts(files, original_archive=source, verify_tree=True)


def test_discovery_admission_keeps_immutable_inventory_when_image_worker_omits_charts():
    admitted = receipt()
    overview = {}
    bind_job_handoff(overview, {"definition_context": {"helm_assessments": [admitted]}}, [])
    assert coverage_gaps(overview) and overview["helm_assessments"][0]["unscanned_images"] == [IMAGE]
    assert admitted["complete"] and "unscanned_images" not in admitted


def test_new_chart_job_with_no_render_receipt_never_claims_full_coverage():
    overview = {}
    bind_job_handoff(overview, {"helm_assessment_required": True}, [IMAGE])
    assert overview["helm_assessments"][0]["coverage"] == "unsuccessful"
    assert coverage_gaps(overview)


def test_public_projection_only_carries_diagnostics_and_override_paths():
    private = "private-input-canary"
    row = receipt(stdout=private, stderr=private, chart_identity={"name": "app", "value": private},
                  diagnostics=[dict(reason="required_values", template="templates/pod.yaml", line=4,
                                    value_paths=["existingSecret"], raw_error=private, message=private),
                               dict(reason="required_values", message="A Cluster name is required!")],
                  overrides={"layers": [dict(source="values_file", paths=["existingSecret"], value=private)]})
    public, = public_assessments({"helm_assessments": [row]})
    assert private not in json.dumps(public)
    assert public["diagnostics"][0]["line"] == 4
    assert public["diagnostics"][1]["message"] == "A Cluster name is required!"
    assert public["layers"] == [{"source": "values_file", "paths": ["existingSecret"]}]
