import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location("retain_helm", Path(__file__).parents[1] / "scripts" / "retain-helm-render-settings.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_exact_instances_and_value_order_survive_report(tmp_path):
    metadata = tmp_path / "helm-image-rendered"
    metadata.mkdir()
    entry = {"render_chart_root": str(tmp_path / "charts" / "app"), "release": "alpha", "namespace": "prod",
             "values": ["charts/base.yaml", "charts/override.yaml"], "set": {"feature": "false"}, "include_crds": False}
    (metadata / "alpha.chart.json").write_text(json.dumps(entry))
    (metadata / "beta.chart.json").write_text(json.dumps({**entry, "release": "beta"}))
    duplicate = tmp_path / "helm-rendered"
    duplicate.mkdir()
    (duplicate / "alpha.chart.json").write_text(json.dumps(entry))
    overview = tmp_path / "overview.json"
    overview.write_text("{}")
    module.retain(tmp_path, overview)
    settings = json.loads(overview.read_text())["helm_render_settings"]
    assert len(settings) == 2
    assert settings[0] == {"chart_root": "app", "release": "alpha", "namespace": "prod",
        "values": ["base.yaml", "override.yaml"], "set": ["feature=false"], "include_crds": False}
    assert settings[1]["release"] == "beta"


def test_freeform_and_private_file_settings_are_omitted_from_reports(tmp_path):
    directory = tmp_path / "helm-image-rendered"
    directory.mkdir()
    instance = {"render_chart_root": "charts/app", "release": "app", "namespace": "default"}
    for index, inputs in enumerate([
        {"set": {"metadata": "private-marker", "enabled": True}},
        {"set": {"credential": False}},
        {"values": [".cats-helm-graph/inline-values/private-marker.yaml"]},
    ]):
        (directory / f"{index}.chart.json").write_text(json.dumps({**instance, **inputs}))
    overview = tmp_path / "overview.json"
    overview.write_text(json.dumps({"helm_render_settings": [{"set": ["metadata=private-marker"]}]}))
    module.retain(tmp_path, overview)
    assert "helm_render_settings" not in json.loads(overview.read_bytes())
    assert "private-marker" not in overview.read_text()


def test_different_render_configurations_between_phases_are_partial(tmp_path):
    row = {"chart_instance_id": "app", "status": "exact", "coverage": "complete",
           "complete": True, "images": [], "warnings": []}
    for directory, flags in [("helm-image-rendered", {"enabled": False}), ("helm-rendered", {})]:
        (tmp_path / directory).mkdir()
        receipt = {**row, "overrides": {"layers": [{"source": "settings", "flags": flags}]}}
        (tmp_path / directory / "app.assessment.json").write_text(json.dumps(receipt))
    overview = tmp_path / "overview.json"
    overview.write_text("{}")
    module.retain(tmp_path, overview)
    result, = json.loads((tmp_path / "helm-assessments.json").read_bytes())
    assert result["coverage"] == "partial" and not result["complete"]
    assert "assessment_changed_between_phases" in result["warnings"]


def test_discovered_images_require_sboms_even_without_configuration_scan(tmp_path):
    chart = tmp_path / "helm-image-rendered"
    chart.mkdir()
    image = "registry.internal:5000/apps/agent:1"
    assessment = {"chart_instance_id": "app", "status": "exact", "coverage": "complete", "complete": True,
                  "images": [{"reference": image}], "warnings": []}
    (chart / "app.assessment.json").write_text(json.dumps(assessment))
    sboms = tmp_path / "sboms"
    sboms.mkdir()
    (sboms / "app.image").write_text(image)
    overview = tmp_path / "overview.json"
    overview.write_text("{}")
    for document, coverage in [({}, "partial"), ({"artifacts": []}, "complete")]:
        (sboms / "app.json").write_text(json.dumps(document))
        module.retain(tmp_path, overview)
        row, = json.loads((tmp_path / "helm-assessments.json").read_bytes())
        assert row["coverage"] == coverage and row["complete"] == (coverage == "complete")
        assert row.get("unscanned_images", []) == ([image] if coverage == "partial" else [])
