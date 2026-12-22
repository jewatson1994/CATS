"""Regression tests for exact, simulated and static offline chart inventory."""
import base64
import copy
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tarfile

import pytest
import yaml

from app.helm_assessment import assess_helm
from app.helm_assessment_rules import MISSING, placeholder
from app.rendering import RendererError, _helm_failure


AGENT = Path(__file__).resolve().parents[2] / "runtime-agent/helm/cats-runtime"
IMAGE = "registry.invalid/work/app@sha256:" + "a" * 64
POD = "apiVersion: v1\nkind: Pod\nmetadata: {name: demo}\nspec:\n  containers:\n    - name: app\n      image: " + IMAGE


def chart(path, template=POD, values=None, **metadata):
    (path / "templates").mkdir(parents=True)
    (path / "Chart.yaml").write_text(yaml.safe_dump(dict(apiVersion="v2", name="demo", version="1.0.0", **metadata)))
    (path / "templates/pod.yaml").write_text(template)
    if values is not None:
        (path / "values.yaml").write_text(yaml.safe_dump(values))
    return path


def native_helm(path, scratch, files=()):
    """Only used on repository-owned fixtures, always without acquisition or installation."""
    exe = shutil.which("helm")
    if not exe:
        pytest.skip("Helm binary unavailable for native fixture test")
    def render(overlay):
        args = [exe, "template", "assessment", str(path)]
        if overlay:
            private = scratch / "temporary-overlay.yaml"
            private.write_text(yaml.safe_dump(overlay))
            args.extend(["-f", str(private)])
        for file in files:
            args.extend(["-f", str(file)])
        result = subprocess.run(args, capture_output=True, text=True, timeout=15)
        if result.returncode:
            raise _helm_failure(result.stderr)
        return {"stdout": result.stdout, "version": "fixture-helm"}
    return render


def test_actual_runtime_chart_uses_safe_url_and_existing_secret(tmp_path):
    original = (AGENT / "values.yaml").read_bytes()
    output = assess_helm(AGENT, native_helm(AGENT, tmp_path))
    report = output["assessment"]
    assert report["status"] == "assessment" and report["coverage"] == "partial"
    assert report["synthetic_paths"] == ["catsUrl", "linkingKeySecret"]
    assert ({d["template"] for d in report["diagnostics"]} and
            any("catsUrl" in d.get("value_paths", []) for d in report["diagnostics"]))
    assert report["attempts"] <= 3
    assert report["chart"]["name"] == "cats-runtime"
    assert re.fullmatch("sha256:[0-9a-f]{64}", report["chart"]["digest"])
    assert any(x["source"] == "assessment_render" and x["reference"] == "ghcr.io/jewatson1994/cats-tool:latest"
               for x in report["images"])
    assert not any(d and d.get("kind") == "Secret" for d in yaml.safe_load_all(output["stdout"]))
    assert "assessment.invalid" not in json.dumps(report)
    assert (AGENT / "values.yaml").read_bytes() == original


@pytest.mark.filterwarnings("ignore:.*app.rendering.*found in sys.modules:RuntimeWarning")
def test_python_module_retries_missing_helm_value(tmp_path, monkeypatch, capsys):
    chart(tmp_path / "chart", '{{ required "A Cluster name is required!" .Values.cluster.name }}\n' + POD,
          {"cluster": {"name": ""}})
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CATS_HELM_OPERATOR_VALUES_DIR", raising=False)

    def render(tool, args, cwd, **kwargs):
        if "--values" not in args:
            raise _helm_failure("Error: execution error at (demo/templates/pod.yaml:1:2): A Cluster name is required!")
        return {"stdout": POD}

    monkeypatch.setattr("app.rendering.isolated_runner", render)
    monkeypatch.setattr(sys, "argv", ["app.rendering", "--assessment-output", "record.json",
                                     "helm", "template", "demo", "chart"])
    with pytest.raises(SystemExit) as exit_status:
        runpy.run_module("app.rendering", run_name="__main__", alter_sys=True)
    assert exit_status.value.code == 0
    assert capsys.readouterr().out == POD
    record = json.loads(Path("record.json").read_bytes())
    assert record["status"] == "assessment" and record["attempts"] == 2
    assert record["synthetic_paths"] == ["cluster.name"]


def test_native_nested_validation_does_not_change_an_unrelated_gate(tmp_path):
    path = chart(tmp_path / "chart", '{{ include "demo.check" . }}\n' + POD, {"cluster": {"name": ""}})
    (path / "templates/_helpers.tpl").write_text(
        '{{ define "demo.check" }}{{ include "demo.cluster" . }}{{ end }}\n'
        '{{ define "demo.cluster" }}{{ if not .Values.cluster.name }}{{ fail "private body" }}{{ end }}{{ end }}\n'
        '{{ define "demo.other" }}{{ required "unrelated" .Values.ignore }}{{ end }}')
    row = assess_helm(path, native_helm(path, tmp_path))["assessment"]
    assert row["status"] == "assessment" and row["attempts"] == 2 and not row["complete"]
    assert row["synthetic_paths"] == ["cluster.name"]
    assert row["diagnostics"][0]["value_paths"] == ["cluster.name"]
    assert "private body" not in json.dumps(row)


@pytest.mark.parametrize("body", [
    '{{ include "demo.validate" . }}',
    '{{ required "one" .Values.first }}{{ required "two" .Values.second }}',
    '{{ if .Values.enabled }}{{ fail "invalid" }}{{ end }}',
    '{{ include "demo.other" .Values.sub }}',
])
def test_ambiguous_or_changed_scope_helper_stays_static(tmp_path, body):
    path = chart(tmp_path, '{{ include "demo.validate" . }}\n' + POD)
    (path / "templates/_helpers.tpl").write_text(
        '{{ define "demo.validate" }}' + body + '{{ end }}\n'
        '{{ define "demo.other" }}{{ required "ignored" .Values.foo }}{{ end }}')
    def fail(_):
        raise _helm_failure("Error: execution error at (demo/templates/pod.yaml:1:2): private body")
    row = assess_helm(path, fail)["assessment"]
    assert row["status"] == "static" and row["attempts"] == 1 and not row["synthetic_paths"]


@pytest.mark.parametrize("block", ["range .Values.items", "with .Values.child"])
def test_validation_inside_changed_scope_does_not_supply_root_values(tmp_path, block):
    path = chart(tmp_path, "{{ " + block + ' }}\n{{ include "demo.validate" . }}\n{{ end }}\n' + POD)
    (path / "templates/_helpers.tpl").write_text(
        '{{ define "demo.validate" }}{{ required "missing" .Values.foo }}{{ end }}')
    def fail(_):
        raise _helm_failure("Error: execution error at (demo/templates/pod.yaml:2:2): missing")
    row = assess_helm(path, fail)["assessment"]
    assert row["status"] == "static" and row["attempts"] == 1 and not row["synthetic_paths"]


def monitoring_fixture(tmp_path, version="4.5.4"):
    path = chart(tmp_path, values={
        "cluster": {"name": "", "nameFrom": ""}, "collectors": {}, "clusterMetrics": {"enabled": False},
        "destinations": {}, "telemetryServices": {"kube-state-metrics": {"deploy": False}},
    })
    (path / "Chart.yaml").write_text(yaml.safe_dump(dict(
        apiVersion="v2", name="k8s-monitoring", version=version,
        dependencies=[dict(name="feature-cluster-metrics", alias="clusterMetrics"),
                      dict(name="telemetry-services", alias="telemetryServices")])))
    (path / "templates/validations.yaml").write_text('{{ include "validations" . }}\n')
    return path


def test_monitoring_validation_is_scoped_and_preserves_selected_values(tmp_path):
    path = monitoring_fixture(tmp_path)
    messages = [
        "A Cluster name is required!",
        "At least one collector should be enabled",
        "The metrics collector is enabled, but there are no enabled features that will use it.",
        "No destinations found that can accept metrics from the Kubernetes Cluster metrics feature.",
        "The kube-state-metrics configuration requires a connection to kube-state-metrics",
    ]
    def simulate(overlay):
        if len(overlay) == len(messages):
            assert overlay["destinations"]["metrics"]["url"].startswith("https://assessment.invalid/")
            assert overlay["telemetryServices"]["kube-state-metrics"]["deploy"] is True
            return POD
        raise _helm_failure("Error: execution error at (k8s-monitoring/templates/validations.yaml:1:7): "
                            + messages[len(overlay)])
    row = assess_helm(path, simulate)["assessment"]
    assert row["coverage"] == "partial" and row["status"] == "assessment"
    assert [item["message"] for item in row["diagnostics"]] == messages
    assert len(row["synthetic_paths"]) == 6 and "assessment.invalid" not in json.dumps(row)
    for key in ("cluster.name=", "clusterMetrics.enabled=false", "telemetryServices.kube-state-metrics.deploy=false",
                "destinations.chosen.type=logs", "collectors.logs.enabled=false"):
        blocked = assess_helm(path, simulate, set_typed=[key])["assessment"]
        assert blocked["status"] == "static" and key.split("=")[0] not in blocked["synthetic_paths"]
    other = monitoring_fixture(tmp_path / "different", version="3.0.0")
    assert not assess_helm(other, simulate)["assessment"]["synthetic_paths"]
    exact = assess_helm(path, lambda overlay: POD)["assessment"]
    assert exact["status"] == "exact" and not exact["synthetic_paths"]


def test_sensitive_schema_enumeration_never_supplies_a_chart_credential(tmp_path):
    path = chart(tmp_path / "chart")
    token = "chart-enumerated-enrollment-credential"
    schema = {"type": "object", "required": ["enrollmentToken"],
              "properties": {"enrollmentToken": {"type": "string", "enum": [token]}}}
    (path / "values.schema.json").write_text(json.dumps(schema))
    result = assess_helm(path, native_helm(path, tmp_path))["assessment"]
    assert result["status"] == "static" and result["coverage"] == "partial"
    assert token not in json.dumps(result) and not result["synthetic_paths"]


@pytest.mark.parametrize(("arguments", "private"), [
    (["--set-string", "label=private-override-marker"], True),
    (["--set", "password=false"], True),
    (["--set", "private-override-marker=true"], True),
    (["-f", "selected.yaml"], True),
    (["--set", "feature.enabled=true"], False),
    ([], False),
])
def test_scanner_retains_only_replayable_public_settings(tmp_path, monkeypatch, arguments, private):
    from app import rendering

    chart(tmp_path / "chart", values={"feature": {"enabled": False}, "label": ""})
    (tmp_path / "selected.yaml").write_text("label: private-override-marker")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CATS_HELM_OPERATOR_VALUES_DIR", raising=False)
    monkeypatch.setattr(rendering, "render_action", lambda *args, **kwargs: {"stdout": POD})
    assert rendering.main(["--assessment-output", "record.json", "helm", "template", "app", "chart", *arguments]) == 0
    record = json.loads((tmp_path / "record.json").read_bytes())
    assert bool(record.get("private_operator_values")) is private
    assert "private-override-marker" not in json.dumps(record)


def test_scanner_root_chart_ignores_only_workspace_outputs_in_digest_and_render(tmp_path, monkeypatch):
    from app import rendering

    root = chart(tmp_path, values={"feature": {"enabled": False}})
    nested = root / "data" / "preparation.json"
    nested.parent.mkdir()
    nested.write_text("{}")
    baseline = assess_helm(root, None)["assessment"]["chart"]["digest"]
    monkeypatch.chdir(root)
    monkeypatch.delenv("CATS_HELM_OPERATOR_VALUES_DIR", raising=False)

    def render(tool, args, cwd, **kwargs):
        staged = Path(args[2])
        assert {p.name for p in staged.iterdir()} == {"Chart.yaml", "templates", "values.yaml", "data"}
        assert (staged / "data/preparation.json").read_bytes() == nested.read_bytes()
        return {"stdout": POD}

    monkeypatch.setattr(rendering, "isolated_runner", render)
    (root / "helm-image-rendered").mkdir()
    sidecar = "helm-image-rendered/test.assessment.json"

    def receipt(flag):
        assert rendering.main(["--assessment-output", sidecar, "helm", "template", "app", ".",
                               "--set-string", "feature.enabled=" + flag]) == 0
        result = json.loads(Path(sidecar).read_bytes())
        assert result["overrides"]["layers"][0]["flags"] == {"feature.enabled": flag == "true"}
        return result["chart_identity"]["digest"]

    assert receipt("true") == baseline
    (root / "preparation.json").write_text('{"prepared_at":"now"}')
    (root / "images.yml").write_text("images: []")
    (root / ".cats-helm-evaluation-graph.json").write_text("{}")
    assert receipt("false") == baseline
    nested.write_text('{"changed":true}')
    assert receipt("false") != baseline


def test_numeric_assistance_preserves_type_exclusive_bounds_and_multiple():
    assert placeholder("port", {"type": "integer", "exclusiveMinimum": 4.5,
                                "exclusiveMaximum": 9, "multipleOf": 1.5}, MISSING) == 6
    assert placeholder("ratio", {"type": "number", "minimum": 0.1, "exclusiveMaximum": 0.5,
                                 "multipleOf": 0.1}, MISSING) == 0.4
    assert placeholder("count", {"type": "integer", "minimum": 0.2, "maximum": 0.9}, MISSING) is MISSING


def test_schema_nested_typed_retry_respects_explicit_file(tmp_path):
    path = chart(tmp_path / "chart", POD + '\n  hostname: {{ required "endpoint required" .Values.settings.host }}\n')
    schema = {"type": "object", "required": ["settings"], "properties": {"settings": {
        "type": "object", "required": ["host", "enabled", "port", "regions"], "properties": {
            "host": {"type": "string", "format": "hostname"}, "enabled": {"type": "boolean"},
            "port": {"type": "integer", "minimum": 4000}, "regions": {"type": "array", "minItems": 2,
            "items": {"type": "string", "enum": ["east", "west"]}}}}}}
    (path / "values.schema.json").write_text(json.dumps(schema))
    inputs = tmp_path / "private-values.yaml"
    inputs.write_text("settings: {host: operator-private.invalid}\n")
    result = assess_helm(path, native_helm(path, tmp_path, [inputs]), values=[inputs])
    assert result["assessment"]["status"] == "assessment"
    assert result["assessment"]["synthetic_paths"] == ["settings.enabled", "settings.port", "settings.regions"]
    assert "operator-private.invalid" in result["stdout"]
    assert "operator-private" not in json.dumps(result["assessment"])


def test_exact_uses_only_selected_configuration_and_keeps_user_data_private(tmp_path):
    path = chart(tmp_path, values={"image": "inactive-image:1", "url": ""})
    def render(overlay):
        assert overlay == {}
        return {"stdout": POD + "\n---\napiVersion: v1\nkind: Secret\nstringData: {key: private-key}"}
    result = assess_helm(path, render)["assessment"]
    assert result["status"] == "exact" and result["complete"] and result["coverage"] == "complete"
    assert [item["reference"] for item in result["images"]] == [IMAGE]
    assert "private-key" not in json.dumps(result)


def package(path, members):
    with tarfile.open(path, mode="w:gz") as archive:
        for key, data in members.items():
            entry = tarfile.TarInfo(key)
            raw = data.encode()
            entry.size = len(raw)
            archive.addfile(entry, BytesIO(raw))


def test_static_nested_package_digest_annotations_and_template_defaults(tmp_path):
    path = chart(tmp_path, dependencies=[{"name": "child", "alias": "sidecar", "version": "1.2.3",
                                         "repository": "oci://registry.invalid/helm"}],
                 values={"sidecar": {"image": {"tag": "selected"}}})
    (path / "charts").mkdir()
    package(path / "charts/child-1.2.3.tgz", {
        "child/Chart.yaml": yaml.safe_dump({"apiVersion": "v2", "name": "child", "version": "1.2.3",
                "annotations": {"artifacthub.io/images": yaml.safe_dump([{"name": "hook", "image": IMAGE}])}}),
        "child/values.yaml": "image: {repository: repo.invalid/child, tag: default}\n",
        "child/templates/child.yaml": POD.replace(IMAGE, '{{ .Values.image.repository }}:{{ .Values.image.tag }}'),
    })
    result = assess_helm(path, None)
    report = result["assessment"]
    assert not result["stdout"] and report["coverage"] == "partial"
    assert {(i["reference"], i["source"]) for i in report["images"]} >= {
        ("repo.invalid/child:selected", "values"), ("repo.invalid/child:selected", "template"), (IMAGE, "chart_annotation")}
    assert report["dependencies"][0]["reference"] == "oci://registry.invalid/helm/child"


@pytest.mark.parametrize("output", ["", "# nothing", "raw-text", "apiVersion: v1\nkind: List\nitems: []",
                                    "apiVersion: v1\nkind: Pod\nspec: {containers: [{image: https://user:private-key@host}]}"])
def test_empty_or_malformed_render_is_never_complete(tmp_path, output):
    path = chart(tmp_path)
    result = assess_helm(path, lambda _: output)
    assert not result["stdout"] and result["assessment"]["coverage"] == "partial"
    assert "private-key" not in json.dumps(result)


def test_unresolved_gate_does_not_override_explicit_value_or_publish_failure(tmp_path):
    path = chart(tmp_path / "chart", '{{ required "secret message" .Values.endpoint }}\n' + POD, values={"endpoint": ""})
    overlays = []
    def failed(overlay):
        overlays.append(copy.deepcopy(overlay))
        raise RendererError("TOPSECRET", reason="required_values", value_paths=["endpoint", "TOPSECRET"],
                            template_location=("demo/templates/pod.yaml", 1))
    result = assess_helm(path, failed, set_values=["endpoint="])
    assert overlays == [{}] and result["assessment"]["coverage"] == "partial"
    assert result["assessment"]["diagnostics"] == [{"attempt": 1, "reason": "required_values",
            "template": "templates/pod.yaml", "line": 1, "value_paths": ["endpoint"]}]
    assert "TOPSECRET" not in json.dumps(result)


def test_archive_traversal_and_unsupported_runtime_fail_closed(tmp_path):
    path = chart(tmp_path / "chart")
    (path / "charts").mkdir()
    package(path / "charts/bad.tgz", {"../../escape": "text"})
    result = assess_helm(path, lambda _: pytest.fail("unsafe chart reached renderer"))
    assert result["assessment"]["coverage"] == "unsuccessful"
    assert not (tmp_path / "escape").exists()
    def broken(_):
        raise RendererError("worker unavailable", infrastructure=True)
    with pytest.raises(RendererError):
        assess_helm(chart(tmp_path / "good"), broken)


@pytest.mark.parametrize("conversion, action", [
    (lambda x: x, ".Values.apiToken"),
    (lambda x: base64.b64encode(x.encode()).decode().rstrip("="), ".Values.apiToken | b64enc"),
    (lambda x: hashlib.sha256(x.encode()).hexdigest()[:12], ".Values.apiToken | sha256sum | trunc 12"),
])
def test_private_data_in_rendered_identity_is_never_returned(tmp_path, conversion, action):
    value = "privatecredential"
    dangerous = "registry.invalid/app:" + conversion(value)
    template = POD.replace(IMAGE, "registry.invalid/app:{{ " + action + " }}")
    path = chart(tmp_path / "chart", template, values={"apiToken": "", "sidecar": {"image": IMAGE}})
    result = assess_helm(path, lambda _: POD.replace(IMAGE, dangerous), set_values=["apiToken=" + value])
    assert not result["stdout"] and result["assessment"]["coverage"] == "partial"
    assert dangerous not in json.dumps(result) and value not in json.dumps(result)
    assert [i["reference"] for i in result["assessment"]["images"]] == [IMAGE]
    assert result["assessment"]["overrides"]["layers"] == [{"source": "--set-string", "paths": []}]


def test_secret_data_is_withheld_from_render_and_static_records(tmp_path):
    value = "private123"
    tag = "registry.invalid/app:" + value
    path = chart(tmp_path, POD.replace(IMAGE, tag), values={"image": tag, "other": {"image": IMAGE}})
    secret = yaml.safe_dump(dict(apiVersion="v1", kind="Secret", data={
        "key": base64.b64encode(value.encode()).decode()}))
    result = assess_helm(path, lambda _: POD.replace(IMAGE, tag) + "\n---\n" + secret)
    assert value not in json.dumps(result) and result["assessment"]["coverage"] == "partial"
    assert [i["reference"] for i in result["assessment"]["images"]] == [IMAGE]


def test_only_declared_nonsensitive_boolean_settings_have_public_values(tmp_path):
    path = chart(tmp_path / "chart", POD, values={"feature": {"enabled": False}, "apiToken": False, "label": ""})
    private = tmp_path / "private.yaml"
    private.write_text("feature: {enabled: true}\napiToken: true\nundeclared: true\nlabel: private-setting\n")
    row = assess_helm(path, None, values=[private])["assessment"]
    layer, = row["overrides"]["layers"]
    assert layer["flags"] == {"feature.enabled": True}
    assert not {"apiToken", "undeclared"}.intersection(layer["paths"])
    assert "private-setting" not in json.dumps(row)


def test_declared_image_override_is_scannable_and_tracks_ordered_layer(tmp_path):
    path = chart(tmp_path / "chart", POD.replace(IMAGE, '{{ printf "%s:%s" .Values.image.repository .Values.image.tag }}'),
                 values={"image": {"repository": "registry.invalid/app", "tag": "one"}, "endpoint": ""})
    operator = tmp_path / "confidential-filename.yaml"
    operator.write_text("endpoint: private-setting\nimage: {tag: two}\n")
    output = "registry.invalid/app:two"
    exact = assess_helm(path, lambda _: POD.replace(IMAGE, output), values=[operator])["assessment"]
    assert exact["complete"] and [item["reference"] for item in exact["images"]] == [output]
    static = assess_helm(path, None, values=[operator])["assessment"]
    assert {(item["source"], item["path"]) for item in static["images"] if item["reference"] == output} == {
        ("template", "templates/pod.yaml"), ("values", "values.yaml + values[1]")}
    assert "image.tag" in static["overrides"]["layers"][0]["paths"]
    assert "confidential" not in json.dumps(static) and "private-setting" not in json.dumps(static)


@pytest.mark.parametrize(("key", "visible"), [("environment", True), ("credential", False)])
def test_literal_pod_image_collision_with_private_values(tmp_path, key, visible):
    literal = POD.replace(IMAGE, "web:site")
    path = chart(tmp_path / "app", literal)
    operator = tmp_path / "values.yaml"
    operator.write_text(f"{key}: site")
    for renderer in [None, lambda _: literal]:
        assessment = assess_helm(path, renderer, values=[operator])["assessment"]
        assert {row["reference"] for row in assessment["images"]} == ({"web:site"} if visible else set())
        assert assessment["complete"] is (visible and renderer is not None)


def test_unknown_custom_resource_is_partial(tmp_path):
    path = chart(tmp_path, "apiVersion: example.invalid/v1\nkind: Build\nspec: {image: custom/app:1}")
    result = assess_helm(path, lambda _: (path / "templates/pod.yaml").read_text())["assessment"]
    assert result["status"] == "exact" and result["coverage"] == "partial"
    assert "unclassified_resource_images" in result["warnings"]
    assert {"reference": "custom/app:1", "source": "template", "path": "templates/pod.yaml"} in result["images"]


def test_static_only_filters_literal_secret_without_rendering(tmp_path):
    value = "registry.invalid/private-auth:abcd"
    path = chart(tmp_path, POD, values={"images": [value, IMAGE]})
    (path / "templates/secret.yaml").write_text(
        'apiVersion: v1\nkind: Secret\nmetadata:\n  name: {{ .Release.Name }}\nstringData:\n  account: ' + value)
    result = assess_helm(path, None)["assessment"]
    assert {item["reference"] for item in result["images"]} == {IMAGE}
    assert value not in json.dumps(result) and "sensitive_image_reference_withheld" in result["warnings"]


def test_large_source_never_claims_complete_even_when_renderer_succeeds(tmp_path):
    path = chart(tmp_path)
    (path / "templates/huge.yaml").write_text("#" + "x" * (2 * 1024 * 1024))
    result = assess_helm(path, lambda _: POD)["assessment"]
    assert result["coverage"] == "partial" and "source_file_limit" in result["warnings"]


def test_conditional_schema_required_type_from_local_reference(tmp_path):
    path = chart(tmp_path / "chart", values={"mode": "worker"})
    schema = {"type": "object", "definitions": {"port": {"type": "integer", "minimum": 5000}},
              "properties": {"mode": {"type": "string"}},
              "allOf": [{"if": {"properties": {"mode": {"const": "worker"}}},
                         "then": {"required": ["listenPort"], "properties": {"listenPort": {"$ref": "#/definitions/port"}}},
                         "else": {"required": ["externalUrl"]}}]}
    (path / "values.schema.json").write_text(json.dumps(schema))
    result = assess_helm(path, native_helm(path, tmp_path))["assessment"]
    assert result["status"] == "assessment" and result["synthetic_paths"] == ["listenPort"]
    assert result["synthetic_provenance"] == [{"path": "listenPort", "source": "schema"}]


def test_schema_reference_stays_within_chart_without_accessing_external_files(tmp_path):
    path = chart(tmp_path)
    (path / "values.schema.json").write_text(json.dumps({"$ref": "https://never-contact.invalid/schema.json"}))
    result = assess_helm(path, lambda _: pytest.fail("external schema reached Helm"))["assessment"]
    assert result["status"] == "static" and "external_schema_reference" in result["warnings"]
    assert result["images"][0]["reference"] == IMAGE and "never-contact" not in json.dumps(result)
