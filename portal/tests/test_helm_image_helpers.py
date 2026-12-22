"""A private render needs independent evidence for the exact container image."""
import json

import pytest

from app.helm_assessment import assess_helm
from app.helm_assessment_sources import MAX_HELPER, template_helpers


POD = """apiVersion: v1
kind: Pod
metadata: {name: sample}
spec:
  containers:
    - name: sample
      image: IMAGE
"""
SPLIT = '{{ include "sample.registry" . }}/{{ .Values.image.repository }}{{ include "sample.id" . }}'
PARTS = """{{- define "sample.registry" -}}
{{- (((.Values.global).image).registry) | default ((.Values.global).imageRegistry) | default .Values.image.registry -}}
{{- end -}}
{{- define "sample.id" -}}
{{- if .Values.image.digest }}
  {{- $digest := .Values.image.digest }}
  {{- if not (hasPrefix "sha256:" $digest) }}
    {{- $digest = printf "sha256:%s" $digest }}
  {{- end }}
  {{- printf "@%s" $digest }}
{{- else if .Values.image.tag }}
  {{- printf ":%s" .Values.image.tag }}
{{- else }}
  {{- printf ":%s" .Chart.AppVersion }}
{{- end }}
{{- end }}
"""
WHOLE = '{{ include "sample.image" . }}'
IMAGE = """{{- define "sample.image" -}}
{{- if .Values.image.sha }}
{{- printf "%s/%s:%s@%s" .Values.image.registry .Values.image.repository (default (printf "v%s" .Chart.AppVersion) .Values.image.tag) .Values.image.sha }}
{{- else }}
{{- if .Values.global.imageRegistry }}
{{- printf "%s/%s:%s" .Values.global.imageRegistry .Values.image.repository (default (printf "v%s" .Chart.AppVersion) .Values.image.tag) }}
{{- else }}
{{- printf "%s/%s:%s" .Values.image.registry .Values.image.repository (default (printf "v%s" .Chart.AppVersion) .Values.image.tag) }}
{{- end }}
{{- end }}
{{- end }}
"""


def chart(root, expression, helpers):
    (root / "Chart.yaml").write_text("apiVersion: v2\nname: parent\nversion: 1.0.0\n"
                                     "dependencies: [{name: sample, alias: service, version: 3.2.1}]\n")
    (root / "values.yaml").write_text('global: {imageRegistry: "", image: {registry: ""}}\n')
    child = root / "charts/sample"
    (child / "templates").mkdir(parents=True)
    (child / "Chart.yaml").write_text("apiVersion: v2\nname: sample\nversion: 3.2.1\nappVersion: 7.8.9\n")
    (child / "values.yaml").write_text(
        'image: {registry: registry.invalid, repository: repo/app, tag: "", digest: "", sha: ""}\n'
        'global: {imageRegistry: "", image: {registry: ""}}\n')
    (child / "templates/_helpers.tpl").write_text(helpers)
    (child / "templates/pod.yaml").write_text(POD.replace("IMAGE", expression))


@pytest.mark.parametrize("expression, helpers, settings, expected", [
    (SPLIT, PARTS, [], "registry.invalid/repo/app:7.8.9"),
    (WHOLE, IMAGE, [], "registry.invalid/repo/app:v7.8.9"),
    (SPLIT, PARTS, ["global.imageRegistry=other.invalid", "global.image.registry=mirror.invalid",
                    "service.image.tag=pinned"], "mirror.invalid/repo/app:pinned"),
    (WHOLE, IMAGE, ["global.imageRegistry=mirror.invalid", "service.image.tag=pinned"], "mirror.invalid/repo/app:pinned"),
    (SPLIT, PARTS, ["service.image.tag=pinned", "service.image.digest=" + "a" * 64],
     "registry.invalid/repo/app@sha256:" + "a" * 64),
], ids=["app-version", "prefixed-version", "registry-precedence", "global-registry", "digest"])
def test_helper_verifies_only_the_selected_image(tmp_path, expression, helpers, settings, expected):
    chart(tmp_path, expression, helpers)
    inputs = ["cluster.name=private-marker", *settings]
    static = assess_helm(tmp_path, None, set_values=inputs)["assessment"]
    assert [row for row in static["images"] if row["source"] == "template"] == [
        dict(reference=expected, source="template", path="charts/sample/templates/pod.yaml")]
    report = assess_helm(tmp_path, lambda _: POD.replace("IMAGE", expected), set_values=inputs)["assessment"]
    assert report["complete"] and report["status"] == "exact"
    assert report["images"] == [dict(reference=expected, source="exact_render", path="rendered")]
    assert "private-marker" not in json.dumps([static, report])


@pytest.mark.parametrize("expression, helpers, settings, tag", [
    (SPLIT, PARTS, [], "v7.8.9"),
    (WHOLE, IMAGE, [], "7.8.9"),
    (WHOLE, IMAGE, ["service.image.tag=pinned"], "v7.8.9"),
    (WHOLE, IMAGE, ["service.image.sha=sha256:" + "a" * 64], "v7.8.9"),
    (WHOLE, IMAGE.replace(".Chart.AppVersion", ".Values.apiToken | sha256sum"), [], "v7.8.9"),
    (WHOLE, IMAGE.replace("sample.image", "unrelated.image"), [], "v7.8.9"),
    (WHOLE, IMAGE + '{{ define "sample.image" }}ambiguous{{ end }}', [], "v7.8.9"),
    (WHOLE, "{{/* " + IMAGE + " */}}", [], "v7.8.9"),
    (WHOLE, IMAGE.replace("{{- if .Values.image.sha }}", "extra{{- if .Values.image.sha }}"), [], "v7.8.9"),
    (SPLIT, PARTS.replace('printf ":%s" .Chart.AppVersion', 'printf ":%s" .Chart.Version'), [], "7.8.9"),
], ids=["wrong-prefix", "missing-prefix", "explicit-tag", "explicit-sha", "unknown-action",
        "unused-definition", "duplicate-definition", "comment", "extra-output", "wrong-version"])
def test_helper_never_guesses_or_overrides_a_tag(tmp_path, expression, helpers, settings, tag):
    chart(tmp_path, expression, helpers)
    unexpected = "registry.invalid/repo/app:" + tag
    result = assess_helm(tmp_path, lambda _: POD.replace("IMAGE", unexpected),
                         set_values=["cluster.name=private-marker", *settings])
    assert not result["stdout"] and "unverified_private_image" in result["assessment"]["warnings"]
    assert unexpected not in json.dumps(result)


def test_helper_evidence_does_not_bypass_secret_filter(tmp_path):
    chart(tmp_path, SPLIT, PARTS)
    result = assess_helm(tmp_path, lambda _: POD.replace("IMAGE", "registry.invalid/repo/app:7.8.9"),
                         set_values=["apiToken=7.8.9"])
    assert not result["stdout"] and "sensitive_image_reference_withheld" in result["assessment"]["warnings"]
    assert "7.8.9" not in json.dumps(result)


def test_helper_index_keeps_only_complete_unambiguous_bodies():
    body = b'{{ if .Values.a }}{{ range .Values.b }}{{ . }}{{ end }}{{ else }}fallback{{ end }}'
    path = "templates/_helpers.tpl"
    files = {
        path: b'{{- define "first" -}}\n' + body + b'\n{{- end }}'
              b'{{ define "duplicate" }}one{{ end }}{{ define "overridden" }}two{{ end }}'
              b'{{ define "unfinished" }}{{ if .Values.b }}{{ end }}',
        "charts/child/templates/_helpers.tpl": b'{{ define "duplicate" }}two{{ end }}'
                                               b'{{ block "overridden" . }}other{{ end }}',
        "templates/huge.tpl": b'{{ define "huge" }}' + b'a' * (MAX_HELPER + 1) + b'{{ end }}',
        "examples/notes.txt": b'{{ define "first" }}ignored{{ end }}',
    }
    assert template_helpers(files) == {"first": (path, body.decode()), "duplicate": None, "overridden": None,
                                       "unfinished": None, "huge": None}
