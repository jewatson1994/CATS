#!/usr/bin/env bash
# Run offline in the scanner container with its production renderer profile.
set -euo pipefail
archive="${1:?path to the local k8s-monitoring-4.5.4.tgz}"
digest=208229a6bf23f53a5dced74d3711d22eae18fe916e76e8b3dfb454a44b458cd7
actual="$(sha256sum < "$archive")"
[ "${actual%% *}" = "$digest" ] || {
  echo 'Expected the pinned Grafana k8s-monitoring 4.5.4 chart' >&2
  exit 1
}

scripts="$(cd "$(dirname "$0")/../scripts" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
package=charts/package-3mlby9oz
mkdir -p "$work/$package"
tar -xzf "$archive" -C "$work/$package"
cd "$work"
test -f "$package/k8s-monitoring/Chart.yaml"
printf 'service: {id: monitoring, name: Monitoring}\n' > service.yml
printf 'images: []\n' > images.yml
unset UPSTREAM_PROJECT_ID UPSTREAM_PIPELINE_ID CATS_HELM_OPERATOR_VALUES_DIR HELM_VALUES_FILES
export HELM_SCAN_ENABLED=true HELM_ALLOW_NETWORK=false TRIVY_OFFLINE=true TRIVY_SKIP_CHECK_UPDATE=true
export TRIVY_CONFIG_SCAN_ENABLED=false TRIVY_IMAGE_CONFIG_SCAN_ENABLED=false DOCKLE_IMAGE_CONFIG_SCAN_ENABLED=false

for phase in prepare-inputs scan-configurations; do
  bash "$scripts/$phase.sh" > "$phase.log" 2>&1 || { tail -25 "$phase.log" >&2; exit 1; }
done

for file in skipped_charts.txt configuration-skipped.txt skipped_images.txt; do
  if [ -s "$file" ]; then
    cat "$file" >&2
    exit 1
  fi
done
jq -e '
  .enabled and .offline and .complete == false and .failures == 0
  and .helm == {requested: 1, succeeded: 1, skipped: 0}
  and .source.requested == 0 and .dockle.requested == 0
' configuration-scan-status.json >/dev/null || { cat configuration-scan-status.json >&2; exit 1; }
jq -e --arg source "$package/k8s-monitoring" '
  any(.charts[]; .source == $source and .status == "Partially Rendered"
    and .render_stage == "helm assessment" and .rendered_manifest == null
    and (.render_error | contains("templates/validations.yaml:1: The kube-state-metrics configuration requires a connection")))
' .cats-helm-graph.json >/dev/null || { echo 'Missing partial chart graph status' >&2; exit 1; }

# Exercise the Python module entry point separately from the scanner wrapper.
mkdir direct-render
PYTHONPATH="/app${PYTHONPATH:+:$PYTHONPATH}" python3 -m app.rendering \
  --assessment-output direct-render/chart.assessment.json helm template cats "$package/k8s-monitoring" >/dev/null

# All three paths must produce the same assisted render. Static references may
# add to the inventory, but cannot stand in for a rendered workload image.
for root in helm-image-rendered helm-rendered direct-render; do
  jq -se --rawfile inventory helm-images.txt --argjson inputs "$(yq -o=json '.images' images.yml)" '
    ["cluster.name", "collectors.metrics.presets", "clusterMetrics.enabled",
     "destinations.metrics.type", "destinations.metrics.url",
     "telemetryServices.kube-state-metrics.deploy"] as $paths
    | ["ghcr.io/grafana/alloy-operator:1.14.2",
       "ghcr.io/grafana/helm-chart-toolbox-kubectl:0.1.2",
       "registry.k8s.io/kube-state-metrics/kube-state-metrics:v2.20.0"] as $expected
    | length == 1 and (.[0] |
        .chart_identity.name == "k8s-monitoring" and .chart_identity.version == "4.5.4"
        and .status == "assessment" and .coverage == "partial" and .complete == false
        and .diagnostics[0].message == "A Cluster name is required!"
        and (.warnings | index("sensitive_image_reference_withheld") == null)
        and .overrides.values_files == 0 and .overrides.string_settings == 0 and .overrides.typed_settings == 0
        and ($paths - .synthetic_paths == [])
        and ([.images[] | select(.source == "assessment_render") | .reference] | unique) == $expected
        and ($expected - ($inventory | split("\n")) == []) and ($expected - $inputs == [])
        and ($inputs | index("ghcr.io/prometheus-community/windows-exporter:0.31.9") != null))
  ' "$root"/*.assessment.json >/dev/null || {
    echo "Unexpected monitoring assessment or image handoff in $root" >&2
    jq '{status, coverage, synthetic_paths, images: [.images[] | select(.source == "assessment_render")]}' \
      "$root"/*.assessment.json >&2
    exit 1
  }
done
if [ -n "$(find helm-image-rendered helm-rendered direct-render trivy-results/raw -type f ! -name '*.assessment.json' -print -quit)" ]; then
  echo 'Private render or raw scanner output retained' >&2
  exit 1
fi
jq -r '"k8s-monitoring 4.5.4: \(.status), \(.coverage) coverage, \(.attempts) attempts, 1 offline Helm scan, 0 skips",
       (.images[] | select(.source == "assessment_render") | .reference)' helm-rendered/*.assessment.json

# A missing image cannot be invented. Propagate the reason and verified key
# through both phases without disclosing free-form chart error text.
mkdir -p negative/charts/test/templates
cd negative
printf 'service: {id: test, name: Test}\n' > service.yml
printf 'images: []\n' > images.yml
printf 'apiVersion: v2\nname: test\nversion: 1.0.0\n' > charts/test/Chart.yaml
printf 'image: {repository: ""}\n' > charts/test/values.yaml
printf '{{ required "private-failure-marker" .Values.image.repository }}\n' > charts/test/templates/test.yaml
for phase in prepare-inputs scan-configurations; do
  bash "$scripts/$phase.sh" > "$phase.log" 2>&1 || { tail -25 "$phase.log" >&2; exit 1; }
  grep -Fq 'templates/test.yaml:1:' skipped_charts.txt
  grep -Fq 'image.repository' skipped_charts.txt
done
jq -e 'any(.charts[]; .status == "Render Failed" and (.render_error | contains("image.repository")))' \
  .cats-helm-graph.json >/dev/null
if grep -Fq 'private-failure-marker' *.log skipped_charts.txt .cats-helm-graph.json helm*rendered/*.assessment.json; then
  echo 'Chart-controlled error text leaked into scan results' >&2
  exit 1
fi
echo 'Verified safe Helm diagnostics in skipped charts and the chart graph.'
