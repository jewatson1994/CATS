#!/usr/bin/env bash
# Run offline in the scanner image with the production renderer profile.
set -euo pipefail
scripts="$(cd "$(dirname "$0")/../scripts" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
export CI_PROJECT_ID=fixture CI_PIPELINE_ID=1 CI_PIPELINE_URL='' CI_COMMIT_SHA=local
export TRIVY_CONFIG_SCAN_ENABLED=false HELM_SCAN_ENABLED=false HELM_ALLOW_NETWORK=false
input="$work/source"
prepared="$work/prepared"
mkdir -p "$input/charts/app/templates"
printf 'service: {id: helm-ci, name: Helm CI}\n' > "$input/service.yml"
printf 'images: []\n' > "$input/images.yml"
printf 'apiVersion: v2\nname: app\nversion: 1.0.0\n' > "$input/charts/app/Chart.yaml"
printf 'enabled: false\n' > "$input/charts/app/values.yaml"
cat > "$input/charts/app/templates/cm.yaml" <<'YAML'
apiVersion: v1
kind: ConfigMap
metadata: {name: app}
data: {enabled: {{ .Values.enabled | quote }}}
YAML
printf 'services:\n  app:\n    chart: ./charts/app\n    set: {enabled: true}\n' > "$input/release.yaml"

run_cats() {
  bash "$scripts/cats" "$@" > "$work/log" 2>&1 || { tail -25 "$work/log" >&2; return 1; }
}

run_cats prepare --source "$input" --output "$prepared"
test ! -e "$prepared/.cats-helm-entries.jsonl"
touch "$prepared/scan-failure.json"
if bash "$scripts/cats" evaluate --source "$prepared" --output "$work/failed" > "$work/log" 2>&1; then
  exit 1
fi
grep -q 'required scanner phase failed' "$work/log" || { tail -25 "$work/log"; exit 1; }
rm "$prepared/scan-failure.json"
run_cats evaluate --source "$prepared" --output "$work/retry"
jq -e 'length == 1 and .[0].complete' "$work/retry/helm-assessments.json" >/dev/null

# Same declaration, different CI path and a changed public flag, with no
# change in the chart's image inventory.
cp -a "$prepared" "$work/moved"
HELM_SCAN_ENABLED=true run_cats evaluate --source "$work/moved" --output "$work/unchanged"
jq -e 'length == 1 and .[0].complete' "$work/unchanged/helm-assessments.json" >/dev/null
sed -i 's/enabled: true/enabled: false/' "$work/moved/release.yaml"
HELM_SCAN_ENABLED=true run_cats evaluate --source "$work/moved" --output "$work/drift"
jq -e 'length == 1 and .[0].coverage == "partial" and
       (.[0].warnings | index("assessment_changed_between_phases") != null)' "$work/drift/helm-assessments.json" >/dev/null
jq -e '.complete == false' "$work/drift/portal-result.json" >/dev/null

for invalid in modified missing; do
  if [ "$invalid" = modified ]; then
    printf '{}\n' > "$prepared"/helm-image-rendered/*.assessment.json
  else
    rm "$prepared"/helm-image-rendered/*.assessment.json
  fi
  if bash "$scripts/cats" evaluate --source "$prepared" --output "$work/$invalid" > "$work/log" 2>&1; then
    exit 1
  fi
  grep -q 'Prepared evidence is missing or has changed' "$work/log"
done

# A workspace-root chart must not discover CATS' newly written files as chart changes.
cp -a "$input/charts/app" "$work/root"
cp "$input/images.yml" "$input/service.yml" "$work/root/"
run_cats prepare --source "$work/root" --output "$work/root-prepared"
HELM_SCAN_ENABLED=true run_cats evaluate --source "$work/root-prepared" --output "$work/root-evaluated"
jq -e 'length == 1 and .[0].complete' "$work/root-evaluated/helm-assessments.json" >/dev/null ||
  { cat "$work/root-evaluated/helm-assessments.json"; exit 1; }
