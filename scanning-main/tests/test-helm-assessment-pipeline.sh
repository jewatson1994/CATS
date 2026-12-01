#!/usr/bin/env bash
# Run in the production scanner container with its action seccomp profile.
# The first argument is a local Docker archive containing the second argument.
set -euo pipefail
archive="${1:?path to a locally acquired Docker archive}"
image="${2:?image tag in that archive}"
scripts="$(cd "$(dirname "$0")/../scripts" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
input="$work/input"
mkdir -p "$input/charts/assessment/templates" "$input/image-archives" "$work/values"
cp "$archive" "$input/image-archives/image.tar"
cat > "$input/charts/assessment/Chart.yaml" <<'YAML'
apiVersion: v2
name: assessment
version: 1.0.0
YAML
printf 'image: "%s"\nexistingSecret: ""\n' "$image" > "$input/charts/assessment/values.yaml"
cat > "$input/charts/assessment/templates/pod.yaml" <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: assessment
spec:
  containers:
    - name: assessment
      image: {{ .Values.image | quote }}
      envFrom:
        - secretRef:
            name: {{ required "Supply existingSecret" .Values.existingSecret | quote }}
YAML
printf 'existingSecret: private-scan-canary-748195\n' > "$work/values/001.yaml"
export CATS_IMAGE_SOURCE=daemonless HELM_ALLOW_NETWORK=false
for mode in assisted configured static; do
  expected=partial
  method=assessment
  if [ "$mode" = static ]; then
    mv "$input/private/layers" "$work/values"
    unset CATS_HELM_OPERATOR_VALUES_DIR
    printf '\n{{ fail "Operator-selected external integration is unavailable" }}\n' >> "$input/charts/assessment/templates/pod.yaml"
    method=static
  elif [ "$mode" = configured ]; then
    mkdir -p "$input/private"
    mv "$work/values" "$input/private/layers"
    export CATS_HELM_OPERATOR_VALUES_DIR="$input/private/layers"
    printf 'images: []\n' > "$input/images.yml"
    printf 'service: {id: helm-ci, name: Helm CI}\n' > "$input/service.yml"
    bash "$scripts/cats" prepare --source "$input" --output "$work/prepared" > "$work/prepare.log" 2>&1 || {
      tail -30 "$work/prepare.log" >&2
      exit 1
    }
    grep -Fxq "$image" "$work/prepared/helm-images.txt"
    test ! -e "$work/prepared/.cats-helm-entries.jsonl"
    if grep -aFlr 'private-scan-canary-748195' "$work/prepared" "$work/prepare.log" | grep .; then
      echo 'Private Helm value reached the prepared CI workspace' >&2
      exit 1
    fi
    printf '%s\tdocker-archive\t%s\n' "$image" "$archive" > "$work/prepared/image-archive-map.tsv"
    CI_PROJECT_ID=fixture CI_PIPELINE_ID=1 CI_PIPELINE_URL='' CI_COMMIT_SHA=local HELM_SCAN_ENABLED=true \
      bash "$scripts/cats" evaluate --source "$work/prepared" --output "$work/evaluated" > "$work/evaluate.log" 2>&1 || {
        tail -30 "$work/evaluate.log" >&2
        exit 1
      }
    jq -e --arg image "$image" '.complete and (.sbom_images | index($image) != null)' "$work/evaluated/portal-result.json" >/dev/null
    if grep -aFlr 'private-scan-canary-748195' "$work/evaluated" "$work/evaluate.log" | grep . ||
       tar -xOzf "$work/evaluated/results-export.tar.gz" | grep -aF 'private-scan-canary-748195' >/dev/null; then
      echo 'Private Helm value reached the evaluated CI workspace' >&2
      exit 1
    fi
    expected=complete
    method=exact
  fi
  out="$work/$mode"
  rc=0
  bash "$scripts/run-scan.sh" "$input" "$out" >"$work/$mode.log" 2>&1 || rc=$?
  if [ ! -s "$out/portal-result.json" ]; then
    tail -40 "$work/$mode.log" >&2
    exit 1
  fi
  # Check the discovery-to-scanner handoff independently of archive autodetection.
  grep -Fxq "$image" "$out/helm-images.txt"
  jq -e --arg image "$image" --arg coverage "$expected" --arg method "$method" '
    (.sbom_images | index($image) != null) and (.sbom_components | length > 0)
    and (.service_overview.helm_assessments | length == 1)
    and (.service_overview.helm_assessments[0] | .coverage == $coverage and .status == $method
      and any(.images[]; .reference == $image))
    and (.complete == ($coverage == "complete"))
  ' "$out/portal-result.json" >/dev/null
  jq -e '.results > 0' "$out/scan-summary.json" >/dev/null
  if [ "$mode" != static ]; then
    jq -e '.configuration_findings > 0' "$out/scan-summary.json" >/dev/null
  fi
  if [ "$expected" = complete ]; then
    test "$rc" -eq 0
    jq -e '.status == "complete"' "$out/scan-summary.json" >/dev/null
  else
    test "$rc" -ne 0
    jq -e '.status == "incomplete"' "$out/scan-summary.json" >/dev/null
  fi
  if grep -aFlr 'private-scan-canary-748195' "$out" "$work/$mode.log" | grep .; then
    echo 'Private Helm value reached scanner output' >&2
    exit 1
  fi
  echo "$mode Helm handoff, SBOM, vulnerability and reporting stages passed"
done

mkdir -p "$work/missing/charts"
cp -a "$input/charts/assessment" "$work/missing/charts/"
printf 'services:\n  missing-config:\n    chart: ./charts/assessment\n    values: [absent-values.yaml]\n' > "$work/missing/catalog.yaml"
cd "$work/missing"
bash "$scripts/extract-helm-images.sh" > "$work/missing.log" 2>&1
chart_id="$(jq -r 'select(.instance == "missing-config") | .chart_id' .cats-helm-entries.jsonl)"
test -n "$chart_id"
jq -se --arg id "$chart_id" --arg image "$image" '
  any(.[]; .chart_instance_id == $id and .status == "static" and .attempts == 0
      and .complete == false and any(.images[]; .reference == $image))
' helm-image-rendered/*.assessment.json >/dev/null
grep -Fq 'A selected values file is missing' skipped_charts.txt
echo 'Missing values file retained static image handoff and incomplete coverage'
