#!/usr/bin/env bash

set -uo pipefail

IMAGE_ONLY=""
IMAGE_STATE_DIR=""
if [ "$#" -gt 0 ]; then
  if [ "$#" -ne 3 ] || [ "$1" != --image ]; then
    echo "Usage: $0 [--image IMAGE EVIDENCE_DIRECTORY]" >&2
    exit 2
  fi
  IMAGE_ONLY="$2"
  IMAGE_STATE_DIR="$3"
fi

SCRIPT_DIRECTORY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || exit 1
source "${SCRIPT_DIRECTORY}/helm-render-helpers.sh" || { echo "Fatal: cannot source Helm render helpers" >&2; exit 1; }
source "${SCRIPT_DIRECTORY}/helm-dependency-helpers.sh" || { echo "Fatal: cannot source Helm dependency helpers" >&2; exit 1; }

TRIVY_CONFIG_SCAN_ENABLED="${TRIVY_CONFIG_SCAN_ENABLED:-false}"
TRIVY_IMAGE_CONFIG_SCAN_ENABLED="${TRIVY_IMAGE_CONFIG_SCAN_ENABLED:-false}"
DOCKLE_IMAGE_CONFIG_SCAN_ENABLED="${DOCKLE_IMAGE_CONFIG_SCAN_ENABLED:-false}"
HELM_SCAN_ENABLED="${HELM_SCAN_ENABLED:-false}"
TRIVY_CONFIG_STRICT="${TRIVY_CONFIG_STRICT:-false}"
TRIVY_OFFLINE="${TRIVY_OFFLINE:-true}"
TRIVY_SKIP_CHECK_UPDATE="${TRIVY_SKIP_CHECK_UPDATE:-$TRIVY_OFFLINE}"
TRIVY_CONFIG_SEVERITIES="${TRIVY_CONFIG_SEVERITIES:-UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL}"
TRIVY_CACHE_DIR="${TRIVY_CACHE_DIR:-/opt/catscan/trivy-cache}"
TRIVY_CHECKS_BUNDLE_REPOSITORY="${TRIVY_CHECKS_BUNDLE_REPOSITORY:-}"
TRIVY_CONFIG_PATHS="${TRIVY_CONFIG_PATHS:-}"
TRIVY_CONFIG_SKIP_DIRS="${TRIVY_CONFIG_SKIP_DIRS:-.git .cats-helm-graph .cats-images .cats-image-configuration.* sboms results trivy-results helm-rendered helm-image-rendered}"
HELM_CHART_ROOTS="${HELM_CHART_ROOTS:-charts}"
HELM_DEPENDENCY_MODE="${HELM_DEPENDENCY_MODE:-auto}"
HELM_ALLOW_NETWORK="${HELM_ALLOW_NETWORK:-false}"
HELM_DEFAULT_NAMESPACE="${HELM_DEFAULT_NAMESPACE:-default}"

RESULT_ROOT="trivy-results"
RAW_ROOT="${RESULT_ROOT}/raw"
NORMALIZED_ROOT="${RESULT_ROOT}/normalized"
RENDER_ROOT="helm-rendered"
SKIPPED_FILE="configuration-skipped.txt"
SKIPPED_CHARTS_FILE="skipped_charts.txt"
POLICY_FINDINGS_FILE="portal-policy-findings.json"
STATUS_FILE="configuration-scan-status.json"
HELM_DISCOVERY_FILE="helm-discovery.jsonl"
GRAPH_OUTPUT="${HELM_GRAPH_OUTPUT:-.cats-helm-graph.json}"
GRAPH_ENTRIES="${HELM_GRAPH_ENTRIES:-.cats-helm-entries.jsonl}"

if [ -n "$IMAGE_ONLY" ]; then
  # Inventory runs these checks before releasing each acquired image. Keep
  # their counters/findings separate until the usual configuration phase.
  mkdir -p "$IMAGE_STATE_DIR" || exit 1
  SKIPPED_FILE="$IMAGE_STATE_DIR/skipped.txt"
  SKIPPED_CHARTS_FILE="$IMAGE_STATE_DIR/skipped-charts.txt"
  POLICY_FINDINGS_FILE="$IMAGE_STATE_DIR/findings.json"
  STATUS_FILE="$IMAGE_STATE_DIR/status.json"
  HELM_DISCOVERY_FILE="$IMAGE_STATE_DIR/helm-discovery.jsonl"
  TRIVY_CONFIG_SCAN_ENABLED=false
  HELM_SCAN_ENABLED=false
fi

mkdir -p "$RAW_ROOT" "$NORMALIZED_ROOT" "$RENDER_ROOT" || exit 1
: > "$SKIPPED_FILE" || exit 1
touch "$SKIPPED_CHARTS_FILE" || exit 1
printf '[]\n' > "$POLICY_FINDINGS_FILE" || exit 1
if [ ! -f "$HELM_DISCOVERY_FILE" ]; then
  : > "$HELM_DISCOVERY_FILE" || exit 1
fi

# A chart can be reached from more than one catalog entry (or can refer back
# to an ancestor).  Keep identity by normalized path so recursive discovery is
# finite and does not duplicate the normal Helm processing path.
declare -A HELM_PROCESSED_CHARTS=()

SOURCE_REQUESTED=0
SOURCE_SUCCEEDED=0
DOCKLE_REQUESTED=0
DOCKLE_SUCCEEDED=0
HELM_REQUESTED=0
HELM_MATERIALIZATION_SEQUENCE=0
HELM_SUCCEEDED=0
HELM_SKIPPED=0
FAILURES=0
SCAN_SEQUENCE=0
HELM_SKIPPED=$(grep -cve '^[[:space:]]*$' "$SKIPPED_CHARTS_FILE" 2>/dev/null || true)

is_true() {
  case "${1,,}" in
    1|true|yes|on) return 0 ;;
    *) return 1 ;;
  esac
}

configuration_scans_enabled() {
  is_true "$TRIVY_CONFIG_SCAN_ENABLED" ||
    is_true "$TRIVY_IMAGE_CONFIG_SCAN_ENABLED" ||
    is_true "$DOCKLE_IMAGE_CONFIG_SCAN_ENABLED" ||
    is_true "$HELM_SCAN_ENABLED"
}

values_files() {
  if [ -n "${HELM_VALUES_FILES:-}" ]; then
    printf '%s\n' "$HELM_VALUES_FILES" | tr ':' '\n'
  fi
  if [ -f charts.yml ] && command -v yq >/dev/null 2>&1; then
    yq -r '(.values_files[]?, .valuesFiles[]?) | select(. != null and . != "")' charts.yml 2>/dev/null || true
  fi
}

safe_name() {
  printf '%s' "$1" | tr -cs 'A-Za-z0-9._-' '-'
}

record_failure() {
  local kind="$1" target="$2" reason="$3"
  reason="${reason//$'\n'/ }"
  reason="${reason//$'\t'/ }"
  printf '%s\t%s\t%s\n' "$kind" "$target" "$reason" >> "$SKIPPED_FILE"
  FAILURES=$((FAILURES + 1))
  echo "WARNING: ${kind} scan incomplete for ${target}: ${reason}" >&2
}

record_chart_failure() {
  local target="$1" reason="$2"
  reason="${reason//$'\n'/ }"
  reason="${reason//$'\t'/ }"
  printf '%s\t%s\n' "$target" "$reason" >> "$SKIPPED_CHARTS_FILE"
  HELM_SKIPPED=$((HELM_SKIPPED + 1))
  echo "WARNING: Helm chart skipped for ${target}: ${reason}" >&2
}

update_chart_graph_status() {
  local chart_id="$1" chart_path="$2" status="$3" stage="$4" reason="${5:-}" rendered="${6:-}"
  [ -s "$GRAPH_OUTPUT" ] || return 0
  local next_file="${GRAPH_OUTPUT}.next"
  jq --arg id "$chart_id" --arg path "$chart_path" --arg status "$status" \
    --arg stage "$stage" --arg reason "$reason" --arg rendered "$rendered" '
      (.charts // []) |= map(
        if ($id != "" and .chart_id == $id) or ($id == "" and .path == $path) then
          .status = $status
          | .render_stage = $stage
          | if $reason != "" then .render_error = $reason else . end
          | if $rendered != "" then .rendered_manifest = $rendered else . end
        else . end
      )
    ' "$GRAPH_OUTPUT" > "$next_file" 2>/dev/null && mv "$next_file" "$GRAPH_OUTPUT"
}

update_chart_graph_dependencies() {
  local chart_id="$1" status="$2" next_file="${GRAPH_OUTPUT}.next"
  [ -n "$chart_id" ] && [ -s "$GRAPH_OUTPUT" ] || return 0
  jq --arg id "$chart_id" --arg status "$status" '
    (.references // []) |= map(
      if .parent_chart == $id and .discovery_method == "Chart.yaml dependency"
          and .resolution_status == "DECLARED_DEPENDENCY" then
        .resolution_status = $status
      else . end
    )
  ' "$GRAPH_OUTPUT" > "$next_file" 2>/dev/null && mv "$next_file" "$GRAPH_OUTPUT"
}

merge_policy_findings() {
  local input="$1" next_file="${POLICY_FINDINGS_FILE}.next"
  jq -s '.[0] + .[1] | unique_by(.fingerprint)' \
    "$POLICY_FINDINGS_FILE" "$input" > "$next_file" || exit 1
  mv "$next_file" "$POLICY_FINDINGS_FILE" || exit 1
}

write_status() {
  local enabled=false complete=true
  local checks_mode="update_allowed"
  if is_true "$TRIVY_SKIP_CHECK_UPDATE"; then
    if [ -d "${TRIVY_CACHE_DIR}/policy/content" ]; then
      checks_mode="cached"
    else
      checks_mode="embedded_fallback"
    fi
  fi
  if [ "$checks_mode" = "embedded_fallback" ] && \
     { is_true "$TRIVY_CONFIG_SCAN_ENABLED" || is_true "$TRIVY_IMAGE_CONFIG_SCAN_ENABLED"; }; then
    echo "Trivy checks: no offline policy cache; configuration scans fall back to embedded checks (check updates disabled)." >&2
  fi
  configuration_scans_enabled && enabled=true
  [ "$FAILURES" -eq 0 ] && [ "$HELM_SKIPPED" -eq 0 ] && [ "${HELM_PARTIAL:-false}" = false ] || complete=false
  jq -n \
    --argjson enabled "$enabled" \
    --argjson complete "$complete" \
    --argjson source_requested "$SOURCE_REQUESTED" \
    --argjson source_succeeded "$SOURCE_SUCCEEDED" \
    --argjson dockle_requested "$DOCKLE_REQUESTED" \
    --argjson dockle_succeeded "$DOCKLE_SUCCEEDED" \
    --argjson helm_requested "$HELM_REQUESTED" \
    --argjson helm_succeeded "$HELM_SUCCEEDED" \
    --argjson helm_skipped "$HELM_SKIPPED" \
    --argjson failures "$FAILURES" \
    --arg offline "$TRIVY_OFFLINE" \
    --arg checks_mode "$checks_mode" \
    --arg dependency_mode "$HELM_DEPENDENCY_MODE" \
    '{
      enabled: $enabled,
      complete: $complete,
      offline: ($offline | ascii_downcase) == "true",
      trivy_checks: {mode: $checks_mode},
      helm_dependency_mode: $dependency_mode,
      source: {requested: $source_requested, succeeded: $source_succeeded},
      dockle: {requested: $dockle_requested, succeeded: $dockle_succeeded},
      helm: {requested: $helm_requested, succeeded: $helm_succeeded, skipped: $helm_skipped},
      failures: $failures
    }' > "$STATUS_FILE"
}

finish() {
  sort -u "$SKIPPED_CHARTS_FILE" -o "$SKIPPED_CHARTS_FILE" 2>/dev/null || true
  write_status || return 1
  local finding_count
  finding_count="$(jq 'length' "$POLICY_FINDINGS_FILE")" || return 1
  echo "Configuration scan summary: ${finding_count} finding(s); ${FAILURES} incomplete target(s)."
  # Chart skips mark status incomplete. Strict mode fails the phase for the
  # target failures counted by record_failure.
  if [ "$FAILURES" -gt 0 ] && is_true "$TRIVY_CONFIG_STRICT"; then
    return 1
  fi
  return 0
}

run_trivy_config() {
  local kind="$1" label="$2" input_path="$3" deployment_namespace="$4" framework="$5"
  local safe raw normalized private_report="" lineage_input="$input_path"
  local -a command skip_dirs

  SCAN_SEQUENCE=$((SCAN_SEQUENCE + 1))
  safe="$(printf '%03d-%s' "$SCAN_SEQUENCE" "$(safe_name "$label")")"
  raw="${RAW_ROOT}/${safe}.json"
  normalized="${NORMALIZED_ROOT}/${safe}.json"

  if [ "$kind" = helm ] && ! jq -e '.status == "exact" and .private_operator_values != true and .sensitive_render != true' "${input_path%.yaml}.assessment.json" >/dev/null; then
    # Native findings may quote entire Secret or environment lines. Use the
    # policy rule metadata only and keep native bytes outside retained output.
    private_report="$(mktemp)" || return 1
    raw="$private_report"
    lineage_input=""
  fi
  command=(python3 "${SCRIPT_DIRECTORY}/scanner-action.py" configuration "$input_path" "$raw"
    --severity "$TRIVY_CONFIG_SEVERITIES"
    --cache "$TRIVY_CACHE_DIR")

  read -r -a skip_dirs <<< "$TRIVY_CONFIG_SKIP_DIRS"
  for skip_dir in "${skip_dirs[@]}"; do
    [ -n "$skip_dir" ] && command+=(--skip-dir "$skip_dir")
  done

  echo "Scanning ${kind} configuration target: ${label} (${input_path})"
  if ! "${command[@]}"; then
    [ -z "$private_report" ] || rm -f -- "$private_report"
    if [ "$kind" = "helm" ]; then
      record_chart_failure "$label" "Trivy execution failed"
    else
      record_failure "$kind" "$label" "Trivy execution failed"
    fi
    return 1
  fi

  if [ -n "$private_report" ]; then
    raw="${private_report}.policy"
    if ! jq '{Results: [.Results[]? | {Class, Type, Misconfigurations: [.Misconfigurations[]? |
      {ID, AVDID, RuleID, Status, Severity, Title, Description, Resolution, Type, Namespace,
       CauseMetadata: {StartLine: .CauseMetadata.StartLine, EndLine: .CauseMetadata.EndLine}}]}]}' "$private_report" > "$raw"; then
      rm -f -- "$private_report" "$raw"
      record_chart_failure "$label" "Trivy policy projection failed"
      return 1
    fi
    rm -f -- "$private_report"
  fi
  if ! TRIVY_CONFIGURATION_INPUT="$lineage_input" bash "${SCRIPT_DIRECTORY}/normalize-trivy-config.sh" \
      "$raw" "$normalized" "$label" "$deployment_namespace" "$framework"; then
    if [ "$kind" = "helm" ]; then
      record_chart_failure "$label" "Trivy result normalization failed"
    else
      record_failure "$kind" "$label" "Trivy result normalization failed"
    fi
    [ -z "$private_report" ] || rm -f -- "$raw"
    exit 1
  fi

  [ -z "$private_report" ] || rm -f -- "$raw"
  merge_policy_findings "$normalized"
  return 0
}

# Where generate-sboms.sh read an image when no Docker daemon was available:
# registry:IMAGE, docker-archive:PATH or oci-archive:PATH. Empty means Docker.
image_source() {
  [ -s image-sources.tsv ] || return 0
  awk -F '\t' -v image="$1" '$1 == image { print $2; exit }' image-sources.tsv
}

acquired_image_archive() {
  local image="$1" source archive
  source="$(image_source "$image")"
  case "$source" in
    docker-archive:*|oci-archive:*) printf '%s\n' "${source#*:}"; return 0 ;;
    registry:*) return 1 ;;  # Acquisition must finish before any scanner runs.
  esac
  mkdir -p .cats-images || return 1
  archive="$(pwd)/.cats-images/$(printf '%s' "$image" | sha256sum | cut -c1-24).tar"
  if [ ! -s "$archive" ]; then
    docker save --output "$archive" "$image" >&2 || return 1
  fi
  printf '%s\n' "$archive"
}

run_trivy_image_config() {
  local image="$1" safe raw normalized source
  local -a command

  SOURCE_REQUESTED=$((SOURCE_REQUESTED + 1))
  safe="$(safe_name "$image")"
  raw="${RAW_ROOT}/image-${safe}.json"
  normalized="${NORMALIZED_ROOT}/image-${safe}.json"

  if grep -Fqx "$image" skipped_images.txt 2>/dev/null; then
    record_failure image "$image" "Image assessment was incomplete in an earlier scan stage; see the scan logs."
    return 1
  fi

  if ! source="$(acquired_image_archive "$image")"; then
    record_failure image "$image" "Acquired image archive is unavailable"
    return 1
  fi
  command=(python3 "${SCRIPT_DIRECTORY}/scanner-action.py" image-configuration "$source" "$raw"
    --severity "$TRIVY_CONFIG_SEVERITIES" --cache "$TRIVY_CACHE_DIR")

  echo "Scanning image configuration: ${image}"
  if ! "${command[@]}"; then
    record_failure image "$image" "Trivy image configuration scan failed"
    return 1
  fi

  if ! bash "${SCRIPT_DIRECTORY}/normalize-trivy-config.sh" \
      "$raw" "$normalized" "$image" "" "Docker Image Configuration"; then
    record_failure image "$image" "Image configuration result normalization failed"
    exit 1
  fi

  merge_policy_findings "$normalized"
  SOURCE_SUCCEEDED=$((SOURCE_SUCCEEDED + 1))
  return 0
}

run_dockle_image_config() {
  local image="$1" safe raw normalized source
  local -a command

  DOCKLE_REQUESTED=$((DOCKLE_REQUESTED + 1))
  safe="$(safe_name "$image")"
  raw="${RAW_ROOT}/image-${safe}-dockle.json"
  normalized="${NORMALIZED_ROOT}/image-${safe}-dockle.json"

  # Trivy already records unavailable images as missing evidence. Do not
  # duplicate that entry when Dockle sees the same skipped image.
  if grep -Fqx "$image" skipped_images.txt 2>/dev/null; then
    echo "Skipping Dockle for unavailable image: ${image}"
    return 0
  fi

  if ! source="$(acquired_image_archive "$image")"; then
    record_failure image "$image" "Acquired image archive is unavailable"
    return 1
  fi
  command=(python3 "${SCRIPT_DIRECTORY}/scanner-action.py" image-hardening "$source" "$raw")

  echo "Scanning image hardening: ${image}"
  if ! "${command[@]}"; then
    record_failure image "$image" "Dockle image hardening scan failed"
    return 1
  fi

  if ! bash "${SCRIPT_DIRECTORY}/normalize-dockle-config.sh" \
      "$raw" "$normalized" "$image"; then
    record_failure image "$image" "Dockle result normalization failed"
    exit 1
  fi

  merge_policy_findings "$normalized"
  DOCKLE_SUCCEEDED=$((DOCKLE_SUCCEEDED + 1))
  return 0
}

is_vendored_chart() {
  local chart_yaml="$1" probe parent
  probe="$(dirname "$chart_yaml")"
  while [ "$probe" != "." ] && [ "$probe" != "/" ]; do
    parent="$(dirname "$probe")"
    if [ "$(basename "$probe")" = "charts" ] && [ -f "${parent}/Chart.yaml" ]; then
      return 0
    fi
    [ "$parent" = "$probe" ] && break
    probe="$parent"
  done
  return 1
}

materialize_remote_chart() {
  local entry_json="$1" destination="$2" reference repository version chart_name chart_yaml
  local -a pull_command
  reference="$(jq -r '.reference // .chart // empty' <<< "$entry_json")"
  repository="$(jq -r '.repository // empty' <<< "$entry_json")"
  version="$(jq -r '.version // empty' <<< "$entry_json")"
  chart_name="$(jq -r '.name // empty' <<< "$entry_json")"
  if [[ "$repository" == oci://* ]]; then
    [[ "$reference" == oci://* ]] || reference="${repository%/}/${reference:-$chart_name}"
    repository=""
  fi
  [[ "$reference" == oci://* ]] && repository=""

  if ! is_true "$HELM_ALLOW_NETWORK"; then
    echo "Remote chart ${reference:-$chart_name} requires HELM_ALLOW_NETWORK=true" >&2
    return 1
  fi

  mkdir -p "$destination"
  pull_command=(helm pull "${reference:-$chart_name}" --untar --untardir "$destination")
  [ -n "$repository" ] && pull_command+=(--repo "$repository")
  [ -n "$version" ] && pull_command+=(--version "$version")
  "${pull_command[@]}" >&2 || return 1
  chart_yaml="$(find "$destination" -mindepth 2 -maxdepth 2 -type f -name Chart.yaml -print -quit)"
  [ -n "$chart_yaml" ] || return 1
  dirname "$chart_yaml"
}

chart_identity() {
  local chart_path="$1" resolved
  if resolved="$(cd "$chart_path" 2>/dev/null && pwd -P)"; then
    printf '%s' "$resolved"
  else
    printf '%s' "$chart_path"
  fi
}

source_path_for() {
  local value="$1"
  case "$value" in
    "$PWD"/*) printf '%s' "${value#"$PWD"/}" ;;
    *) printf '%s' "$value" ;;
  esac
}

record_chart_discovery() {
  local chart_name="$1" chart_path="$2" declared_by="$3" enabled="$4" status="$5" reason="${6:-}"
  jq -cn --arg chart "$chart_name" --arg path "$chart_path" --arg declared_by "$declared_by" \
    --arg enabled "$enabled" --arg status "$status" --arg reason "$reason" \
    '{chart:$chart,path:$path,declared_by:$declared_by,enabled:$enabled,declared_state:(if $enabled == "true" then true elif $enabled == "false" then false else null end),status:$status} + (if $reason != "" then {reason:$reason} else {} end)' \
    >> "$HELM_DISCOVERY_FILE"
}

resolve_declared_chart() {
  local parent_chart="$1" component_name="$2" explicit_path="${3:-}" candidate chart_yaml
  local parent_root parent_parent
  parent_root="$(chart_identity "$parent_chart")"
  parent_parent="$(dirname "$parent_root")"

  # Explicit paths are preferred, but still require a real Chart.yaml.
  if [ -n "$explicit_path" ]; then
    case "$explicit_path" in
      /*) candidate="$explicit_path" ;;
      *) candidate="${parent_root}/${explicit_path}" ;;
    esac
    [ -f "${candidate}/Chart.yaml" ] && { chart_identity "$candidate"; return 0; }
  fi

  # These layouts cover charts/<component>, a sibling chart directory, and a
  # root chart whose own charts/ directory contains the component.
  for candidate in \
    "${parent_root}/charts/${component_name}" \
    "${parent_parent}/${component_name}" \
    "${parent_parent}/charts/${component_name}"; do
    [ -f "${candidate}/Chart.yaml" ] && { chart_identity "$candidate"; return 0; }
  done

  # Last, search only chart directories with the requested basename.  The
  # Chart.yaml check prevents arbitrary values keys from becoming charts.
  while IFS= read -r chart_yaml; do
    [ -n "$chart_yaml" ] || continue
    candidate="$(dirname "$chart_yaml")"
    [ "$(basename "$candidate")" = "$component_name" ] || continue
    chart_identity "$candidate"
    return 0
  done < <(find "$parent_root" "$parent_parent" -type f -path "*/${component_name}/Chart.yaml" -print 2>/dev/null | sort -u)
  return 1
}

discover_local_components() {
  local parent_chart="$1" declared_by="$2" values_file="$1/values.yaml"
  declared_by="$(source_path_for "$declared_by")"
  local encoded entry component enabled explicit_path resolved reason repo_url repo_name chart_ref version
  [ -f "$values_file" ] || return 0

  # Only the established services/service catalog sections are interpreted.
  # A random `metrics.enabled` (or any other top-level enabled key) is never a
  # chart unless it resolves to an actual chart directory.
  while IFS= read -r encoded; do
    [ -n "$encoded" ] || continue
    entry="$(printf '%s' "$encoded" | base64 -d 2>/dev/null || true)"
    component="$(jq -r '.name // empty' <<< "$entry")"
    [ -n "$component" ] || continue
    enabled="$(jq -r 'if .enabled == true then "true" elif .enabled == false then "false" else "unknown" end' <<< "$entry")"
    explicit_path="$(jq -r '.path // .chartPath // .chart_path // .localPath // .local_path // empty' <<< "$entry")"
    repo_url="$(jq -r '.repo_url // empty' <<< "$entry")"
    repo_name="$(jq -r '.repo_name // empty' <<< "$entry")"
    chart_ref="$(jq -r '.chart_ref // empty' <<< "$entry")"
    version="$(jq -r '.version // empty' <<< "$entry")"
    if resolved="$(resolve_declared_chart "$parent_chart" "$component" "$explicit_path")"; then
      record_chart_discovery "$component" "$resolved" "$declared_by" "$enabled" "resolved"
      process_chart_entry "$(jq -c --arg path "$resolved" --arg name "$component" --arg declared_by "$declared_by" --arg enabled "$enabled" \
        '. + {path:$path,name:$name,declared_by:$declared_by,declared_enabled:$enabled}' <<< "$entry")"
    elif [ -n "$repo_url" ] && [ -n "${chart_ref:-$component}" ]; then
      # A catalog may intentionally point at a remote child chart.  Reuse the
      # existing remote materialization path; network policy still controls
      # whether it is permitted.
      record_chart_discovery "$component" "" "$declared_by" "$enabled" "remote"
      process_chart_entry "$(jq -c --arg name "$component" --arg reference "${chart_ref:-$component}" --arg repository "$repo_url" --arg version "$version" --arg declared_by "$declared_by" --arg enabled "$enabled" \
        '. + {name:$name,reference:$reference,repository:$repository,version:$version,declared_by:$declared_by,declared_enabled:$enabled}' <<< "$entry")"
    else
      reason="Declared Helm component could not be resolved (source: ${declared_by})"
      record_chart_discovery "$component" "" "$declared_by" "$enabled" "unresolved" "$reason"
      record_chart_failure "$component" "$reason"
    fi
  done < <(yq -o=json '(.services // .service // {}) | select(type == "object") | to_entries[] | select(.value | type == "object") | select((.value | has("enabled")) or (.value | has("path")) or (.value | has("chartPath")) or (.value | has("chart_path")) or (.value | has("localPath")) or (.value | has("local_path")) or (.value | has("helmRepo")) or (.value | has("helm_repo"))) | {name:.key, enabled:(.value.enabled // null), path:(.value.path // null), chartPath:(.value.chartPath // null), chart_path:(.value.chart_path // null), localPath:(.value.localPath // null), local_path:(.value.local_path // null), repo_name:(.value.helmRepo.repoName // .value.helm_repo.repo_name // ""), repo_url:(.value.helmRepo.repoUrl // .value.helm_repo.repo_url // ""), version:(.value.helmRepo.version // .value.helm_repo.version // ""), chart_ref:(.value.helmRepo.chart // .value.helm_repo.chart // .value.chart // "")}' "$values_file" 2>/dev/null | jq -r '. | @base64' 2>/dev/null)
}

process_chart_entry() {
  local entry_json="$1" path reference name chart_name declared_by declared_enabled
  local chart_workspace chart_source_identity normalized_identity chart_instance_id chart_identity_digest
  local release namespace dependency_mode include_crds framework values_file values_error set_value
  local rendered safe reason
  local -a helm_command

  path="$(jq -r '.path // empty' <<< "$entry_json")"
  reference="$(jq -r '.reference // .chart // empty' <<< "$entry_json")"
  name="$(jq -r '.name // empty' <<< "$entry_json")"
  release="$(jq -r '.release // .name // empty' <<< "$entry_json")"
  namespace="$(jq -r --arg default_namespace "$HELM_DEFAULT_NAMESPACE" '.namespace // $default_namespace' <<< "$entry_json")"
  dependency_mode="$(jq -r --arg mode "$HELM_DEPENDENCY_MODE" '.dependency_mode // $mode' <<< "$entry_json")"
  include_crds="$(jq -r '.include_crds != false' <<< "$entry_json")"
  framework="$(jq -r '.framework // empty' <<< "$entry_json")"
  declared_by="$(jq -r '.declared_by // empty' <<< "$entry_json")"
  declared_enabled="$(jq -r '.declared_enabled // empty' <<< "$entry_json")"
  chart_source_identity="$(jq -r --arg source "${path:-${reference:-$name}}" '.source_chart // $source' <<< "$entry_json")"

  HELM_REQUESTED=$((HELM_REQUESTED + 1))
  HELM_MATERIALIZATION_SEQUENCE=$((HELM_MATERIALIZATION_SEQUENCE + 1))
  chart_workspace="${RESULT_ROOT}/charts/${HELM_MATERIALIZATION_SEQUENCE}"
  if [ -z "$path" ]; then
    if [ -z "$reference" ] && [ -z "$name" ]; then
      record_chart_failure "entry-${HELM_REQUESTED}" "Chart entry has neither path nor reference"
      return
    fi
    path="$(materialize_remote_chart "$entry_json" "$chart_workspace")" || {
      record_chart_failure "${reference:-$name}" "Unable to download remote chart"
      return
    }
  fi

  if [ ! -f "${path}/Chart.yaml" ]; then
    record_chart_failure "${name:-$path}" "Chart.yaml not found at ${path}"
    return
  fi

  # A library chart supplies templates to a parent; it is not a workload.
  if [ "$(yq -r '.type // "application"' "${path}/Chart.yaml")" = "library" ]; then
    HELM_REQUESTED=$((HELM_REQUESTED - 1))
    return
  fi

  normalized_identity="$(chart_identity "$path")"
  chart_instance_id="$(jq -r '.chart_id // empty' <<< "$entry_json" 2>/dev/null || true)"
  if [ -n "$chart_instance_id" ]; then
    normalized_identity="${normalized_identity}|${chart_instance_id}"
  else
    # Catalog and filesystem entries can render one path with different settings.
    normalized_identity="${normalized_identity}|$(jq -cS '{release,namespace,values,set}' <<< "$entry_json" | sha256sum | cut -d' ' -f1)"
  fi
  if [ -n "${HELM_PROCESSED_CHARTS[$normalized_identity]:-}" ]; then
    return
  fi
  HELM_PROCESSED_CHARTS["$normalized_identity"]=1
  [ -n "$declared_by" ] && record_chart_discovery "${name:-$(basename "$path")}" "$normalized_identity" "$declared_by" "${declared_enabled:-unknown}" "processing"

  chart_name="$(yq -r '.name // ""' "${path}/Chart.yaml")"
  chart_name="${chart_name:-$(basename "$path")}"
  name="${name:-$chart_name}"
  release="${release:-$name}"
  release="${release:-chart-${HELM_REQUESTED}}"
  chart_source_identity="$(source_path_for "$chart_source_identity")"
  if [ -z "$chart_instance_id" ]; then
    chart_instance_id="$(jq -cS --arg source "$chart_source_identity" --arg release "$release" --arg namespace "$namespace" \
      '{source:$source,release:$release,namespace:$namespace,values:(.values // []),set:(.set // [])}' <<< "$entry_json" | sha256sum | awk '{print $1}')"
  fi
  local HELM_STATIC_ONLY=false
  values_error="$(jq -r '(.values_errors // []) | length' <<< "$entry_json")"
  if [ "$values_error" -gt 0 ]; then
    update_chart_graph_status "$chart_instance_id" "$path" "Render Failed" "values" "A selected values file is missing or outside the chart source"
    record_chart_failure "$name" "A selected values file is missing or outside the chart source"
    HELM_STATIC_ONLY=true
  fi
  # Discover declared children even if dependency resolution or rendering
  # later fails; useful inventory and Missing Evidence must not be erased by a
  # separate Helm failure.
  if ! jq -e '.graph_discovery == true' <<< "$entry_json" >/dev/null 2>&1; then
    discover_local_components "$path" "$(chart_identity "$path")/values.yaml"
  fi
  if ! run_dependency_preparation "$path" "$dependency_mode"; then
    update_chart_graph_dependencies "$chart_instance_id" "UNAVAILABLE"
    update_chart_graph_status "$chart_instance_id" "$path" "Render Failed" "dependencies" "Helm dependency preparation failed (mode ${dependency_mode}): ${HELM_DEPENDENCY_FAILURE}"
    record_chart_failure "$name" "Helm dependency preparation failed (mode ${dependency_mode}): ${HELM_DEPENDENCY_FAILURE}"
    HELM_STATIC_ONLY=true
  else
    update_chart_graph_dependencies "$chart_instance_id" "RESOLVED_WITH_PARENT"
  fi

  chart_identity_digest="$(
    printf '%s' "${chart_source_identity}|${release}|${namespace}|${chart_instance_id}" \
      | sha256sum | awk '{print substr($1, 1, 12)}'
  )"
  safe="$(printf '%s-%s' "$(safe_name "$name")" "$chart_identity_digest")"
  rendered="${RENDER_ROOT}/${safe}.yaml"
  helm_command=(helm template "$release" "$path" --namespace "$namespace")
  is_true "$include_crds" && helm_command+=(--include-crds)

  while IFS= read -r values_file; do
    [ -n "$values_file" ] || continue
    if [ ! -f "$values_file" ]; then
      update_chart_graph_status "$chart_instance_id" "$path" "Render Failed" "values" "A selected values file is unavailable"
      record_chart_failure "$name" "A selected values file is unavailable"
      HELM_STATIC_ONLY=true
      continue
    fi
    helm_command+=(-f "$values_file")
  done < <(jq -r '.values[]?' <<< "$entry_json")

  while IFS= read -r set_value; do
    [ -n "$set_value" ] && helm_command+=(--set-string "$set_value")
  done < <(jq -r '
    (.set // [])
    | if type == "object"
      then to_entries[] | "\(.key)=\(.value)"
      else .[]?
      end
  ' <<< "$entry_json")

  echo "Rendering Helm chart ${name} as release ${release} in namespace ${namespace}"
  if ! helm_render "$rendered" "$name" "$chart_instance_id" "${helm_command[@]}"; then
    reason="helm template failed"
    [ -n "$HELM_RENDER_LAST_ERROR" ] && reason="${reason}: ${HELM_RENDER_LAST_ERROR}"
    record_chart_failure "$name" "$reason"
    update_chart_graph_status "$chart_instance_id" "$path" "Render Failed" "helm template" "$reason"
    return
  fi
  if [ ! -s "$rendered" ]; then
    reason="${HELM_RENDER_LAST_ERROR:-helm template produced no Kubernetes manifests}"
    update_chart_graph_status "$chart_instance_id" "$path" "Render Failed" "helm template" "$reason"
    record_chart_failure "$name" "$reason"
    return
  fi
  if jq -e '.status == "exact" and .private_operator_values != true and .sensitive_render != true' "${rendered%.yaml}.assessment.json" >/dev/null; then
    jq --arg namespace "$namespace" --arg release "$release" --arg path "$chart_source_identity" \
      --arg root "$path" --argjson crds "$include_crds" --arg instance "$chart_instance_id" '
        del(.context) + {
          namespace: $namespace,
          release: $release,
          source_chart: $path,
          render_chart_root: $root,
          include_crds: $crds,
          chart_instance_id: $instance
        }
      ' <<< "$entry_json" > "${rendered%.yaml}.chart.json"
  fi
  if jq -e '.complete == true and .status == "exact"' "${rendered%.yaml}.assessment.json" >/dev/null; then
    update_chart_graph_status "$chart_instance_id" "$path" "Rendered" "helm template" "" "$rendered"
  else
    HELM_PARTIAL=true
    reason="Chart assessment coverage is partial"
    [ -z "$HELM_RENDER_LAST_ERROR" ] || reason="Rendered with temporary values after Helm reported $HELM_RENDER_LAST_ERROR"
    update_chart_graph_status "$chart_instance_id" "$path" "Partially Rendered" "helm assessment" "$reason"
  fi

  if run_trivy_config helm "${name} (${release})" "$rendered" "$namespace" "$framework"; then
    HELM_SUCCEEDED=$((HELM_SUCCEEDED + 1))
  else
    update_chart_graph_status "$chart_instance_id" "$path" "Partially Rendered" "trivy config" "Helm rendered successfully, but configuration evidence was not produced"
  fi
  if ! jq -e '.status == "exact" and .private_operator_values != true and .sensitive_render != true' "${rendered%.yaml}.assessment.json" >/dev/null; then
    rm -f -- "$rendered"
  fi
}

# Values-file application catalogs are an alternate chart input contract used
# by self-service environments. Every services.* entry whose sourceType is
# helm is processed; enabled/disabled is intentionally not a gate. A failed
# repository/chart is recorded as skipped evidence and does not abort the scan.
process_values_file_apps() {
  local values_file="$1" encoded entry app_name source_type repo_name repo_url version chart_ref
  [ -f "$values_file" ] || { record_chart_failure "$values_file" "Values file not found"; return; }
  while IFS= read -r encoded; do
    [ -n "$encoded" ] || continue
    entry="$(printf '%s' "$encoded" | base64 -d 2>/dev/null || true)"
    app_name="$(jq -r '.name // empty' <<< "$entry")"
    source_type="$(jq -r '.source_type // empty' <<< "$entry")"
    [ "$source_type" = "helm" ] || continue
    repo_name="$(jq -r '.repo_name // empty' <<< "$entry")"
    repo_url="$(jq -r '.repo_url // empty' <<< "$entry")"
    version="$(jq -r '.version // empty' <<< "$entry")"
    chart_ref="$(jq -r '.chart_ref // empty' <<< "$entry")"
    if [ -z "$repo_url" ] || [ -z "$repo_name" ]; then
      record_chart_failure "$app_name" "Helm app is missing helmRepo.repoName or helmRepo.repoUrl"
      continue
    fi
    chart_ref="${chart_ref:-$app_name}"
    entry="$(jq --arg name "$app_name" --arg reference "$chart_ref" --arg repository "$repo_url" --arg version "$version" --arg declared_by "$values_file" \
      '(. // {}) + {name:$name, reference:$reference, repository:$repository, version:$version, declared_by:$declared_by, declared_enabled:(if .enabled == true then "true" elif .enabled == false then "false" else "unknown" end)}' <<< "$entry")"
    process_chart_entry "$entry"
  done < <(helm_values_app_entries "$values_file")
}

merge_image_configuration() {
  local fragment image rc fields requested succeeded dockle_requested dockle_succeeded failures safe
  local failed_rc=0
  for fragment in "${CATS_IMAGE_CONFIGURATION_DIR}"/image.*; do
    [ -d "$fragment" ] || continue
    cat "$fragment/scan.log" || return 1
    rc="$(cat "$fragment/exit-code")" || return 1
    [[ "$rc" =~ ^[0-9]+$ ]] || return 1
    [ "$rc" -eq 0 ] || failed_rc="$rc"
    # Normalization/tool failures can terminate before a status is written.
    if [ ! -s "$fragment/status.json" ]; then
      [ "$rc" -ne 0 ] || failed_rc=1
      continue
    fi
    fields="$(jq -er '[.source.requested, .source.succeeded, .dockle.requested, .dockle.succeeded, .failures] | @tsv' "$fragment/status.json")" || return 1
    read -r requested succeeded dockle_requested dockle_succeeded failures <<< "$fields"
    SOURCE_REQUESTED=$((SOURCE_REQUESTED + requested))
    DOCKLE_REQUESTED=$((DOCKLE_REQUESTED + dockle_requested))
    image="$(cat "$fragment/image")" || return 1
    if grep -Fqx "$image" skipped_images.txt 2>/dev/null; then
      # Vulnerability scanning can mark an image skipped after inventory.
      # Preserve the separate-phase behavior and do not publish its findings.
      if [ "$requested" -gt 0 ]; then
        record_failure image "$image" "Image assessment was incomplete in an earlier scan stage; see the scan logs."
      fi
      safe="$(safe_name "$image")"
      rm -f -- "$RAW_ROOT/image-${safe}.json" "$RAW_ROOT/image-${safe}-dockle.json" \
        "$NORMALIZED_ROOT/image-${safe}.json" "$NORMALIZED_ROOT/image-${safe}-dockle.json"
      continue
    fi
    SOURCE_SUCCEEDED=$((SOURCE_SUCCEEDED + succeeded))
    DOCKLE_SUCCEEDED=$((DOCKLE_SUCCEEDED + dockle_succeeded))
    FAILURES=$((FAILURES + failures))
    cat "$fragment/skipped.txt" >> "$SKIPPED_FILE" || return 1
    merge_policy_findings "$fragment/findings.json"
  done
  return "$failed_rc"
}

exclude_helm_paths_from_source_scan() {
  local configured_chart_path
  # Rendered charts have their own scan. Exclude their source paths to avoid
  # reporting each chart rule twice.
  TRIVY_CONFIG_SKIP_DIRS="${TRIVY_CONFIG_SKIP_DIRS} ${HELM_CHART_ROOTS}"
  if [ -f charts.yml ] && command -v yq >/dev/null 2>&1; then
    while IFS= read -r configured_chart_path; do
      [ -n "$configured_chart_path" ] \
        && TRIVY_CONFIG_SKIP_DIRS="${TRIVY_CONFIG_SKIP_DIRS} ${configured_chart_path}"
    done < <(yq -r '.charts[]?.path // ""' charts.yml)
  fi
}

check_scan_tools() {
  local required_tool
  for required_tool in base64 bwrap jq python3 sha256sum trivy; do
    if ! command -v "$required_tool" >/dev/null 2>&1; then
      record_failure tooling "$required_tool" "Required executable is not installed in the CATScan image"
    fi
  done
  if is_true "$DOCKLE_IMAGE_CONFIG_SCAN_ENABLED" && ! command -v dockle >/dev/null 2>&1; then
    record_failure tooling dockle "Required executable is not installed in the CATScan image"
  fi
  [ "$FAILURES" -eq 0 ]
}

scan_image_configuration() {
  local image="$1"
  # Each scanner records incomplete targets so the other scanner can still
  # collect evidence. A normalizer failure exits the phase from inside the scanner.
  if is_true "$TRIVY_IMAGE_CONFIG_SCAN_ENABLED"; then
    run_trivy_image_config "$image" || true
  fi
  if is_true "$DOCKLE_IMAGE_CONFIG_SCAN_ENABLED"; then
    run_dockle_image_config "$image" || true
  fi
}

scan_listed_images() {
  local image safe
  if [ -f final_images.txt ]; then
    while IFS= read -r image; do
      [ -n "$image" ] || continue
      # Standalone runs retain the requested list, but use the same selected
      # platform as the inventory and the acquired archive.
      safe="$(printf '%s' "$image" | tr '/:' '---')"
      if [ -f "sboms/$safe.index" ]; then
        image="$(< "sboms/$safe.image")"
      fi
      scan_image_configuration "$image"
    done < final_images.txt
  else
    echo "No final_images.txt found; image configuration scanning is not applicable."
  fi
}

scan_source_configurations() {
  local config_paths="$TRIVY_CONFIG_PATHS" source_path
  local -a source_paths
  # Upstream jobs supply a configuration directory. Standalone jobs default
  # to the working tree when the caller leaves the paths unspecified.
  if [ -z "$config_paths" ]; then
    if [ -n "${UPSTREAM_PROJECT_ID:-}" ]; then
      [ -d configuration ] && config_paths="configuration"
    else
      config_paths="."
    fi
  fi

  if [ -z "$config_paths" ]; then
    record_failure source "configuration inputs" "No source configuration directory was supplied by the upstream pipeline"
    return
  fi
  read -r -a source_paths <<< "$config_paths"
  for source_path in "${source_paths[@]}"; do
    SOURCE_REQUESTED=$((SOURCE_REQUESTED + 1))
    if [ ! -e "$source_path" ]; then
      record_failure source "$source_path" "Configuration path does not exist"
      continue
    fi
    if run_trivy_config source "$source_path" "$source_path" "" ""; then
      SOURCE_SUCCEEDED=$((SOURCE_SUCCEEDED + 1))
    fi
  done
}

check_helm_tools() {
  local required_tool
  local ready=true
  for required_tool in helm yq; do
    if ! command -v "$required_tool" >/dev/null 2>&1; then
      record_chart_failure "tooling:${required_tool}" "Required executable is not installed in the CATScan image"
      ready=false
    fi
  done
  is_true "$ready"
}

scan_chart_roots() {
  local discovered_file="${RESULT_ROOT}/discovered-charts.txt"
  local chart_root discovered_chart chart_yaml chart_path
  local -a chart_roots
  : > "$discovered_file"
  read -r -a chart_roots <<< "$HELM_CHART_ROOTS"
  for chart_root in "${chart_roots[@]}"; do
    [ -d "$chart_root" ] || continue
    while IFS= read -r discovered_chart; do
      is_vendored_chart "$discovered_chart" \
        || printf '%s\n' "$discovered_chart" >> "$discovered_file"
    done < <(find "$chart_root" -type f -name Chart.yaml -print | sort)
  done
  sort -u "$discovered_file" -o "$discovered_file"
  while IFS= read -r chart_yaml; do
    [ -n "$chart_yaml" ] || continue
    chart_path="$(dirname "$chart_yaml")"
    process_chart_entry "$(jq -n --arg path "$chart_path" '{path: $path}')"
  done < "$discovered_file"
}

scan_helm_charts() {
  local graph_entry charts_json encoded_entry values_file
  if command -v python3 >/dev/null 2>&1; then
    python3 "${SCRIPT_DIRECTORY}/discover-helm-graph.py" --root . --output "$GRAPH_OUTPUT" --entries "$GRAPH_ENTRIES" \
      || record_chart_failure "helm-discovery" "Recursive Helm graph discovery failed; using configured chart signals"
  fi

  # Graph entries carry chart instances and dependency roles. When the graph
  # has no entries, prefer the explicit catalog and fall back to chart roots.
  if [ -s "$GRAPH_ENTRIES" ]; then
    while IFS= read -r graph_entry; do
      [ -n "$graph_entry" ] || continue
      if jq -e '.embedded_dependency == true or .chart_type == "library"' <<< "$graph_entry" >/dev/null 2>&1; then
        continue
      fi
      process_chart_entry "$(jq -c '. + {graph_discovery:true}' <<< "$graph_entry")"
    done < "$GRAPH_ENTRIES"
  elif [ -f charts.yml ]; then
    charts_json="$(yq -o=json '.charts // []' charts.yml)"
    while IFS= read -r encoded_entry; do
      [ -n "$encoded_entry" ] || continue
      process_chart_entry "$(printf '%s' "$encoded_entry" | base64 -d)"
    done < <(jq -r '.[] | @base64' <<< "$charts_json")
  else
    scan_chart_roots
  fi

  # Values catalogs can declare additional applications from any discovery path.
  while IFS= read -r values_file; do
    [ -n "$values_file" ] || continue
    process_values_file_apps "$values_file"
  done < <(values_files | sort -u)

  if [ "$HELM_REQUESTED" -eq 0 ]; then
    echo "No Helm charts found; Helm scanning is not applicable for this service."
  fi
}

report_rendered_resources() {
  [ -d helm-rendered ] || return 0
  echo "Rendered Helm resources:"
  find helm-rendered -type f \( -name '*.yaml' -o -name '*.yml' \) -print | sort || true
  echo "Rendered Helm byte count:"
  find helm-rendered -type f \( -name '*.yaml' -o -name '*.yml' \) -print0 \
    | xargs -0r wc -c || true
  bash "$(dirname "$0")/extract-service-overview.sh" helm-rendered service-overview.json || \
    echo "WARNING: Unable to generate service overview from rendered Helm resources."
}

main() {
  local merge_rc=0
  if ! configuration_scans_enabled; then
    echo "Trivy configuration and Helm scanning are disabled."
    finish
    return $?
  fi

  if is_true "$HELM_SCAN_ENABLED"; then
    exclude_helm_paths_from_source_scan
  fi
  if ! check_scan_tools; then
    # Missing executables fail the phase even when strict target handling is off.
    finish || true
    return 1
  fi

  if [ -n "$IMAGE_ONLY" ]; then
    scan_image_configuration "$IMAGE_ONLY"
    finish
    return $?
  fi

  if [ -n "${CATS_IMAGE_CONFIGURATION_DIR:-}" ]; then
    # Inventory ran the image checks before releasing each archive. Propagate
    # its exit status after merging the evidence it was able to write.
    merge_image_configuration || merge_rc=$?
    if [ "$merge_rc" -ne 0 ]; then
      finish || true
      return "$merge_rc"
    fi
  elif is_true "$TRIVY_IMAGE_CONFIG_SCAN_ENABLED" || is_true "$DOCKLE_IMAGE_CONFIG_SCAN_ENABLED"; then
    scan_listed_images
  fi

  if is_true "$TRIVY_CONFIG_SCAN_ENABLED"; then
    scan_source_configurations
  fi
  if is_true "$HELM_SCAN_ENABLED"; then
    if ! check_helm_tools; then
      finish || true
      return 1
    fi
    scan_helm_charts
  fi
  report_rendered_resources
  finish
}

main
