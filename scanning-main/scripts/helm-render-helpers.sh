#!/usr/bin/env bash

# Every workflow uses app.rendering. Compatibility overrides must be supplied
# explicitly in chart values; failures never silently change submitted values.
HELM_RENDER_LAST_ERROR=""

helm_render_sanitize_error() {
  printf '%s' "${1:-}" | tr '\r\n\t' '   ' | sed 's/[[:space:]][[:space:]]*/ /g' | cut -c1-1200
}

helm_render() {
  local rendered="$1" chart_name="$2" source_identity="$3" error_file
  shift 3
  HELM_RENDER_LAST_ERROR=""
  error_file="$(mktemp)"
  if python3 "${SCRIPT_DIRECTORY}/render-helm.py" "$@" > "$rendered" 2> "$error_file"; then
    rm -f "$error_file"
    return 0
  fi
  HELM_RENDER_LAST_ERROR="$(helm_render_sanitize_error "$(cat "$error_file")")"
  cat "$error_file" >&2
  rm -f "$error_file" "$rendered"
  return 1
}

# Both chart scanning and image extraction read the same service catalog entries.
helm_values_app_entries() {
  local values_file="$1"
  local query
  query='.services // {} | to_entries[] | {'
  query+='name:.key, '
  query+='enabled:(.value.enabled // null), '
  query+='source_type:(.value.sourceType // .value.source_type // ""), '
  query+='repo_name:(.value.helmRepo.repoName // .value.helm_repo.repo_name // ""), '
  query+='repo_url:(.value.helmRepo.repoUrl // .value.helm_repo.repo_url // ""), '
  query+='version:(.value.helmRepo.version // .value.helm_repo.version // ""), '
  query+='chart_ref:(.value.helmRepo.chart // .value.helm_repo.chart // .value.chart // ""), '
  query+='values:(.value.valuesFiles // .value.values_files // [])} '
  yq -o=json "$query" "$values_file" 2>/dev/null | jq -r '. | @base64' 2>/dev/null
}
