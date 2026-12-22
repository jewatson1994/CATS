#!/usr/bin/env bash

# Every assessment records its coverage separately from the private manifests.
HELM_RENDER_LAST_ERROR=""

# The protected layer may be a directory inside a submitted CI workspace.
# Exclude it even when nested. Stage only the sources in the retained output.
helm_copy_assessment_source() (
  set -eo pipefail
  local source_dir output_dir private_dir="$CATS_HELM_OPERATOR_VALUES_DIR"
  source_dir="$(cd "$1" && pwd -P)" || return 1
  output_dir="$(cd "$2" && pwd -P)" || return 1
  if [[ "$source_dir" == "$output_dir" || "$private_dir" == "$source_dir" ||
        "$private_dir" == "$output_dir" || "$private_dir" == "$output_dir/"* ]]; then
    echo "Use separate directories for protected values, chart sources and output." >&2
    return 1
  fi
  local -a excludes=()
  [[ "$private_dir" != "$source_dir/"* ]] || excludes+=(--exclude="./${private_dir#"$source_dir/"}")
  [[ "$output_dir" != "$source_dir/"* ]] || excludes+=(--exclude="./${output_dir#"$source_dir/"}")
  tar -C "$source_dir" --anchored --no-wildcards "${excludes[@]}" -cf - . | tar -C "$output_dir" -xf -
)

helm_render_sanitize_error() {
  printf '%s' "${1:-}" | tr '\r\n\t' '   ' | sed 's/[[:space:]][[:space:]]*/ /g' | cut -c1-1200
}

helm_render() {
  local rendered="$1" chart_name="$2" instance="$3" error_file
  local -a assessment_args
  shift 3
  HELM_RENDER_LAST_ERROR=""
  error_file="$(mktemp)"
  assessment_args=(--assessment-output "${rendered%.yaml}.assessment.json" --chart-name "$chart_name" --chart-instance "$instance")
  if [ "${HELM_STATIC_ONLY:-false}" = true ]; then assessment_args+=(--static-only); fi
  if python3 "${SCRIPT_DIRECTORY}/render-helm.py" "${assessment_args[@]}" "$@" > "$rendered" 2> "$error_file"; then
    rm -f "$error_file"
    # A successful assessment can include a failed attempt or only static evidence.
    if [ -s "${rendered%.yaml}.assessment.json" ]; then
      HELM_RENDER_LAST_ERROR="$(jq -r '.render_error // empty' "${rendered%.yaml}.assessment.json")"
    fi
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
