#!/usr/bin/env bash
# Always scan from outside the image. Never execute an image pulled for a daily audit.
set -euo pipefail
: "${IMAGE:?Expected a repository without a tag}" "${RUNNER_TEMP:?}"
reports="$RUNNER_TEMP/image-reports"
tools="$RUNNER_TEMP/image-audit-bin"
work=$(mktemp -d "$RUNNER_TEMP/image-audit.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$reports" "$tools"
export PATH="$tools:$PATH" TRIVY_CACHE_DIR="$work/trivy-db" GRYPE_DB_CACHE_DIR="$work/grype-db"
export GRYPE_CHECK_FOR_APP_UPDATE=false SYFT_CHECK_FOR_APP_UPDATE=false
fetch() { curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 -o "$2" "$1"; }

# Independent Linux binaries, with the same reviewed upstream digests as the shipped tools.
for tool in grype syft trivy cosign; do
  pins=cats-scanner/Dockerfile
  if [[ $tool == cosign ]]; then pins=cats-image/Dockerfile.all-in-one; fi
  version=$(sed -n "s/^ARG ${tool^^}_VERSION=//p" "$pins")
  checksum=$(sed -n "s/^ARG ${tool^^}_SHA256=//p" "$pins")
  [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $checksum =~ ^[0-9a-f]{64}$ ]]
  case "$tool" in
    trivy) path="aquasecurity/trivy/releases/download/v$version/trivy_${version}_Linux-64bit.tar.gz" ;;
    cosign) path="sigstore/cosign/releases/download/v$version/cosign-linux-amd64" ;;
    *) path="anchore/$tool/releases/download/v$version/${tool}_${version}_linux_amd64.tar.gz" ;;
  esac
  fetch "https://github.com/$path" "$work/download"
  echo "$checksum  $work/download" | sha256sum -c -
  if [[ $tool == cosign ]]; then
    install -m 0755 "$work/download" "$tools/cosign"
  else
    tar -xzf "$work/download" -C "$tools" "$tool"
  fi
  echo "$tool $version sha256:$checksum" >> "$reports/tools.txt"
done

# Use exactly one snapshot across the previous and proposed indexes.
fetch https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json "$reports/kev.json"
trivy image --download-db-only --no-progress
cp "$TRIVY_CACHE_DIR/db/metadata.json" "$reports/trivy-db.json"
grype db update
export GRYPE_DB_AUTO_UPDATE=false
grype db status -o json > "$reports/grype-status.json"

scan_index() {
  local dir="$reports/$1" repo=$2 ref=$3 digest child arch out
  local -a inspect=() copy=()
  if [[ $repo == localhost:5000/cats-tool ]]; then
    inspect=(--tls-verify=false)
    copy=(--src-tls-verify=false)
  fi
  mkdir "$dir"
  skopeo inspect "${inspect[@]}" --raw "docker://$repo$ref" > "$dir/index.json"
  digest=$(skopeo manifest-digest "$dir/index.json")
  if [[ $ref == @* && $ref != "@$digest" ]]; then echo "Unexpected registry index" >&2; exit 1; fi
  echo "$digest" > "$dir/digest"
  for arch in amd64 arm64; do
    child=$(jq -er --arg arch "$arch" '.manifests[] | select(.platform.os=="linux" and .platform.architecture==$arch) | .digest' "$dir/index.json")
    [[ $child =~ ^sha256:[a-f0-9]{64}$ ]]
    out="$dir/$arch"
    skopeo inspect "${inspect[@]}" --raw "docker://$repo@$child" > "$out.manifest.json"
    [[ $(skopeo manifest-digest "$out.manifest.json") == "$child" ]]
    jq -er '.config.digest' "$out.manifest.json" > "$out.config"
    # One local copy per member for both scanners. Validate its config ID before accepting results.
    skopeo copy --retry-times 3 "${copy[@]}" "docker://$repo@$child" "oci:$work/member"
    trivy image --input "$work/member" --timeout 25m --cache-backend memory --no-progress \
      --offline-scan --skip-db-update --skip-java-db-update --skip-check-update --disable-telemetry \
      --scanners vuln --list-all-pkgs --format json --output "$out.trivy.json"
    syft "oci-dir:$work/member" -o syft-json="$out.syft.json" -o cyclonedx-json="$out.cdx.json"
    grype "sbom:$out.syft.json" -o json > "$out.grype.json"
    rm -rf -- "$work/member"
  done
}

if [[ ${CATS_DAILY_AUDIT:-false} != true ]]; then
  [[ ${CATS_IMAGE_DIGEST:?Missing staging digest} =~ ^sha256:[a-f0-9]{64}$ ]]
  scan_index before "$IMAGE" :latest
  scan_index after localhost:5000/cats-tool "@$CATS_IMAGE_DIGEST"
else
  scan_index after "$IMAGE" :latest
fi

status=0
python3 -I .github/scripts/image_security.py "$reports" || status=$?
if [[ -f "$reports/summary.md" ]]; then
  cat "$reports/summary.md" >> "$GITHUB_STEP_SUMMARY"
fi
# Remediation PRs can improve an already blocked image in stages. Never
# soften a scanner error, an invalid report, or a publication decision.
if [[ ${CATS_REVIEW_ONLY:-false} == true && ${GITHUB_EVENT_NAME:-} == pull_request &&
      $status == 1 && -s "$reports/report.json" ]] &&
    jq -e '.blocked > 0' "$reports/report.json" >/dev/null; then
  echo "::warning::Image remains blocked from release. Review the security report."
  exit 0
fi
exit "$status"
