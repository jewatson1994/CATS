#!/bin/bash

set -euo pipefail

CATS_PORTAL_URL="${CATS_PORTAL_URL:-}"
CATS_PORTAL_TOKEN="${CATS_PORTAL_TOKEN:-}"
CATS_PORTAL_CA_FILE="${CATS_PORTAL_CA_FILE:-${CATS_PORTAL_CA_CERT:-}}"
REPORT_ONLY="${REPORT_ONLY:-false}"
REPORT_RAW_FINDINGS="${REPORT_RAW_FINDINGS:-false}"
if [ "$REPORT_ONLY" != "true" ]; then
  : "${CATS_PORTAL_URL:?CATS_PORTAL_URL is required}"
  : "${CATS_PORTAL_TOKEN:?CATS_PORTAL_TOKEN is required}"
fi

MANIFEST="$CI_PROJECT_DIR/images.yml"
SERVICE_MANIFEST="$CI_PROJECT_DIR/service.yml"

echo "Portal report working directory: $(pwd)"
echo "Manifest: $MANIFEST"
if [ ! -f "$MANIFEST" ]; then
  echo "ERROR: images.yml was not present in the portal job workspace."
  exit 1
fi
if [ ! -f "$SERVICE_MANIFEST" ]; then
  echo "ERROR: service.yml was not present in the portal job workspace."
  exit 1
fi
if ! yq -e '.service.id' "$SERVICE_MANIFEST" >/dev/null; then
  echo "ERROR: service.yml must define service.id."
  exit 1
fi

mkdir -p results sboms
if [ ! -f skipped_images.txt ]; then
  : > skipped_images.txt
fi
if [ ! -f skipped_charts.txt ]; then
  : > skipped_charts.txt
fi

echo "Available Grype result files:"
find results -maxdepth 1 -type f -name '*-results.json' -print | sort || true
echo "Available SBOM image maps:"
find sboms -maxdepth 1 -type f -name '*.image' -print | sort || true

# Collect Grype findings in result-file order, using each image's SBOM sidecars.
jq -n '[]' > portal-findings.json
if [ ! -f portal-policy-findings.json ]; then
  jq -n '[]' > portal-policy-findings.json
fi

shopt -s nullglob
RESULT_COUNT=0
for RESULT in results/*-results.json; do
  RESULT_COUNT=$((RESULT_COUNT + 1))
  SAFE_NAME=$(basename "$RESULT" -results.json)
  if [ ! -f "sboms/${SAFE_NAME}.image" ]; then
    echo "WARNING: No image mapping found for $RESULT; skipping this result."
    continue
  fi
  IMAGE=$(cat "sboms/${SAFE_NAME}.image")
  DIGEST=""
  if [ -f "sboms/${SAFE_NAME}.digest" ]; then
    DIGEST=$(cat "sboms/${SAFE_NAME}.digest")
  fi

  RAW_COUNT=$(jq '(.matches // []) | length' "$RESULT")
  FIXABLE_COUNT=$(jq '[((.matches // [])[] | select((.vulnerability.fix.versions // []) | length > 0))] | length' "$RESULT")
  echo "${SAFE_NAME}: ${RAW_COUNT} raw finding(s), ${FIXABLE_COUNT} fixable finding(s)"

  PROVENANCE_FILE="sboms/${SAFE_NAME}.provenance"
  if [ ! -f "$PROVENANCE_FILE" ]; then
    PROVENANCE_FILE="current-image-provenance.json"
    printf '%s\n' 'null' > "$PROVENANCE_FILE"
  fi
  SBOM_FILE="sboms/${SAFE_NAME}.json"
  if [ ! -f "$SBOM_FILE" ]; then
    SBOM_FILE="current-sbom-identity.json"
    printf '%s\n' 'null' > "$SBOM_FILE"
  fi
  python3 "$(dirname "$0")/sbom_identity.py" \
    "$SBOM_FILE" "$IMAGE" "$PROVENANCE_FILE" "${RESULT%.json}.binding" "$RESULT" \
    > current-sbom-binding.json

  jq --slurpfile sbom_binding_input current-sbom-binding.json \
    --slurpfile image_provenance "$PROVENANCE_FILE" \
    --slurpfile sbom_input "$SBOM_FILE" \
    --arg image "$IMAGE" --arg digest "$DIGEST" --arg raw "$REPORT_RAW_FINDINGS" '
    # Keep source evidence separate from authoritative applicability context.
    def bounded($kind; $limit):
      if type == $kind and ((tojson | utf8bytelength) <= $limit) then . else null end;
    def keep_fields($keys):
      with_entries(select(.key as $key | $keys | index($key) != null));

    def image_metadata:
      {userInput, imageID, manifestDigest, repoDigests, architecture, os, labels, annotations};

    def image_source:
      if type == "object" then
        {
          type, name,
          target: (.target | if type == "object" then image_metadata else . end),
          metadata: (.metadata | if type == "object" then image_metadata else null end)
        } | bounded("object"; 32768)
      else null end;

    def scanner_descriptor:
      if type == "object" then
        keep_fields(["name", "version", "timestamp"]) | bounded("object"; 1024)
      else null end;

    def package_metadata:
      if type == "object" then
        keep_fields([
          "package", "name", "version", "architecture", "source", "sourceVersion",
          "sourceRpm", "originPackage", "vendor", "modularityLabel", "epoch", "release"
        ]) | bounded("object"; 8192)
      else null end;

    def package_locations:
      if type == "array" then
        map(select(type == "object") | keep_fields(["path", "accessPath", "layerID", "annotations"]))
        | bounded("array"; 8192)
      else null end;

    def package_identity:
      {
        id, name, version, purl, type, language, metadataType, foundBy,
        metadata: (.metadata | package_metadata),
        locations: (.locations | package_locations),
        upstreams: (.upstreams | bounded("array"; 8192)),
        cpes: (.cpes | bounded("array"; 8192))
      } | bounded("object"; 32768);

    # Grype can omit metadata from its input Syft SBOM. Only a unique artifact
    # ID with consistent name, version, type and available PURLs can supply it.
    def unique_artifacts_by_id:
      [.artifacts[]? | select(type == "object")
        | select((.id | type) == "string" and (.id | length) > 0)]
      | group_by(.id)
      | map(select(length == 1) | {key: .[0].id, value: .[0]})
      | from_entries;

    def matching_sbom_artifact($by_id):
      . as $artifact
      | (if (.id | type) == "string" then $by_id[.id] else null end) as $candidate
      | if $candidate != null
           and $candidate.name == $artifact.name
           and $candidate.version == $artifact.version
           and $candidate.type == $artifact.type
           and (($candidate.purl // "") == ($artifact.purl // "")
                or $candidate.purl == null or $artifact.purl == null)
        then ($candidate | package_identity)
        else null end;

    def related_aliases:
      if type == "array" then
        [.[] | select(type == "object") | .id | select(type == "string" and length > 0)] | unique
      else [] end;

    ($sbom_binding_input[0] // {}) as $sbom_binding
    # Only the document bound to these exact scanner-result bytes can supply
    # authoritative package metadata. A current file with matching IDs is not enough.
    | (if ($sbom_binding.sbom_digest | type) == "string"
          and ($sbom_binding.sbom_digest | length) > 0
        then ($sbom_input[0] // {}) else {} end) as $sbom
    | ($sbom | unique_artifacts_by_id) as $sbom_by_id
    | (.descriptor | scanner_descriptor) as $scanner_descriptor
    | (.source | image_source) as $scanner_source
    | (.distro | bounded("object"; 4096)) as $scanner_distro
    | [
      (.matches // [])[]
      | select($raw == "true" or ((.vulnerability.fix.versions // []) | length > 0))
      | (.artifact | matching_sbom_artifact($sbom_by_id)) as $sbom_artifact
      | (.relatedVulnerabilities | related_aliases) as $raw_aliases
      | [$raw_aliases[] | select(length <= 160)] as $aliases
      | {
          cve: .vulnerability.id,
          severity: (.vulnerability.severity // "Unknown"),
          image: $image,
          image_digest: ($sbom_binding.image_digest // (if ($digest | length) > 0 then $digest else null end)),
          package: .artifact.name,
          installed_version: .artifact.version,
          fixed_version: ((.vulnerability.fix.versions // []) | join(", ")),
          evidence: {
            description: (.vulnerability.description // ""),
            data_source: (.vulnerability.dataSource // ""),
            urls: (.vulnerability.urls // []),
            cvss: (.vulnerability.cvss // []),
            namespace: .vulnerability.namespace,
            package_type: .artifact.type,
            purl: (.artifact.purl | if type == "string" and startswith("pkg:")
                                      and utf8bytelength <= 1500 then . else null end),
            scanner_distro: $scanner_distro,
            scanner_source: $scanner_source,
            scanner_descriptor: $scanner_descriptor,
            image_provenance: (($image_provenance[0] // null) | bounded("object"; 32768)),
            scanner_artifact: (.artifact | package_identity),
            scanner_component_id: (.artifact.id | bounded("string"; 1500)),
            sbom_digest: $sbom_binding.sbom_digest,
            sbom_format: $sbom_binding.sbom_format,
            image_manifest_digest: $sbom_binding.image_manifest_digest,
            image_platform: $sbom_binding.image_platform,
            sbom_artifact: $sbom_artifact,
            sbom_distro: ($sbom.distro | bounded("object"; 4096)),
            sbom_source: ($sbom.source | image_source),
            sbom_descriptor: ($sbom.descriptor | scanner_descriptor),
            sbom_schema: (if ($sbom.schema | type) == "object" then
              ($sbom.schema | keep_fields(["version", "url"]))
              | bounded("object"; 2048) else null end),
            aliases: ($aliases | bounded("array"; 8192)),
            alias_count: ($raw_aliases | length),
            aliases_truncated: (($aliases | length) != ($raw_aliases | length)
              or ($aliases | tojson | utf8bytelength) > 8192),
            related_vulnerabilities: (.relatedVulnerabilities | bounded("array"; 32768)),
            match_details: (.matchDetails | bounded("array"; 32768)),
            locations: (.artifact.locations // [])
          }
        }
    ]
  ' "$RESULT" > current-findings.json

  jq -s '.[0] + .[1]' portal-findings.json current-findings.json > portal-findings.next.json
  mv portal-findings.next.json portal-findings.json
done

FINDING_COUNT=$(jq 'length' portal-findings.json)
POLICY_FINDING_COUNT=$(jq 'length' portal-policy-findings.json)
echo "Portal report summary: ${RESULT_COUNT} result file(s), ${FINDING_COUNT} fixable vulnerability finding(s), ${POLICY_FINDING_COUNT} configuration finding(s)."
if [ "$RESULT_COUNT" -eq 0 ]; then
  echo "WARNING: No results/*-results.json files were available in this job."
fi

# The report is complete only when every requested scan produced evidence.
REQUESTED=$(yq -r '.images | length' "$MANIFEST")
SCANNED=$(find results -maxdepth 1 -name '*-results.json' -type f 2>/dev/null | wc -l | tr -d ' ')
SKIPPED=$(grep -cve '^[[:space:]]*$' skipped_images.txt 2>/dev/null || true)
SKIPPED_IMAGES=$(jq -R -s 'split("\n") | map(select(length > 0))' skipped_images.txt 2>/dev/null || echo '[]')
SKIPPED_CHARTS=$(jq -R -s 'split("\n") | map(select(length > 0))' skipped_charts.txt 2>/dev/null || echo '[]')
SKIPPED_CHART_COUNT=$(grep -cve '^[[:space:]]*$' skipped_charts.txt 2>/dev/null || true)
COMPLETE=false
CONFIGURATION_COMPLETE=true
if [ -f configuration-scan-status.json ]; then
  jq -e '.complete == true' configuration-scan-status.json >/dev/null 2>&1 \
    || CONFIGURATION_COMPLETE=false
elif [ "${TRIVY_CONFIG_SCAN_ENABLED:-false}" = "true" ] || [ "${HELM_SCAN_ENABLED:-false}" = "true" ]; then
  # An enabled job that produced no status artifact is incomplete evidence.
  CONFIGURATION_COMPLETE=false
fi
if [ "$REQUESTED" -eq "$SCANNED" ] \
    && [ "$SKIPPED" -eq 0 ] \
    && [ "$SKIPPED_CHART_COUNT" -eq 0 ] \
    && [ "$CONFIGURATION_COMPLETE" = true ]; then
  COMPLETE=true
fi

SCANNED_AT=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
DB_METADATA="${GRYPE_DB_METADATA:-${GRYPE_DB_CACHE_DIR:-${CATS_SCANNING_ROOT:-}/grype-db}/latest.json}"
[ -f "$DB_METADATA" ] || DB_METADATA="${CATS_SCANNING_ROOT:-}/grype-db/latest.json"
DB_BUILT=$(jq -r '.built // empty' "$DB_METADATA" 2>/dev/null || true)
SERVICE_ID=$(yq -r '.service.id' "$SERVICE_MANIFEST")
SERVICE_NAME=$(yq -r '.service.name // .service.id' "$SERVICE_MANIFEST")
SERVICE_VERSION=$(yq -r '.service.version // "Unknown"' "$SERVICE_MANIFEST")
SERVICE_OWNER=$(yq -r '.service.owner // "Not provided"' "$SERVICE_MANIFEST")
SERVICE_POC=$(yq -r '.service.poc // "Not provided"' "$SERVICE_MANIFEST")
SERVICE_GROUPS=$(yq -o=json '.service.groups // []' "$SERVICE_MANIFEST")
# Accept the current `overview:` key and the earlier `runtime:` spelling so
# services can migrate without losing their declared architecture metadata.
SERVICE_OVERVIEW=$(yq -o=json '(.overview // .runtime // {})' "$SERVICE_MANIFEST")
if [ -f service-overview.json ]; then
  SERVICE_OVERVIEW=$(jq -s '((.[0] // {}) * (.[1] // {}))' <(printf '%s\n' "$SERVICE_OVERVIEW") service-overview.json)
fi
# Use files for Helm evidence and the merged service overview. Large charts
# can exceed the process argument limit when passed to jq with --argjson.
REPORT_TMP_DIR=$(mktemp -d)
trap 'rm -rf "$REPORT_TMP_DIR"' EXIT
HELM_RENDER_WARNINGS_FILE="$REPORT_TMP_DIR/helm-render-warnings.json"
HELM_DISCOVERY_FILE="$REPORT_TMP_DIR/helm-discovery.json"
HELM_CHART_GRAPH_FILE="$REPORT_TMP_DIR/helm-chart-graph.json"
printf '%s\n' '[]' > "$HELM_RENDER_WARNINGS_FILE"
printf '%s\n' '[]' > "$HELM_DISCOVERY_FILE"
printf '%s\n' '{}' > "$HELM_CHART_GRAPH_FILE"

# Keep the default document on missing, empty or malformed input. Slurping
# normalizes JSON-lines and array inputs into one document for --slurpfile.
normalize_helm_evidence() {
  local source=$1 destination=$2 filter=$3
  if [ -s "$source" ]; then
    if jq -s -c "$filter" "$source" > "$destination.tmp" 2>/dev/null; then
      mv "$destination.tmp" "$destination"
    else
      rm -f "$destination.tmp"
    fi
  fi
}
normalize_helm_evidence helm-render-warnings.json "$HELM_RENDER_WARNINGS_FILE" \
  '[.[] | if type == "array" then .[] else . end]'
normalize_helm_evidence helm-discovery.jsonl "$HELM_DISCOVERY_FILE" \
  'map(select(type == "object"))'
normalize_helm_evidence "${HELM_GRAPH_OUTPUT:-.cats-helm-graph.json}" "$HELM_CHART_GRAPH_FILE" \
  '(map(select(type == "object"))[0] // {}) | del(.charts[]?.context, .references[]?.context)'

SERVICE_OVERVIEW=$(jq --slurpfile helm_warnings_input "$HELM_RENDER_WARNINGS_FILE" \
  --slurpfile helm_discovery_input "$HELM_DISCOVERY_FILE" \
  --slurpfile helm_chart_graph_input "$HELM_CHART_GRAPH_FILE" '
    def chart_with_counts($rendered_resources):
      . as $chart
      | ($rendered_resources | map(select(
          (._cats_chart_provenance.chart_id // "") == ($chart.chart_id // "")
        ))) as $chart_resources
      | .resource_count = ($chart_resources | length)
      | .image_count = ([$chart_resources[]? | .. | .image? | select(type == "string")] | unique | length);

    def unresolved_components:
      [.[]? | select((.status // "") == "unresolved") | {
        type: "Chart",
        item: (.chart // .name // "Unknown chart"),
        reason: (.reason // "Declared Helm component could not be resolved"),
        source_file: (.declared_by // "—")
      }];

    def incomplete_chart:
      ((.status // "") | ascii_downcase) as $status | ($status == "render failed"
        or $status == "unresolved" or $status == "partially rendered");

    def chart_render_issue:
      {
        type: "Chart",
        item: (.chart // .name // "Unknown chart"),
        reason: ("stage=" + (.render_stage // "unknown")
          + (if (.yaml_path // "") != "" then " template=" + .yaml_path else "" end)
          + " error=" + (.render_error // .error // "Chart render did not complete")),
        source_file: (.discovery_source_file // .source // "—"),
        yaml_path: (.yaml_path // "—"),
        stage: (.render_stage // null),
        instance: (.instance // null)
      };

    def unresolved_reference:
      {
        type: (.type // "Helm Chart"),
        item: (.item // "Unknown chart"),
        reason: (.reason // "Referenced Helm chart could not be resolved"),
        source_file: (.source_file // "—"),
        yaml_path: (.yaml_path // "—"),
        repository: (.repository // null),
        version: (.version // null)
      };

    ($helm_warnings_input[0] // []) as $helm_warnings
    | ($helm_discovery_input[0] // []) as $helm_discovery
    | ($helm_chart_graph_input[0] // {}) as $helm_chart_graph
    | (.rendered_resources // []) as $rendered_resources
    | . + {
        warnings: (((.warnings // []) + $helm_warnings) | unique_by(tojson)),
        helm_components: ($helm_discovery | reverse | unique_by([.chart, .path, .declared_by]) | reverse),
        helm_chart_graph: ($helm_chart_graph | .charts = (
          (.charts // []) | map(chart_with_counts($rendered_resources))
        )),
        missing_evidence: (
          (.missing_evidence // [])
          + ($helm_discovery | unresolved_components)
          + (($helm_chart_graph.charts // []) | map(select(incomplete_chart)) | map(chart_render_issue))
          + (($helm_chart_graph.unresolved // []) | map(unresolved_reference))
          | unique_by(tojson)
        )
      }' \
  <<< "$SERVICE_OVERVIEW")

SERVICE_OVERVIEW_FILE="$REPORT_TMP_DIR/service-overview.json"
printf '%s\n' "$SERVICE_OVERVIEW" > "$SERVICE_OVERVIEW_FILE"
SBOM_COMPONENTS_FILE="$REPORT_TMP_DIR/sbom-components.json"
python3 "$(dirname "$0")/extract-sbom-components.py" sboms "$SBOM_COMPONENTS_FILE"
jq -c '.images' "$SBOM_COMPONENTS_FILE" > "$REPORT_TMP_DIR/sbom-images.json"
python3 "$(dirname "$0")/retain-helm-render-settings.py" . "$SERVICE_OVERVIEW_FILE" "$REPORT_TMP_DIR/sbom-images.json"
if ! jq -e 'all(.helm_assessments[]?; .complete == true and .coverage == "complete" and .status == "exact")' "$SERVICE_OVERVIEW_FILE" >/dev/null; then
  COMPLETE=false
fi
python3 "$(dirname "$0")/extract-image-identities.py" sboms "$SERVICE_OVERVIEW_FILE"
cp "$SERVICE_OVERVIEW_FILE" service-overview.json
EXPORT_EVIDENCE_FILE="$REPORT_TMP_DIR/export-evidence.json"
python3 "$(dirname "$0")/retain-export-evidence.py" . "$EXPORT_EVIDENCE_FILE"

# Assemble the payload from scan metadata, findings and retained evidence.
jq -n \
  --arg execution_id "gitlab:${CI_PROJECT_ID}:pipeline:${CI_PIPELINE_ID}" \
  --arg scanned_at "$SCANNED_AT" \
  --argjson complete "$COMPLETE" \
  --arg pipeline_url "$CI_PIPELINE_URL" \
  --arg commit_sha "$CI_COMMIT_SHA" \
  --arg db_built "$DB_BUILT" \
  --arg service_id "$SERVICE_ID" \
  --arg service_name "$SERVICE_NAME" \
  --arg service_version "$SERVICE_VERSION" \
  --arg service_owner "$SERVICE_OWNER" \
  --arg service_poc "$SERVICE_POC" \
  --argjson service_groups "$SERVICE_GROUPS" \
  --slurpfile service_overview "$SERVICE_OVERVIEW_FILE" \
  --slurpfile sbom_components "$SBOM_COMPONENTS_FILE" \
  --slurpfile export_evidence "$EXPORT_EVIDENCE_FILE" \
  --arg raw_findings "$REPORT_RAW_FINDINGS" \
  --argjson skipped_images "$SKIPPED_IMAGES" \
  --argjson skipped_charts "$SKIPPED_CHARTS" \
  --slurpfile findings portal-findings.json \
  --slurpfile policy_findings portal-policy-findings.json \
  '{
    schema_version: "1.0",
    execution_id: $execution_id,
    scanned_at: $scanned_at,
    complete: $complete,
    skipped_images: $skipped_images,
    skipped_charts: $skipped_charts,
    fixable_only: ($raw_findings != "true"),
    pipeline_url: $pipeline_url,
    commit_sha: $commit_sha,
    scanner_db_built_at: (if ($db_built | length) > 0 then $db_built else null end),
    service: {
      id: $service_id,
      name: $service_name,
      version: $service_version,
      owner: (if ($service_owner | length) > 0 then $service_owner else null end),
      poc: (if ($service_poc | length) > 0 then $service_poc else null end),
      groups: $service_groups
    },
    findings: $findings[0],
    policy_findings: $policy_findings[0],
    sbom_components: ($sbom_components[0].components // []),
    sbom_images: ($sbom_components[0].images // []),
    evidence_documents: ($export_evidence[0].evidence_documents // []),
    evidence_unavailable: ($export_evidence[0].evidence_unavailable // []),
    service_overview: $service_overview[0]
  }' > portal-result.json

# Report-only runs leave the payload in the workspace. Other runs post it to the portal.
if [ "$REPORT_ONLY" = "true" ]; then
  echo "Generated portal-result.json without uploading (REPORT_ONLY=true)."
  exit 0
fi

curl_tls_args=()
if [ -n "$CATS_PORTAL_CA_FILE" ]; then
  curl_tls_args+=(--cacert "$CATS_PORTAL_CA_FILE")
fi

curl --fail-with-body --silent --show-error "${curl_tls_args[@]}" \
  --connect-timeout 5 --max-time 30 \
  -X POST "${CATS_PORTAL_URL%/}/api/v1/pipeline-results" \
  -H "Authorization: Bearer ${CATS_PORTAL_TOKEN}" \
  -H "Content-Type: application/json" \
  --data-binary @portal-result.json
