{{- define "cats.workerEnv" -}}
{{- $root := .root }}
{{- $component := .component }}
{{- $polling := eq $component "polling-worker" }}
{{- $export := eq $component "export-worker" }}
{{- if not .import }}
{{ include "cats.databaseEnv" $root }}
- name: CATS_MODE
  value: {{ $root.Values.mode | quote }}
{{- end }}
{{- if or .import (and .full (has $component (list "polling-worker" "risk-worker" "export-worker"))) }}
{{ include "cats.intelligenceEnv" $root }}
{{- end }}
{{- if and (not .audit) (not .import) }}
- {name: CATS_DB_POOL_SIZE, value: "2"}
- {name: CATS_DB_MAX_OVERFLOW, value: "0"}
- {name: CATS_DB_BACKGROUND_POOL_SIZE, value: {{ ternary "4" "2" (and $polling .full) | quote }}}
- {name: CATS_DB_BACKGROUND_MAX_OVERFLOW, value: "0"}
- {name: CATS_JOB_QUEUE_CAPACITY, value: "200"}
- {name: CATS_JOB_LEASE_SECONDS, value: "120"}
{{- end }}
{{- if or $polling $export (eq $component "audit-forward-worker") }}
{{ include "cats.secretEnv" (dict "root" $root "key" "CATS_CONFIG_ENCRYPTION_KEY") }}
{{- end }}
{{- if or $polling $export (eq $component "risk-worker") }}
- {name: CATS_APPROVED_RELEASE_ROOT, value: /var/lib/cats/releases}
- {name: CATS_REPLICA_STORAGE, value: /var/lib/cats/replica}
{{- end }}
{{- if $polling }}
- {name: CATS_ENV, value: production}
- {name: CATS_DEPLOYMENT_VALIDATION_ENABLED, value: "false"}
- {name: CATS_REPLICA_SYNC_ENABLED, value: "true"}
- {name: CATS_POLLING_VERIFY_DIR, value: /var/cache/cats-polling/verify}
- {name: CATS_REPLICA_DISCOVERY_MAX_PAGES, value: "100"}
- {name: CATS_REPLICA_DISCOVERY_MAX_ENTRIES, value: "10000"}
- {name: CATS_REPLICA_DISCOVERY_MAX_RELEASES, value: "10000"}
{{- if .full }}
- {name: CATS_DISCOVERY_GITLAB_SOURCES, value: {{ toJson $root.Values.discoveryGitlabSources | quote }}}
- {name: CATS_DISCOVERY_UPLOAD_ROOT, value: /data/discovery-uploads}
- {name: CATS_PUBLIC_JOB_ROOT, value: /tmp/cats-public-jobs}
{{ include "cats.scanDiskEnv" $root }}
- {name: CATS_SCAN_QUEUE_CAPACITY, value: "100"}
- {name: CATS_PUBLIC_MAX_IMAGES, value: "50"}
- {name: INTELLIGENCE_DB_POOL_SIZE, value: "2"}
- {name: INTELLIGENCE_DB_MAX_OVERFLOW, value: "0"}
- {name: INTELLIGENCE_DB_BACKGROUND_POOL_SIZE, value: "2"}
- {name: INTELLIGENCE_DB_BACKGROUND_MAX_OVERFLOW, value: "0"}
{{- end }}
{{- end }}
{{- if $export }}
{{- /* Export builders import app.main, which calls seed_auth at import time. */}}
- name: CATS_BOOTSTRAP_USERNAME
  value: {{ $root.Values.bootstrapUsername | quote }}
{{ include "cats.secretEnv" (dict "root" $root "key" "CATS_BOOTSTRAP_PASSWORD") }}
- {name: TMPDIR, value: /data/export-jobs}
- {name: CATS_EXPORT_JOB_ROOT, value: /data/export-jobs}
- {name: CATS_PUBLIC_JOB_ROOT, value: /tmp/cats-public-jobs}
- {name: CATS_PATCH_JOB_ROOT, value: /tmp/cats-patch-jobs}
- {name: CATS_REMEDIATION_JOB_ROOT, value: /tmp/cats-remediation-jobs}
{{- end }}
{{- if .audit }}
- {name: PGAPPNAME, value: cats-log-forwarder}
- {name: CATS_OPERATIONAL_LOG_RETENTION_DAYS, value: "7"}
- {name: CATS_OPERATIONAL_LOG_MAX_ROWS, value: "50000"}
- {name: CATS_OPERATIONAL_QUEUE_MAX_ROWS, value: "50000"}
{{- if not .full }}
{{- range list "CATS_AUDIT_HQ_URL" "CATS_AUDIT_HQ_TOKEN" "CATS_AUDIT_HQ_CA_B64" }}
- name: {{ . }}
  valueFrom:
    secretKeyRef:
      name: {{ $root.Values.existingSecret | quote }}
      key: {{ . }}
      optional: true
{{- end }}
{{- end }}
{{- end }}
{{- end }}

{{- define "cats.workerMounts" -}}
{{- $component := .component }}
{{- $mounts := dict }}
{{- $writable := list }}
{{- if eq $component "security-data-worker" }}
{{- $mounts = dict "security_policy_data" "/app/policy" "security_grype_db" "/opt/catscan/grype-db" "security_trivy_db" "/opt/catscan/trivy-cache" }}
{{- $writable = keys $mounts }}
{{- else if eq $component "polling-worker" }}
{{- $mounts = dict "evidence" "/var/lib/cats" }}
{{- if .full }}
{{- $_ := set $mounts "discovery_uploads" "/data/discovery-uploads" }}
{{- $_ := set $mounts "remediation_jobs" "/tmp/cats-remediation-jobs" }}
{{- $_ := set $mounts "public_jobs" "/tmp/cats-public-jobs" }}
{{- end }}
{{- $writable = keys $mounts }}
{{- else if eq $component "risk-worker" }}
{{- $mounts = dict "security_policy_data" "/app/policy" "evidence" "/var/lib/cats" "remediation_jobs" "/tmp/cats-remediation-jobs" }}
{{- else if eq $component "export-worker" }}
{{- $mounts = dict "security_policy_data" "/app/policy" "evidence" "/var/lib/cats" "remediation_jobs" "/tmp/cats-remediation-jobs"
                   "patch_jobs" "/tmp/cats-patch-jobs" "public_jobs" "/tmp/cats-public-jobs" "discovery_uploads" "/data/discovery-uploads"
                   "export_jobs" "/data/export-jobs" }}
{{- $writable = list "export_jobs" }}
{{- end }}
{{- range $subPath, $path := $mounts }}
- name: data
  mountPath: {{ $path }}
  subPath: {{ $subPath }}
  {{- if not (has $subPath $writable) }}
  readOnly: true
  {{- end }}
{{- end }}
{{- end }}
