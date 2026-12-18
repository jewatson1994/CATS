{{/* The renderer drops the temporary action's identity when called from a root broker. */}}
{{- define "cats.actionSecurity" -}}
allowPrivilegeEscalation: false
seccompProfile:
  type: Localhost
  localhostProfile: {{ required "actionWorkers.seccompProfile must name the installed kubelet seccomp profile" .root.Values.actionWorkers.seccompProfile | quote }}
{{- with .root.Values.actionWorkers.appArmorProfile }}
appArmorProfile:
  type: Localhost
  localhostProfile: {{ . | quote }}
{{- end }}
{{- if eq .component "discovery-worker" }}
runAsUser: 10003
runAsGroup: 10003
runAsNonRoot: true
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- else }}
runAsUser: 0
runAsGroup: 0
{{- if eq .component "scan-worker" }}
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
  add: [SETUID, SETGID, CHOWN, KILL]
{{- end }}
{{- end }}
{{- end }}

{{- define "cats.scanRegistryEnv" -}}
- {name: DOCKER_CONFIG, value: /run/cats-scan-control/registry-auth}
{{- with .Values.actionWorkers.topicScanRegistryPrefixes }}
- name: CATS_TOPIC_SCAN_REGISTRY_PREFIXES
  value: {{ join "," . | quote }}
{{- end }}
{{- end }}

{{- define "cats.actionEnv" -}}
- name: PYTHONDONTWRITEBYTECODE
  value: "1"
{{- if eq .component "scan-worker" }}
- name: CATS_SCAN_PORTAL_URL
  value: "http://{{ include "cats.fullname" .root }}-control:8001"
{{ include "cats.secretEnv" (dict "root" .root "key" "CATS_SCAN_WORKER_TOKEN") }}
- {name: CATS_SCAN_JOB_ROOT, value: /var/lib/cats-scan}
- {name: HOME, value: /var/lib/cats-scan}
- {name: TMPDIR, value: /var/lib/cats-scan/tmp}
- {name: CATS_SCAN_SCANNER_UID, value: "10002"}
- {name: CATS_SCAN_SCANNER_GID, value: "10002"}
- {name: CATS_SCAN_CONCURRENCY, value: {{ .root.Values.actionWorkers.scanConcurrency | quote }}}
{{ include "cats.scanDiskEnv" .root }}
{{ include "cats.scanRegistryEnv" .root }}
- {name: CATS_IMAGE_SOURCE, value: daemonless}
- {name: HELM_ALLOW_NETWORK, value: "false"}
{{- end }}
{{- if or (eq .component "discovery-worker") (eq .component "remediation-worker") }}
{{ include "cats.databaseEnv" .root }}
{{- if eq .component "discovery-worker" }}
- {name: CATS_DISCOVERY_GITLAB_SOURCES, value: {{ toJson .root.Values.discoveryGitlabSources | quote }}}
{{- end }}
- {name: CATS_DB_POOL_SIZE, value: "2"}
- {name: CATS_DB_MAX_OVERFLOW, value: "0"}
- {name: CATS_DISCOVERY_UPLOAD_ROOT, value: /data/discovery-uploads}
- {name: CATS_DISCOVERY_RENDER_CACHE_DIR, value: /data/discovery-render-cache}
{{- end }}
{{- if ne .component "scan-worker" }}
{{ include "cats.secretEnv" (dict "root" .root "key" "CATS_CONFIG_ENCRYPTION_KEY") }}
{{- end }}
{{- if eq .component "remediation-worker" }}
{{ include "cats.intelligenceEnv" .root }}
- {name: CATS_MODE, value: full}
- {name: CATS_APPROVED_RELEASE_ROOT, value: /var/lib/cats/releases}
- {name: CATS_REPLICA_STORAGE, value: /var/lib/cats/replica}
- {name: CATS_EXPORT_JOB_ROOT, value: /data/export-jobs}
- name: CATS_PATCH_WORKER_URL
  {{- if .root.Values.actionWorkers.patchDockerSocket }}
  value: "http://{{ include "cats.fullname" .root }}-patch-worker:8010"
  {{- else }}
  # An empty URL would make the app launch the patch process in this broker.
  value: "http://127.0.0.1:8010"
  {{- end }}
{{- end }}
{{- if and .root.Values.actionWorkers.patchDockerSocket (or (eq .component "remediation-worker") (eq .component "patch-worker")) }}
{{ include "cats.secretEnv" (dict "root" .root "key" "CATS_PATCH_WORKER_TOKEN") }}
{{- end }}
{{- end }}

{{/* Every shared path is an explicitly scoped subPath mount of the same claim. */}}
{{- define "cats.actionMounts" -}}
- {name: scratch, mountPath: /tmp}
{{- if eq .component "discovery-worker" }}
- {name: data, subPath: discovery_uploads, mountPath: /data/discovery-uploads, readOnly: true}
- {name: data, subPath: discovery_render_cache, mountPath: /data/discovery-render-cache}
{{- else if eq .component "scan-worker" }}
- {name: scan-jobs, mountPath: /var/lib/cats-scan}
{{- if .root.Values.actionWorkers.registryAuthSecret }}
- {name: registry-auth, mountPath: /run/cats-scan-control/registry-auth, readOnly: true}
{{- end }}
{{- else if eq .component "patch-worker" }}
- {name: docker-socket, mountPath: /var/run/docker.sock}
- {name: data, subPath: patch_jobs, mountPath: /tmp/cats-patch-jobs}
{{- else if eq .component "remediation-worker" }}
- {name: data, subPath: evidence, mountPath: /var/lib/cats}
- {name: data, subPath: validator_data, mountPath: /app/data}
- {name: data, subPath: export_jobs, mountPath: /data/export-jobs}
- {name: data, subPath: discovery_uploads, mountPath: /data/discovery-uploads}
- {name: data, subPath: discovery_render_cache, mountPath: /data/discovery-render-cache}
- {name: data, subPath: patch_jobs, mountPath: /tmp/cats-patch-jobs}
- {name: data, subPath: public_jobs, mountPath: /tmp/cats-public-jobs}
- {name: data, subPath: remediation_jobs, mountPath: /tmp/cats-remediation-jobs}
{{- end }}
{{- if ne .component "discovery-worker" }}
- {name: data, subPath: security_grype_db, mountPath: /opt/catscan/grype-db, readOnly: true}
- {name: data, subPath: security_trivy_db, mountPath: /opt/catscan/trivy-cache, readOnly: true}
{{- if ne .component "patch-worker" }}
- {name: data, subPath: security_policy_data, mountPath: /app/policy, readOnly: true}
{{- end }}
{{- end }}
{{- end }}
