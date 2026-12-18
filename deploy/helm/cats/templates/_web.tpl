{{- define "cats.webEnv" -}}
{{- $root := .root -}}
{{ include "cats.databaseEnv" $root }}
{{- if eq $root.Values.mode "full" }}
{{ include "cats.intelligenceEnv" $root }}
{{- end }}
{{ include "cats.secretEnv" (dict "root" $root "key" "CATS_BOOTSTRAP_PASSWORD") }}
{{ include "cats.secretEnv" (dict "root" $root "key" "CATS_CONFIG_ENCRYPTION_KEY") }}
- {name: CATS_BOOTSTRAP_USERNAME, value: {{ $root.Values.bootstrapUsername | quote }}}
- {name: CATS_IMAGE, value: {{ include "cats.image" $root | quote }}}
- {name: CATS_ENV, value: production}
- {name: CATS_DEV_AUTH_BYPASS, value: "false"}
- {name: CATS_MODE, value: {{ $root.Values.mode | quote }}}
- {name: CATS_DEPLOYMENT_VALIDATION_ENABLED, value: "false"}
- {name: SESSION_COOKIE_SECURE, value: {{ $root.Values.secureCookies | quote }}}
- {name: PYTHONDONTWRITEBYTECODE, value: "1"}
- {name: CATS_APPROVED_RELEASE_ROOT, value: /var/lib/cats/releases}
- {name: CATS_REPLICA_STORAGE, value: /var/lib/cats/replica}
- {name: CATS_OCI_HOSTNAME, value: {{ default $root.Values.ingress.ociHost $root.Values.ociHostname | quote }}}
{{- with $root.Values.ingress.portalHost }}
- {name: CATS_PUBLIC_URL, value: {{ printf "https://%s" . | quote }}}
{{- end }}
{{- if and (eq $root.Values.mode "full") (ne .component "oci") }}
- {name: CATS_DISCOVERY_GITLAB_SOURCES, value: {{ toJson $root.Values.discoveryGitlabSources | quote }}}
- {name: CATS_DISCOVERY_UPLOAD_ROOT, value: /data/discovery-uploads}
- {name: CATS_DISCOVERY_RENDER_CACHE_DIR, value: /data/discovery-render-cache}
- {name: CATS_EXPORT_JOB_ROOT, value: /data/export-jobs}
- {name: CATS_PUBLIC_JOB_ROOT, value: /tmp/cats-public-jobs}
{{ include "cats.scanDiskEnv" $root }}
{{- if $root.Values.actionWorkers.enabled }}
{{ include "cats.secretEnv" (dict "root" $root "key" "CATS_SCAN_WORKER_TOKEN") }}
{{- end }}
{{- if and $root.Values.actionWorkers.enabled $root.Values.actionWorkers.patchDockerSocket }}
- {name: CATS_PATCH_WORKER_URL, value: "http://{{ include "cats.fullname" $root }}-patch-worker:8010"}
{{ include "cats.secretEnv" (dict "root" $root "key" "CATS_PATCH_WORKER_TOKEN") }}
{{- else }}
- {name: CATS_PATCH_WORKER_URL, value: "http://127.0.0.1:8010"}
{{- end }}
{{- end }}
{{- end -}}

{{- define "cats.webMounts" -}}
- {name: scratch, mountPath: /tmp}
- {name: data, subPath: evidence, mountPath: /var/lib/cats, readOnly: {{ eq .component "oci" }}}
{{- if eq .component "oci" }}
- {name: data, subPath: oci_proxy_cache, mountPath: /var/cache/cats-oci}
{{- else if eq .root.Values.mode "full" }}
- {name: data, subPath: validator_data, mountPath: /app/data}
- {name: data, subPath: export_jobs, mountPath: /data/export-jobs}
- {name: data, subPath: discovery_uploads, mountPath: /data/discovery-uploads}
- {name: data, subPath: discovery_render_cache, mountPath: /data/discovery-render-cache}
- {name: data, subPath: public_jobs, mountPath: /tmp/cats-public-jobs}
- {name: data, subPath: patch_jobs, mountPath: /tmp/cats-patch-jobs}
- {name: data, subPath: remediation_jobs, mountPath: /tmp/cats-remediation-jobs}
- {name: data, subPath: security_policy_data, mountPath: /app/policy, readOnly: true}
- {name: data, subPath: security_grype_db, mountPath: /opt/catscan/grype-db, readOnly: true}
- {name: data, subPath: security_trivy_db, mountPath: /opt/catscan/trivy-cache, readOnly: true}
{{- end }}
{{- end -}}
