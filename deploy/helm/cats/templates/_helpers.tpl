{{/* Services require a DNS label starting with a letter. Keep room for suffixes
     and hash the original name when normalization or truncation is necessary. */}}
{{- define "cats.fullname" -}}
{{- $name := replace "." "-" .Release.Name -}}
{{- if regexMatch "^[0-9]" $name -}}
{{- $name = printf "cats-%s" $name -}}
{{- end -}}
{{- if or (gt (len $name) 37) (ne $name .Release.Name) -}}
{{ printf "%s-%s" ($name | trunc 28 | trimSuffix "-") (sha256sum .Release.Name | trunc 8) }}
{{- else -}}
{{ $name }}
{{- end -}}
{{- end -}}

{{- define "cats.labels" -}}
app.kubernetes.io/name: cats
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
{{- end -}}

{{- define "cats.image" -}}
{{ default (printf "%s:%s" .Values.image.repository .Chart.AppVersion) .Values.image.reference }}
{{- end -}}

{{- define "cats.claim" -}}
{{ default (printf "%s-data" (include "cats.fullname" .)) .Values.persistence.existingClaim }}
{{- end -}}

{{- define "cats.podSpec" -}}
automountServiceAccountToken: false
nodeSelector:
  {{- mergeOverwrite (deepCopy .Values.nodeSelector) (dict "kubernetes.io/os" "linux" "kubernetes.io/arch" "amd64") | toYaml | nindent 2 }}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/* The password travels separately so URI-reserved characters remain literal. */}}
{{- define "cats.dbUrl" -}}
{{- $host := .settings.host -}}
{{- if .settings.enabled -}}
{{- $host = printf "%s-%s" (include "cats.fullname" .root) .suffix -}}
{{- else -}}
{{- $host = required (printf "Set %s.host when the bundled database is disabled" .key) $host -}}
{{- end -}}
{{- /* SQLAlchemy decodes the username but treats the database path literally.
       The schema limits the latter to characters safe in an unescaped path. */ -}}
{{ printf "postgresql+psycopg://%s@%s:%d/%s" (urlquery .settings.username | replace "+" "%20") $host (int .settings.port) .settings.name }}
{{- end -}}

{{- define "cats.scanDiskEnv" -}}
- name: CATS_SCAN_DISK_BYTES
  value: {{ mul .Values.actionWorkers.scanDiskGiB 1073741824 | quote }}
{{- end -}}

{{- define "cats.secretEnv" -}}
- name: {{ .key }}
  valueFrom:
    secretKeyRef:
      name: {{ .root.Values.existingSecret | quote }}
      key: {{ .key }}
{{- end -}}

{{- define "cats.databaseEnv" -}}
- name: DATABASE_URL
  value: {{ include "cats.dbUrl" (dict "root" . "settings" .Values.database "suffix" "db" "key" "database") | quote }}
{{ include "cats.secretEnv" (dict "root" . "key" "PGPASSWORD") }}
{{- end -}}

{{- define "cats.intelligenceEnv" -}}
- name: INTELLIGENCE_DATABASE_URL
  value: {{ include "cats.dbUrl" (dict "root" . "settings" .Values.intelligenceDatabase "suffix" "intel-db" "key" "intelligenceDatabase") | quote }}
{{ include "cats.secretEnv" (dict "root" . "key" "INTELLIGENCE_DB_PASSWORD") }}
{{- end -}}

{{- define "cats.waitForPortal" -}}
- name: wait-for-portal
  image: {{ include "cats.image" . | quote }}
  imagePullPolicy: {{ .Values.image.pullPolicy }}
  command: ["python", "-B", "-c"]
  args:
    - |
      import time, urllib.request
      url = "http://{{ include "cats.fullname" . }}-portal:8000/readyz"
      while True:
          try:
              with urllib.request.urlopen(url, timeout=3):
                  break
          except OSError:
              time.sleep(3)
  securityContext:
    runAsUser: 65534
    runAsNonRoot: true
    readOnlyRootFilesystem: true
    allowPrivilegeEscalation: false
    capabilities: {drop: [ALL]}
    seccompProfile: {type: RuntimeDefault}
{{- end -}}
