{{- define "tokencrumb.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "tokencrumb.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "tokencrumb.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "tokencrumb.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Selector labels of one component: (dict "root" $ "component" "console") */}}
{{- define "tokencrumb.selector" -}}
app.kubernetes.io/name: {{ include "tokencrumb.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "tokencrumb.openshift" -}}
{{- if eq (toString .Values.openshift) "auto" -}}
{{- .Capabilities.APIVersions.Has "security.openshift.io/v1" -}}
{{- else -}}
{{- .Values.openshift -}}
{{- end -}}
{{- end -}}

{{- define "tokencrumb.podSecurityContext" -}}
{{- $ctx := deepCopy .Values.podSecurityContext -}}
{{- if ne (include "tokencrumb.openshift" .) "true" -}}
{{- $_ := set $ctx "fsGroup" .Values.fsGroup -}}
{{- end -}}
{{- toYaml $ctx -}}
{{- end -}}

{{- define "tokencrumb.audience" -}}
{{- default .Values.console.gatewayPublicUrl .Values.audience -}}
{{- end -}}

{{- define "tokencrumb.consoleSecret" -}}
{{- if .Values.console.auth.oidc.existingSecret -}}
{{- .Values.console.auth.oidc.existingSecret -}}
{{- else -}}
{{- printf "%s-console-oidc" (include "tokencrumb.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "tokencrumb.exchangeUrl" -}}
{{- printf "http://%s-exchange:8787" (include "tokencrumb.fullname" .) -}}
{{- end -}}

{{/* The exchange key is pinned from values (ConfigMap) or on first start (console volume). */}}
{{- define "tokencrumb.pinFromValues" -}}
{{- and .Values.exchange.enabled (ne .Values.exchange.rootKey.publicKey "") -}}
{{- end -}}

{{- define "tokencrumb.validate" -}}
{{- $mode := .Values.console.auth.mode -}}
{{- if not (has $mode (list "oidc" "basic")) -}}
{{- fail "console.auth.mode must be oidc or basic: the console holds the authority key" -}}
{{- end -}}
{{- if and (eq $mode "oidc") (not .Values.console.auth.oidc.issuer) -}}
{{- fail "console.auth.oidc.issuer is required" -}}
{{- end -}}
{{- if and (eq $mode "oidc") (not .Values.console.auth.oidc.adminGroups) -}}
{{- fail "console.auth.oidc.adminGroups is required" -}}
{{- end -}}
{{- if and (eq $mode "basic") (not .Values.console.auth.basic.existingSecret) -}}
{{- fail "console.auth.basic.existingSecret is required with console.auth.mode=basic" -}}
{{- end -}}
{{- if and .Values.exchange.enabled .Values.exchange.rootKey.existingSecret (not .Values.exchange.rootKey.publicKey) -}}
{{- fail "exchange.rootKey.publicKey is required with exchange.rootKey.existingSecret" -}}
{{- end -}}
{{- if and .Values.exchange.rootKey.publicKey (not (regexMatch "^ed25519/[0-9a-f]{64}$" .Values.exchange.rootKey.publicKey)) -}}
{{- fail "exchange.rootKey.publicKey must be ed25519/<64 hex>" -}}
{{- end -}}
{{- if and .Values.exchange.enabled (not .Values.exchange.rootKey.existingSecret) (not .Values.exchange.persistence.enabled) -}}
{{- fail "the exchange needs exchange.rootKey.existingSecret or exchange.persistence.enabled: its key must survive restarts" -}}
{{- end -}}
{{- if and (not .Values.console.persistence.enabled) (not .Values.console.persistence.existingClaim) -}}
{{- fail "console.persistence.enabled is required: the console's keys and audit log must survive restarts" -}}
{{- end -}}
{{- end -}}
