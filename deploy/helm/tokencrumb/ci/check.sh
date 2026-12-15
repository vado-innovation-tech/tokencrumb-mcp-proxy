#!/usr/bin/env bash
# Lint the chart and validate its manifests for the supported variants (helm, kubeconform).
#   deploy/helm/tokencrumb/ci/check.sh
set -euo pipefail
chart="$(cd "$(dirname "$0")/.." && pwd)"
key="ed25519/$(printf '0%.0s' $(seq 64))"
helm lint --strict "$chart"
validate() {
  echo "== ${1}"
  shift
  helm template check "$chart" "$@" \
    | kubeconform -strict -summary -ignore-missing-schemas -kubernetes-version 1.29.0
}
validate "defaults"
validate "OpenShift: routes, network policy, no fsGroup" \
  --api-versions security.openshift.io/v1 --set route.enabled=true --set networkPolicy.enabled=true
validate "ingress, exchange key from a Secret, client secret in values" \
  --set ingress.enabled=true --set ingress.console.tlsSecret=tls \
  --set exchange.rootKey.existingSecret=exchange-root --set exchange.rootKey.publicKey="$key" \
  --set console.auth.oidc.clientSecret=placeholder
validate "basic sign-in, no exchange" \
  --set console.auth.mode=basic --set console.auth.basic.existingSecret=console-basic \
  --set exchange.enabled=false
if grep -q fsGroup <<<"$(helm template check "$chart" --api-versions security.openshift.io/v1)"; then
  echo "fsGroup set on OpenShift" >&2; exit 1
fi
for refused in "console.auth.mode=none" "exchange.rootKey.existingSecret=s" "exchange.rootKey.publicKey=bad"; do
  if helm template check "$chart" --set "$refused" >/dev/null 2>&1; then
    echo "accepted: $refused" >&2; exit 1
  fi
done
echo "chart OK"
