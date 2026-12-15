#!/usr/bin/env bash
# Bring up the all-in-one stack with throwaway secrets, run the end-to-end check, tear it down.
#   deploy/compose/smoke/run.sh            # released images
#   CONSOLE_IMAGE=tokencrumb-console:dev EXCHANGE_IMAGE=... KEYCLOAK_IMAGE=... deploy/compose/smoke/run.sh
# Keep the stack for inspection with KEEP=1. Needs Docker Compose 2.24 or later, and ports 80/443.
set -euo pipefail
cd "$(dirname "$0")/.."

secret() { openssl rand -hex 24; }
env_file=$(mktemp)
trap 'rm -f "$env_file"' EXIT
cat > "$env_file" <<ENV
TOKENCRUMB_DOMAIN=localhost
TOKENCRUMB_TLS=internal
COMPOSE_PROFILES=keycloak
KEYCLOAK_ADMIN_PASSWORD=$(secret)
KEYCLOAK_DB_PASSWORD=$(secret)
TOKENCRUMB_ADMIN_PASSWORD=$(secret)
CONSOLE_OIDC_CLIENT_SECRET=$(secret)
TOKENCRUMB_CLI_PASSWORD_GRANT=true
EXCHANGE_ROLE_RIGHTS=[{ role: tokencrumb-users, tool: echo, operation: read }]
ENV
compose=(docker compose -p tokencrumb-smoke --env-file "$env_file" -f compose.yaml -f compose.smoke.yaml)

cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    "${compose[@]}" ps -a || true
    "${compose[@]}" logs --no-color --tail 80 || true
  fi
  if [ "${KEEP:-0}" != 1 ]; then
    "${compose[@]}" --profile smoke down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -f "$env_file"
  exit "$status"
}
trap cleanup EXIT

"${compose[@]}" up -d --wait --wait-timeout 600
"${compose[@]}" --profile smoke run --rm smoke
