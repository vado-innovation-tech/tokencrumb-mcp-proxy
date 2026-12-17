#!/usr/bin/env bash
# Local CI, run on the maintainer's machine (there is no CI on GitHub).
# Covers what the former GitHub workflow ran: format, Clippy, tests on stable and on the
# MSRV (1.89), docs, vendor and docs checks, smoke tests, interop fixture, secret scan,
# dependency audit, container images, console tests, compose and Helm chart checks.
#
#   scripts/ci.sh                    # everything
#   CI_SKIP_IMAGES=1 scripts/ci.sh   # without the container builds
#   CI_SKIP_MSRV=1 scripts/ci.sh     # without the 1.89 test run
# Needs: rustup (stable + 1.89), python3, uv, docker (colima), gitleaks, cargo-audit,
# shellcheck, helm, kubeconform.
set -euo pipefail
cd "$(dirname "$0")/.."
step() { printf '\n\033[1m▶ %s\033[0m\n' "$*"; }

# Python 3.12 (tomllib, console) in a throwaway venv, first on PATH for the tools/ scripts.
venv="$(mktemp -d)"
trap 'rm -rf "$venv"' EXIT
uv venv --quiet --python 3.12 "$venv"
uv pip install --quiet --python "$venv/bin/python" -r console/requirements.txt
export PATH="$venv/bin:$PATH"

step "rustfmt and Clippy"
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
step "Tests (stable)"
cargo test --workspace --locked
if [ -z "${CI_SKIP_MSRV:-}" ]; then
  step "Tests (MSRV 1.89)"
  CARGO_TARGET_DIR=target/msrv cargo +1.89 test --workspace --locked
fi
step "Docs"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
step "Vendor and docs checks"
python3 tools/check_vendor.py
python3 tools/check_docs.py
step "Smoke tests and interop"
cargo build --locked --bin tokencrumb
python3 tools/smoke.py --binary target/debug/tokencrumb
python3 tools/smoke.py --binary target/debug/tokencrumb --tls
cargo run --locked -p tokencrumb-interop -- crates/tokencrumb-mcp-proxy/tests/fixtures/java_mandate.json

step "Secret scan (gitleaks)"
gitleaks git --log-opts="--all" --redact --no-banner
gitleaks dir --redact --no-banner

step "Dependency audit"
python3 tools/audit_dependencies.py

step "Console tests"
python3 -m unittest discover -s console/tests

step "Compose"
(
  cd deploy/compose
  env_tmp=0
  if [ ! -f .env ]; then cp .env.example .env; env_tmp=1; fi
  docker compose config --quiet
  COMPOSE_PROFILES='' OIDC_ISSUER=https://idp.example/realms/corp docker compose config --quiet
  docker compose -f compose.yaml -f compose.smoke.yaml --profile smoke config --quiet
  [ "$env_tmp" = 1 ] && rm -f .env
  shellcheck smoke/run.sh
  python3 -m py_compile smoke/smoke.py smoke/mcp_demo.py
)

step "Helm chart"
shellcheck deploy/helm/tokencrumb/ci/check.sh
deploy/helm/tokencrumb/ci/check.sh

if [ -z "${CI_SKIP_IMAGES:-}" ]; then
  step "Container images (linux/amd64)"
  docker buildx build --platform linux/amd64 --load -f deploy/Dockerfile -t tokencrumb-mcp-proxy:ci .
  docker run --rm --platform linux/amd64 tokencrumb-mcp-proxy:ci --help >/dev/null
  docker run --rm --platform linux/amd64 tokencrumb-mcp-proxy:ci --version
  docker buildx build --platform linux/amd64 --load -f console/Dockerfile -t tokencrumb-console:ci .
  if docker run --rm --platform linux/amd64 tokencrumb-console:ci 2>"$venv/err.txt"; then
    echo "the console started without administrator sign-in" >&2; exit 1
  fi
  grep -q 'CONSOLE_AUTH is not set' "$venv/err.txt"
fi
printf '\n\033[32m✔ CI passed\033[0m\n'
