#!/usr/bin/env bash
# Browser E2E for the security settings and review UI.
# Requires ANTIFOX_E2E_PG_DSN pointing at a disposable, empty PostgreSQL
# database (the vector extension is created by the caller). The script starts
# the real Go API and Next web servers, drives Chromium, then stops both.
set -euo pipefail
set -m
here=$(cd "$(dirname "$0")" && pwd)
web=$(cd "$here/.." && pwd)
repo=$(cd "$web/.." && pwd)
: "${ANTIFOX_E2E_PG_DSN:?set ANTIFOX_E2E_PG_DSN to a disposable empty PostgreSQL database}"
api_port=${ANTIFOX_E2E_API_PORT:-18787}
web_port=${ANTIFOX_E2E_WEB_PORT:-13000}
password=${ANTIFOX_E2E_PASSWORD:-E2e-Fixture-Password-2026!}
data=$(mktemp -d)
api_log=$(mktemp)
web_log=$(mktemp)
api_pid=""
web_pid=""
cleanup() {
  if [[ -n "$web_pid" ]]; then kill -- -"$web_pid" 2>/dev/null || true; fi
  if [[ -n "$api_pid" ]]; then kill -- -"$api_pid" 2>/dev/null || true; fi
  wait 2>/dev/null || true
  rm -rf -- "$data"
  if [[ ${ANTIFOX_E2E_KEEP_LOGS:-0} == 1 ]]; then
    echo "API log: $api_log"
    echo "Web log: $web_log"
  else
    rm -f -- "$api_log" "$web_log"
  fi
}
trap cleanup EXIT

wait_for() {
  local url=$1
  for _ in $(seq 1 180); do
    if curl -fsS "$url" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}

go build -o "$data/antifox" "$repo/cmd/antifox"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$data/policy.key" 2>/dev/null
openssl pkey -in "$data/policy.key" -pubout -out "$data/policy.pub" 2>/dev/null
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$data/trust.key" 2>/dev/null
openssl pkey -in "$data/trust.key" -pubout -out "$data/trust.pub" 2>/dev/null
policy_public_key=$(cat "$data/policy.pub")
policy_private_key=$(cat "$data/policy.key")
trust_public_key=$(cat "$data/trust.pub")
trust_private_key=$(cat "$data/trust.key")
(cd "$repo" && exec env ANTIFOX_PG_DSN="$ANTIFOX_E2E_PG_DSN" ANTIFOX_POLICY_PUBLIC_KEY="$policy_public_key" ANTIFOX_TRUST_MANIFEST_PUBLIC_KEY="$trust_public_key" "$data/antifox" \
  -addr "127.0.0.1:$api_port" -proxy "" -data "$data/data" >"$api_log" 2>&1) &
api_pid=$!
if ! wait_for "http://127.0.0.1:$api_port/api/auth/status"; then
  cat "$api_log"
  exit 1
fi
setup_token=$(grep -oE 'Setup token for the /setup page: [0-9a-f]+' "$api_log" | awk '{print $NF}' || true)
if [[ -n "$setup_token" ]]; then
  curl -fsS -X POST -H 'Content-Type: application/json' \
    -d "{\"password\":\"$password\",\"setup_token\":\"$setup_token\"}" \
    "http://127.0.0.1:$api_port/api/auth/init" >/dev/null
fi

# A stale Next/Turbopack cache can intermittently fail on next/font; opt in to a
# clean web build for repeated local runs.
if [[ ${ANTIFOX_E2E_FRESH_WEB:-0} == 1 ]]; then
  rm -rf "$web/.next"
fi
# Use Next's supported Webpack development bundler: Turbopack intermittently
# emits malformed next/font/google import queries and returns /login as 500.
# This keeps the actual app, fonts and browser assertions unchanged.
(cd "$web" && exec env AUTOPENTEST_API="http://127.0.0.1:$api_port" npm run dev -- --webpack --port "$web_port" >"$web_log" 2>&1) &
web_pid=$!
if ! wait_for "http://127.0.0.1:$web_port/login"; then
  cat "$web_log"
  exit 1
fi

ANTIFOX_WEB_URL="http://127.0.0.1:$web_port" ANTIFOX_API_URL="http://127.0.0.1:$api_port" \
  ANTIFOX_E2E_PASSWORD="$password" ANTIFOX_E2E_POLICY_PRIVATE_KEY="$policy_private_key" \
  ANTIFOX_E2E_POLICY_PUBLIC_KEY="$policy_public_key" ANTIFOX_E2E_TRUST_MANIFEST_PRIVATE_KEY="$trust_private_key" \
  node "$here/security-review.mjs"
