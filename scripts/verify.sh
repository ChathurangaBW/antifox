#!/usr/bin/env bash
# Local verification entrypoint. Fails on the first failing step and never
# masks a failure behind a pipe (set -o pipefail). Database-backed Go tests run
# when ANTIFOX_PG_DSN is set; they skip themselves otherwise.
#
# Usage: scripts/verify.sh
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== go vet =="
go vet ./...

echo "== go test =="
# Database-backed tests across packages share one PostgreSQL instance, so
# packages must not run concurrently and race on global settings.
go test -p 1 -count=1 ./...

echo "== doc links =="
python3 scripts/check-doc-links.py

echo "== signed artifact fixtures =="
bash scripts/test-verify-artifact.sh

echo "== signed release fixtures =="
bash scripts/test-verify-release.sh

echo "== embedded UI staging fixture =="
bash scripts/test-stage-embedded-ui.sh

echo "== i18n keys =="
node scripts/check-i18n-keys.mjs

echo "== web typecheck =="
(cd web && npx tsc --noEmit)

echo "== shared UI helper regressions =="
node --test web/e2e/search-snippet.test.mjs web/e2e/stable-keys.test.mjs

if [[ -n "${ANTIFOX_E2E_PG_DSN:-}" ]]; then
  echo "== browser E2E =="
  (cd web && npm run test:e2e:security)
fi

echo "verify: OK"
