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
go test -count=1 ./...

echo "== doc links =="
python3 scripts/check-doc-links.py

echo "== signed artifact fixtures =="
bash scripts/test-verify-artifact.sh

echo "== signed release fixtures =="
bash scripts/test-verify-release.sh

echo "== i18n keys =="
node scripts/check-i18n-keys.mjs

echo "== web typecheck =="
(cd web && npx tsc --noEmit)

echo "verify: OK"
