#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp_parent="${TMPDIR:-/tmp}"
if [[ -z "${TMPDIR:-}" && -d /tmp/opencode ]]; then
  tmp_parent=/tmp/opencode
fi
tmp=$(mktemp -d "$tmp_parent/embedded-ui-test.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/source/_next/static" "$tmp/embed/_next/static"
printf 'current\n' > "$tmp/source/index.html"
printf 'current\n' > "$tmp/source/_next/static/current.js"
printf 'previous\n' > "$tmp/embed/index.html"
printf 'stale\n' > "$tmp/embed/_next/static/stale.js"

bash "$root/scripts/stage-embedded-ui.sh" "$tmp/source" "$tmp/embed" > "$tmp/first.log"
diff -qr "$tmp/source" "$tmp/embed"
test "$(find "$tmp" -maxdepth 1 -name '.dist-previous.*' | wc -l)" -eq 1
previous=$(find "$tmp" -maxdepth 1 -name '.dist-previous.*' -type d)
test "$(cat "$previous/dist/_next/static/stale.js")" = stale
bash "$root/scripts/stage-embedded-ui.sh" "$tmp/source" "$tmp/embed" > "$tmp/second.log"
grep -q 'already matches' "$tmp/second.log"
test "$(find "$tmp" -maxdepth 1 -name '.dist-previous.*' | wc -l)" -eq 1
if bash "$root/scripts/stage-embedded-ui.sh" "$tmp/missing" "$tmp/embed" > "$tmp/invalid.log" 2>&1; then
  echo 'stage-embedded-ui: accepted missing export' >&2
  exit 1
fi
diff -qr "$tmp/source" "$tmp/embed"
echo 'stage-embedded-ui: PASS (exact replacement, preserved previous, idempotent)'
