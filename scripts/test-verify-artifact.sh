#!/usr/bin/env bash
# Offline regression test. All keys and files are throwaway fixtures.
set -euo pipefail
umask 077
verify="$(dirname "$0")/verify-artifact.sh"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
for key in signer other; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/$key.key"
  openssl pkey -in "$tmp/$key.key" -pubout -out "$tmp/$key.pem"
done
sign() {
  openssl dgst -sha256 -sign "$tmp/signer.key" -out "$tmp/sig" "$tmp/record"
}
check() {
  bash "$verify" "$tmp/data" "$tmp/record" "$tmp/sig" "$tmp/${1:-signer}.pem"
}
reject() {
  if check "${2:-signer}" > "$tmp/output" 2>&1; then
    echo "FAIL: accepted $1" >&2
    exit 1
  fi
  echo "PASS: rejected $1"
}
printf fixture > "$tmp/data"
hash=$(sha256sum "$tmp/data" | cut -d' ' -f1)
printf '{"sha256":"%s"}' "$hash" > "$tmp/record"
sign
check
reject 'wrong public key' other
printf altered > "$tmp/data"
reject 'altered binary'
printf fixture > "$tmp/data"
printf ' ' >> "$tmp/record"
reject 'altered record'
printf '{"sha256":"bad","sha256":"%s"}' "$hash" > "$tmp/record"
sign
reject 'ambiguous signed digest'
printf '{}' > "$tmp/record"
sign
reject 'missing signed digest'
