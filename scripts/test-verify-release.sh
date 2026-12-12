#!/usr/bin/env bash
# Offline regression test for sign-release.sh / verify-release.sh.
# All keys and files are throwaway fixtures.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/key.pem"
openssl pkey -in "$tmp/key.pem" -pubout -out "$tmp/pub.pem"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/other.pem"
openssl pkey -in "$tmp/other.pem" -pubout -out "$tmp/other-pub.pem"

printf fixture > "$tmp/artifact.zip"
( cd "$tmp" && sha256sum artifact.zip > SHA256SUMS )
ANTIFOX_RELEASE_KEY="$tmp/key.pem" "$here/sign-release.sh" "$tmp/SHA256SUMS"
"$here/verify-release.sh" "$tmp/SHA256SUMS" "$tmp/SHA256SUMS.sig" "$tmp/pub.pem"

reject() {
  if "$here/verify-release.sh" "$tmp/SHA256SUMS" "$tmp/SHA256SUMS.sig" "$tmp/${2:-pub}.pem" > "$tmp/out" 2>&1; then
    echo "FAIL: accepted $1" >&2
    exit 1
  fi
  echo "PASS: rejected $1"
}
reject 'wrong public key' other-pub
printf altered > "$tmp/artifact.zip"
reject 'altered artifact'
printf fixture > "$tmp/artifact.zip"
printf ' ' >> "$tmp/SHA256SUMS"
reject 'altered manifest'
