#!/usr/bin/env bash
# Sign a release manifest (SHA256SUMS) with the release-authority key.
# The private key is never stored in this repository.
#
# Usage: ANTIFOX_RELEASE_KEY=/path/key.pem scripts/sign-release.sh SHA256SUMS [SIGNATURE]
set -euo pipefail
manifest="${1:?usage: sign-release.sh SHA256SUMS [SIGNATURE]}"
sig="${2:-$manifest.sig}"
key="${ANTIFOX_RELEASE_KEY:?set ANTIFOX_RELEASE_KEY to the private key path}"
[[ -f "$key" ]] || { echo "sign-release: no such key: $key" >&2; exit 1; }
openssl dgst -sha256 -sign "$key" -out "$sig" "$manifest"
echo "sign-release: signed $manifest -> $sig"
