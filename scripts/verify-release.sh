#!/usr/bin/env bash
# Verify a signed release manifest, then check every file it lists.
# Use a public key obtained through a trusted channel, not one downloaded
# alongside the signature.
#
# Usage: scripts/verify-release.sh SHA256SUMS SHA256SUMS.sig TRUSTED_PUBLIC_KEY.pem
set -euo pipefail
if [[ $# != 3 ]]; then
  echo "usage: verify-release.sh SHA256SUMS SHA256SUMS.sig TRUSTED_PUBLIC_KEY.pem" >&2
  exit 2
fi
manifest=$1
sig=$2
pub=$3
openssl dgst -sha256 -verify "$pub" -signature "$sig" "$manifest"
( cd "$(dirname "$manifest")" && sha256sum -c "$(basename "$manifest")" )
