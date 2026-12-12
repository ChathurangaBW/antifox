#!/usr/bin/env bash
# Verify a signed provenance JSON against an independently trusted public key.
set -euo pipefail
if [[ $# != 4 ]]; then
  echo "usage: bash scripts/verify-artifact.sh BINARY RECORD.json SIGNATURE TRUSTED_PUBLIC_KEY.pem" >&2
  exit 2
fi

# Verify and parse the same private snapshot, even if the source path changes.
record=$(mktemp)
trap 'rm -f "$record"' EXIT
cp -- "$2" "$record"
openssl dgst -sha256 -verify "$4" -signature "$3" "$record"
python3 - "$1" "$record" <<'PY'
import hashlib, json, re, sys

def unique_fields(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        sys.exit("duplicate signed record field")
    return record

with open(sys.argv[2], encoding="utf-8") as f:
    record = json.load(f, object_pairs_hook=unique_fields)
    expected = record.get("sha256") if isinstance(record, dict) else None
if not isinstance(expected, str) or not re.fullmatch("[0-9a-f]{64}", expected):
    sys.exit("missing or invalid signed sha256")
digest = hashlib.sha256()
with open(sys.argv[1], "rb") as binary:
    for chunk in iter(lambda: binary.read(1024 * 1024), b""):
        digest.update(chunk)
if expected != digest.hexdigest():
    sys.exit("artifact digest mismatch")
print("Artifact SHA-256 verified:", expected)
PY
