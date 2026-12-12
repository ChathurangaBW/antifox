#!/usr/bin/env bash
# Write or check the per-profile tool version lock.
#
# The lock is captured from the built image, so it records exactly what the
# image contains: apt package versions, pipx package versions, bundled-binary
# hashes, git commits for git/clone tools, and ProjectDiscovery binary hashes.
#
# Usage:
#   lock-versions.sh <profile>           # write locks/<profile>.lock
#   lock-versions.sh <profile> --check   # fail if the image no longer matches
#   lock-versions.sh --all [--check]
#
# A changed lock means the image was rebuilt with different tool versions:
# review the diff and commit it deliberately.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)

ENGINE=${ENGINE:-}
if [[ -z "$ENGINE" ]]; then
  for candidate in podman docker; do
    if command -v "$candidate" >/dev/null 2>&1; then ENGINE=$candidate; break; fi
  done
fi
[[ -n "$ENGINE" ]] || { echo "lock-versions: podman or docker is required" >&2; exit 2; }

mode="write"
args=()
for arg in "$@"; do
  case "$arg" in
    --check) mode=check ;;
    --all)   args=(recon web windows re reporting) ;;
    *)       args+=("$arg") ;;
  esac
done
((${#args[@]})) || args=(recon web windows re reporting)

mkdir -p "$here/locks"
status=0

for profile in "${args[@]}"; do
  image="antifox-worker-$profile:local"
  if ! "$ENGINE" image exists "$image" 2>/dev/null; then
    echo "lock-versions: $image not built; skipping" >&2
    status=1
    continue
  fi
  image_id=$("$ENGINE" image inspect --format '{{.Id}}' "$image")
  lock="$here/locks/$profile.lock"
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT

  {
    echo "# profile=$profile"
    echo "# image=$image_id"
    echo "# captured_by=lock-versions.sh from the built image"
    "$ENGINE" run --rm -i --entrypoint /bin/bash "$image" -s "$profile" \
      < "$here/lock-capture.sh" | sort
  } > "$tmp"

  if [[ "$mode" == check ]]; then
    if [[ ! -f "$lock" ]]; then
      echo "lock-versions: $lock missing (run without --check to create it)" >&2
      status=1
    elif ! diff -u -I '^# image=' "$lock" "$tmp"; then
      echo "lock-versions: $profile drifted from $lock" >&2
      status=1
    else
      echo "lock-versions: $profile matches ($(grep -vc '^#' "$lock") tools)"
    fi
  else
    mv "$tmp" "$lock"
    trap - EXIT
    echo "lock-versions: wrote $lock ($(grep -vc '^#' "$lock") tools)"
  fi
done
exit "$status"
