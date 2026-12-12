#!/usr/bin/env bash
# Build, verify, and record worker images for one or more profiles.
#
#   ./build.sh                 # every profile
#   ./build.sh web windows     # selected profiles
#   BUNDLE=/path/to/release ./build.sh
#   DRY_RUN=1 ./build.sh web   # print commands without executing
#
# Images are local only: this script never pushes. Publish by digest in your
# registry after reviewing dist/worker-images.txt.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
cd "$here"

dry_run=${DRY_RUN:-0}

ENGINE=${ENGINE:-}
if [[ -z "$ENGINE" ]]; then
  for candidate in docker podman; do
    if command -v "$candidate" >/dev/null 2>&1; then ENGINE=$candidate; break; fi
  done
fi
if [[ -z "$ENGINE" ]]; then
  if (( dry_run )); then
    ENGINE=docker
  else
    echo "build: neither docker nor podman found; install one or set ENGINE" >&2
    exit 2
  fi
fi

# Named build contexts and RUN --mount require BuildKit.
if [[ "$ENGINE" == "docker" ]]; then
  export DOCKER_BUILDKIT=1
fi

BASE_IMAGE=${BASE_IMAGE:-docker.io/kalilinux/kali-rolling}
GO_IMAGE=${GO_IMAGE:-docker.io/library/golang:1.25-bookworm}
BUNDLE=${BUNDLE:-}

if [[ -n "$BUNDLE" ]]; then
  src="$BUNDLE/tools"
  [[ -d "$src" ]] || src="$BUNDLE"
  if [[ ! -d "$src" ]]; then
    echo "build: BUNDLE=$BUNDLE contains no tools directory" >&2
    exit 2
  fi
  mkdir -p bundle
  cp -a "$src"/. bundle/
  echo "build: staged bundle tools from $src"
fi

if (( dry_run )); then
  base_pinned="$BASE_IMAGE"
  go_pinned="$GO_IMAGE"
else
  "$ENGINE" pull "$BASE_IMAGE" >/dev/null
  base_pinned=$("$ENGINE" image inspect --format '{{index .RepoDigests 0}}' "$BASE_IMAGE")
  if [[ -z "$base_pinned" ]]; then
    echo "build: could not resolve a digest for $BASE_IMAGE; refusing an unpinned base" >&2
    exit 2
  fi
  "$ENGINE" pull "$GO_IMAGE" >/dev/null
  go_pinned=$("$ENGINE" image inspect --format '{{index .RepoDigests 0}}' "$GO_IMAGE")
  if [[ -z "$go_pinned" ]]; then
    echo "build: could not resolve a digest for $GO_IMAGE; refusing an unpinned builder" >&2
    exit 2
  fi
fi

if (($#)); then
  profiles=("$@")
else
  profiles=()
  for f in profiles/*.txt; do profiles+=("$(basename "$f" .txt)"); done
fi

for profile in "${profiles[@]}"; do
  if [[ ! -f "profiles/$profile.txt" ]]; then
    echo "build: unknown profile '$profile'" >&2
    exit 2
  fi
done

mkdir -p dist
touch dist/worker-images.txt

for profile in "${profiles[@]}"; do
  tag="antifox-worker-$profile:local"
  build_cmd=( "$ENGINE" build )
  # Podman defaults to the OCI manifest, which drops SHELL and other
  # Dockerfile-only instructions; Docker has no --format flag.
  if [[ "$ENGINE" == "podman" ]]; then
    build_cmd+=( --format docker )
  fi
  build_cmd+=(
    --build-arg "BASE=$base_pinned"
    --build-arg "GO_IMAGE=$go_pinned"
    --build-arg "PROFILE=$profile"
    --build-arg "KALI_MIRROR=${KALI_MIRROR:-}"
    --build-context "bundle=$here/bundle"
    --label "org.antifox.profile=$profile"
    --tag "$tag"
    .
  )
  echo "==> building $profile"
  if (( dry_run )); then
    printf '+'; printf ' %q' "${build_cmd[@]}"; printf '\n'
  else
    "${build_cmd[@]}"
  fi

  echo "==> verifying $profile as the runtime user"
  test_cmd=( "$ENGINE" run --rm --entrypoint /opt/antifox/acceptance.sh "$tag" "$profile" )
  if (( dry_run )); then
    printf '+'; printf ' %q' "${test_cmd[@]}"; printf '\n'
  else
    "${test_cmd[@]}" | tee "dist/acceptance-$profile.txt"
  fi

  if (( dry_run )); then
    printf '%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$profile" "$tag" "dry-run" | tee -a dist/worker-images.txt
  else
    image_id=$("$ENGINE" image inspect --format '{{.Id}}' "$tag")
    printf '%s\t%s\t%s\t%s\t%s\n' \
      "$(date -u +%FT%TZ)" "$profile" "$tag" "$image_id" "$base_pinned" \
      | tee -a dist/worker-images.txt
  fi
done

echo "build: complete. Digests recorded in deploy/worker/dist/worker-images.txt"
