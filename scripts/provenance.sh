#!/usr/bin/env bash
# Record what is actually deployed: binary hash and VCS revision, image ids and
# digests, container ids, and the tool-catalog fingerprint. Emits JSON on stdout
# so a deployment can be compared later instead of trusted from memory.
#
# Usage: scripts/provenance.sh <binary> [container...]
set -euo pipefail

bin="${1:?usage: provenance.sh <binary> [container...]}"
shift || true
[[ -f "$bin" ]] || { echo "no such binary: $bin" >&2; exit 1; }

sha=$(sha256sum "$bin" | awk '{print $1}')
mod=$(go version -m "$bin")
rev=$(awk '$1=="build" && $2 ~ /^vcs\.revision=/{sub("vcs\\.revision=","",$2); print $2}' <<<"$mod")
dirty=$(awk '$1=="build" && $2 ~ /^vcs\.modified=/{sub("vcs\\.modified=","",$2); print $2}' <<<"$mod")
tags=$(awk '$1=="build" && $2 ~ /^-tags=/{sub("-tags=","",$2); print $2}' <<<"$mod")
head=$(git rev-parse HEAD 2>/dev/null || true)

containers=("$@")
if [[ ${#containers[@]} -eq 0 ]]; then
  mapfile -t containers < <(podman ps --format '{{.Names}}' 2>/dev/null | grep '^antifox' || true)
fi

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
{
  for c in "${containers[@]}"; do
    img=$(podman inspect "$c" --format '{{.ImageName}}' 2>/dev/null || true)
    img_id=$(podman inspect "$c" --format '{{.Image}}' 2>/dev/null || true)
    cid=$(podman inspect "$c" --format '{{.Id}}' 2>/dev/null || true)
    digest=$(podman image inspect "$img_id" --format '{{join .RepoDigests ","}}' 2>/dev/null || true)
    printf '%s\t%s\t%s\t%s\t%s\n' "$c" "$img" "$img_id" "$digest" "$cid"
  done
} > "$tmp.containers"

fingerprint=""
if command -v psql >/dev/null 2>&1; then
  fingerprint=$(psql -X -At -d postgres -c "select value from settings where key='kali_tool_catalog_v2'" 2>/dev/null || true)
fi

BIN="$bin" SHA="$sha" REV="$rev" DIRTY="$dirty" TAGS="$tags" HEAD="$head" \
FINGERPRINT="$fingerprint" CONTAINERS_FILE="$tmp.containers" python3 - <<'PY'
import json, os, datetime
rows = []
path = os.environ["CONTAINERS_FILE"]
if os.path.exists(path):
    for line in open(path):
        parts = line.rstrip("\n").split("\t")
        while len(parts) < 5:
            parts.append("")
        name, image, image_id, digest, cid = parts
        rows.append({
            "container": name, "image": image, "image_id": image_id,
            "repo_digests": [d for d in digest.split(",") if d],
            "container_id": cid,
        })
record = {
    "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "binary": os.environ["BIN"],
    "sha256": os.environ["SHA"],
    "vcs_revision": os.environ["REV"],
    "vcs_modified": os.environ["DIRTY"],
    "build_tags": os.environ["TAGS"],
    "worktree_head": os.environ["HEAD"],
    "matches_worktree_head": bool(os.environ["HEAD"]) and os.environ["REV"] == os.environ["HEAD"],
    "catalog_fingerprint": os.environ["FINGERPRINT"],
    "containers": rows,
}
print(json.dumps(record, indent=2))
PY
