#!/usr/bin/env bash
# Sync AntiFox skills from a git repository at a pinned ref.
#
# AntiFox reads skills from ANTIFOX_SKILL_DIR (or config `skill_dir`). This
# script fills that directory from a repository so the skill library is
# versioned in git instead of being edited on the deployment host.
#
# Usage:
#   skills-sync.sh --repo URL --ref REF [--subdir skills] --dest DIR
#                  [--prune] [--force]
#
#   --repo    any git URL (https://github.com/owner/repo, ssh, or a local path)
#   --ref     branch, tag, or commit SHA. Use a SHA for a reproducible deployment.
#   --subdir  directory inside the repo that holds the skill folders (default: skills)
#   --dest    target skill directory (usually <data>/skills or a path on /state)
#   --prune   remove skill folders in --dest that the repo no longer has
#   --force   allow writing into a non-empty --dest without --prune
#
# Every skill folder must contain SKILL.md; the sync aborts before touching
# --dest if any is missing. A .skills-provenance.json file records exactly
# which repo, ref, and commit produced the directory.
set -euo pipefail

repo=""
ref=""
subdir="skills"
dest=""
prune=0
force=0

die() { echo "skills-sync: $*" >&2; exit 1; }

while (($#)); do
  case "$1" in
    --repo)   repo="${2:?--repo needs a value}"; shift 2 ;;
    --ref)    ref="${2:?--ref needs a value}"; shift 2 ;;
    --subdir) subdir="${2:?--subdir needs a value}"; shift 2 ;;
    --dest)   dest="${2:?--dest needs a value}"; shift 2 ;;
    --prune)  prune=1; shift ;;
    --force)  force=1; shift ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) die "unknown argument '$1'" ;;
  esac
done

[[ -n "$repo" ]] || die "--repo is required"
[[ -n "$ref" ]]  || die "--ref is required (branch, tag, or commit SHA)"
[[ -n "$dest" ]] || die "--dest is required"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

git init -q "$tmp"
git -C "$tmp" remote add origin "$repo"
git -C "$tmp" fetch -q --depth 1 origin "$ref" || die "cannot fetch '$ref' from $repo"
git -C "$tmp" checkout -q FETCH_HEAD
commit=$(git -C "$tmp" rev-parse HEAD)

src="$tmp/$subdir"
[[ -d "$src" ]] || die "'$subdir' not found in $repo at $ref"

# Validate the whole tree before touching the destination.
mapfile -t names < <(find "$src" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort)
((${#names[@]})) || die "no skill folders in $src"
for name in "${names[@]}"; do
  [[ -f "$src/$name/SKILL.md" ]] || die "skill '$name' has no SKILL.md; refusing partial sync"
done

if [[ -e "$dest" && -n "$(ls -A "$dest" 2>/dev/null)" ]]; then
  if (( ! prune && ! force )); then
    die "$dest is not empty; pass --prune (exact mirror) or --force (overwrite matching skills)"
  fi
fi
mkdir -p "$dest"

copied=0
for name in "${names[@]}"; do
  rm -rf "${dest:?}/$name"
  cp -a "$src/$name" "$dest/$name"
  copied=$((copied + 1))
done

removed=0
if ((prune)); then
  for existing in "$dest"/*/; do
    [[ -d "$existing" ]] || continue
    name=$(basename "$existing")
    [[ -d "$src/$name" ]] && continue
    rm -rf "${dest:?}/$name"
    removed=$((removed + 1))
  done
fi

python3 - "$dest/.skills-provenance.json" "$repo" "$ref" "$commit" "$subdir" "$copied" "$removed" <<'PY'
import json, sys, datetime
path, repo, ref, commit, subdir, copied, removed = sys.argv[1:]
json.dump({
    "repo": repo,
    "requested_ref": ref,
    "commit": commit,
    "subdir": subdir,
    "synced_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    "skills": int(copied),
    "removed": int(removed),
}, open(path, "w"), indent=2)
open(path, "a").write("\n")
PY

echo "skills-sync: $copied skills from $repo@$commit ($subdir) -> $dest"
((prune)) && echo "skills-sync: pruned $removed stale skill folder(s)"
echo "skills-sync: provenance written to $dest/.skills-provenance.json"
