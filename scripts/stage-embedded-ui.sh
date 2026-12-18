#!/usr/bin/env bash
# Replace the ignored embedded UI export without carrying forward stale chunks.
# The previous export is preserved beside the new one for manual recovery.
set -euo pipefail

source_dir="${1:-web/out}"
dest_dir="${2:-server/webui/dist}"
[[ -f "$source_dir/index.html" && -d "$source_dir/_next" ]] || {
  echo "stage-embedded-ui: a complete static export is required" >&2
  exit 1
}
[[ "$source_dir" != "$dest_dir" ]] || {
  echo "stage-embedded-ui: source and destination must differ" >&2
  exit 1
}
mkdir -p "$(dirname "$dest_dir")"
if [[ -d "$dest_dir" ]] && diff -qr "$source_dir" "$dest_dir" >/dev/null; then
  echo "stage-embedded-ui: export already matches"
  exit 0
fi

stage=$(mktemp -d "$(dirname "$dest_dir")/.dist-stage.XXXXXXXX")
cp -a "$source_dir/." "$stage/"
diff -qr "$source_dir" "$stage" >/dev/null
previous=""
if [[ -e "$dest_dir" ]]; then
  previous=$(mktemp -d "$(dirname "$dest_dir")/.dist-previous.XXXXXXXX")
  mv "$dest_dir" "$previous/dist"
fi
if ! mv "$stage" "$dest_dir"; then
  if [[ -n "$previous" ]]; then
    mv "$previous/dist" "$dest_dir"
  fi
  echo "stage-embedded-ui: replacement failed; previous export restored" >&2
  exit 1
fi
diff -qr "$source_dir" "$dest_dir" >/dev/null
echo "stage-embedded-ui: export matches"
if [[ -n "$previous" ]]; then
  echo "stage-embedded-ui: previous export preserved at $previous/dist"
fi
