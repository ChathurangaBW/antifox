#!/usr/bin/env bash
# Verify that every tool declared by a worker profile resolves and reports a
# version. Used at image build time and as the running container's health probe.
#
# Usage: acceptance.sh <profile>
set -uo pipefail

ROOT="${ROOT:-/opt/antifox}"
MAP="$ROOT/tools.map"

profile="${1:?usage: acceptance.sh <profile>}"
profile_file="$ROOT/profiles/$profile.txt"
if [[ ! -f "$profile_file" ]]; then
  echo "acceptance: unknown profile '$profile'" >&2
  exit 2
fi

status=0
checked=0

report_ok() { printf 'OK      %-18s %s\n' "$1" "$2"; }
report_missing() { printf 'MISSING %-18s %s\n' "$1" "$2"; status=1; }

while IFS= read -r tool; do
  [[ -z "$tool" ]] && continue
  row=$(awk -F'|' -v t="$tool" '!/^[[:space:]]*#/ && NF >= 5 && $1 == t { print; exit }' "$MAP")
  if [[ -z "$row" ]]; then
    report_missing "$tool" "not present in tools.map"
    continue
  fi
  IFS='|' read -r _ _method _pkg check vflag <<<"$row"
  checked=$((checked + 1))

  case "$check" in
    bin:*)
      binary="${check#bin:}"
      if ! path=$(command -v "$binary" 2>/dev/null); then
        report_missing "$tool" "$binary not on PATH"
        continue
      fi
      detail="$path"
      if [[ -n "${vflag:-}" && "$vflag" != "-" ]]; then
        # Probe with stdin from /dev/null: some tools read stdin and would
        # otherwise consume the remaining profile lines of this loop.
        version=$(timeout 15 "$binary" "$vflag" </dev/null 2>&1 | head -n 1 || true)
        [[ -n "$version" ]] && detail="$version"
      fi
      report_ok "$tool" "$detail"
      ;;
    py:*)
      module="${check#py:}"
      if python3 -c "import $module" >/dev/null 2>&1; then
        report_ok "$tool" "python module '$module' importable"
      else
        report_missing "$tool" "python module '$module' not importable"
      fi
      ;;
    pyx:*)
      rest="${check#pyx:}"
      venv_pkg="${rest%%:*}"
      module="${rest#*:}"
      python="/opt/pipx/venvs/$venv_pkg/bin/python"
      if [[ -x "$python" ]] && "$python" -c "import $module" >/dev/null 2>&1; then
        report_ok "$tool" "python module '$module' in pipx venv '$venv_pkg'"
      else
        report_missing "$tool" "python module '$module' not importable from $python"
      fi
      ;;
    dir:*)
      dir="${check#dir:}"
      if [[ -d "$dir" ]]; then
        count=$(find "$dir" -type f 2>/dev/null | head -n 2000 | wc -l)
        report_ok "$tool" "$dir ($count files)"
      else
        report_missing "$tool" "$dir missing"
      fi
      ;;
    *)
      report_missing "$tool" "unsupported check '$check'"
      ;;
  esac
done < <(awk '!/^[[:space:]]*#/ && NF {print $1}' "$profile_file")

for base in bash curl jq python3; do
  if command -v "$base" >/dev/null 2>&1; then
    report_ok "$base" "$(command -v "$base")"
  else
    report_missing "$base" "required runtime binary missing"
  fi
done

if ((status != 0)); then
  echo "acceptance: FAILED for profile '$profile' ($checked profile tools checked)" >&2
  exit 1
fi
echo "acceptance: PASSED for profile '$profile' ($checked profile tools checked)"
