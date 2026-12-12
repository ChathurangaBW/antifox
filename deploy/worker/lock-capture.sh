#!/usr/bin/env bash
# Runs INSIDE a worker image: prints one lock line per profile tool.
# Invoked as: bash -s <profile> < lock-capture.sh
set -uo pipefail

ROOT="${ROOT:-/opt/antifox}"
profile="${1:?usage: lock-capture.sh <profile>}"

strip_ansi() { sed 's/\x1b\[[0-9;]*m//g'; }

while IFS= read -r tool; do
  row=$(awk -F'|' -v t="$tool" '
    !/^[[:space:]]*#/ && NF >= 5 && $1 == t { print; found = 1 }
    END { exit found ? 0 : 1 }
  ' "$ROOT/tools.map") || { echo "$tool=UNMAPPED"; continue; }
  IFS='|' read -r _ method pkg check _vflag _entry <<<"$row"

  case "$method" in
    apt)
      ver=$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null) || ver=not-installed
      echo "$tool=apt:$pkg@$ver"
      ;;
    pdtm)
      bin="${check#bin:}"
      path=$(command -v "$bin" 2>/dev/null) || { echo "$tool=pdtm:$pkg@missing"; continue; }
      sha=$(sha256sum "$path" | awk '{print $1}')
      echo "$tool=pdtm:$pkg@sha256:$sha"
      ;;
    pipx)
      py="/opt/pipx/venvs/$pkg/bin/python"
      ver=$("$py" -c "import importlib.metadata as m; print(m.version('$pkg'))" 2>/dev/null) || ver=not-installed
      echo "$tool=pipx:$pkg@$ver"
      ;;
    git)
      ver=$(cat "/opt/git/$tool.version" 2>/dev/null) || ver=unknown
      echo "$tool=git:$pkg@$ver"
      ;;
    bundle)
      ver=$(sha256sum "/usr/local/bin/$pkg" 2>/dev/null | awk '{print $1}') || ver=missing
      echo "$tool=bundle:$pkg@sha256:$ver"
      ;;
    templates)
      ver=$(cat /opt/nuclei-templates.version 2>/dev/null) || ver=unknown
      echo "$tool=templates:$pkg@$ver"
      ;;
    *)
      echo "$tool=UNKNOWN-METHOD:$method"
      ;;
  esac
done < <(awk '!/^[[:space:]]*#/ && NF {print $1}' "$ROOT/profiles/$profile.txt")
