#!/usr/bin/env bash
# Install exactly the tools declared by one worker profile.
#
# Runs at image build time only. Runtime installation stays disabled through
# the `tool_runtime_install=false` setting; this script is the build-side
# counterpart that makes that policy possible.
#
# Usage: install-tools.sh <profile> [--dry-run]
set -euo pipefail

ROOT="${ROOT:-/opt/antifox}"
MAP="$ROOT/tools.map"

profile="${1:?usage: install-tools.sh <profile> [--dry-run]}"
dry_run=0
[[ "${2:-}" == "--dry-run" || "${DRY_RUN:-0}" == "1" ]] && dry_run=1

profile_file="$ROOT/profiles/$profile.txt"
if [[ ! -f "$profile_file" ]]; then
  echo "install-tools: unknown profile '$profile' (expected $profile_file)" >&2
  exit 2
fi
if [[ ! -f "$MAP" ]]; then
  echo "install-tools: tool map missing at $MAP" >&2
  exit 2
fi

tools=$(awk '!/^[[:space:]]*#/ && NF {print $1}' "$profile_file")
if [[ -z "$tools" ]]; then
  echo "install-tools: profile '$profile' declares no tools; nothing to install"
  exit 0
fi

lookup() {
  awk -F'|' -v t="$1" '
    !/^[[:space:]]*#/ && NF >= 5 && $1 == t { print; found = 1 }
    END { exit found ? 0 : 1 }
  ' "$MAP"
}

run() {
  if (( dry_run )); then
    printf '+ %s\n' "$*"
  else
    "$@"
  fi
}

apt_tools=()
pdtm_tools=()
pipx_pkgs=()
git_tools=()
bundle_tools=()
need_templates=0

for tool in $tools; do
  if ! row=$(lookup "$tool"); then
    echo "install-tools: tool '$tool' is not in $MAP — add an explicit installer" >&2
    exit 3
  fi
  IFS='|' read -r _ method pkg _check _vflag _entry <<<"$row"
  case "$method" in
    apt)       apt_tools+=("$pkg") ;;
    pdtm)      pdtm_tools+=("$pkg") ;;
    pipx)      pipx_pkgs+=("$pkg") ;;
    git)       git_tools+=("$tool") ;;
    bundle)    bundle_tools+=("$pkg") ;;
    templates) need_templates=1 ;;
    *)
      echo "install-tools: '$tool' has unknown method '$method'" >&2
      exit 3
      ;;
  esac
done

if ((${#apt_tools[@]})); then
  run apt-get update
  run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${apt_tools[@]}"
  run find /var/lib/apt/lists -mindepth 1 -delete
fi

if ((${#pdtm_tools[@]})); then
  if (( ! dry_run )) && ! command -v pdtm >/dev/null 2>&1; then
    echo "install-tools: pdtm is required for ${pdtm_tools[*]}" >&2
    exit 4
  fi
  for pkg in "${pdtm_tools[@]}"; do
    run pdtm -install "$pkg"
    if (( ! dry_run )); then
      binary="$HOME/.pdtm/go/bin/$pkg"
      if [[ ! -x "$binary" ]]; then
        echo "install-tools: pdtm did not produce $binary" >&2
        exit 4
      fi
      install -m 0755 "$binary" "/usr/local/bin/$pkg"
    fi
  done
fi

if ((${#pipx_pkgs[@]})); then
  for pkg in "${pipx_pkgs[@]}"; do
    run env PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install "$pkg"
  done
fi

if ((${#git_tools[@]})); then
  for tool in "${git_tools[@]}"; do
    row=$(lookup "$tool")
    IFS='|' read -r _ _method repo _check _vflag entry <<<"$row"
    dest="/opt/git/$tool"
    venv="/opt/git/$tool-venv"
    run git clone --depth 1 "$repo" "$dest"
    if (( dry_run )); then
      printf '+ python3 -m venv %s\n' "$venv"
      printf '+ %s/bin/pip install -r %s/requirements.txt\n' "$venv" "$dest"
      printf '+ write /usr/local/bin/%s wrapper for %s/%s\n' "$tool" "$dest" "${entry:-$tool.py}"
      continue
    fi
    git -C "$dest" rev-parse HEAD > "/opt/git/$tool.version"
    python3 -m venv "$venv"
    if [[ -f "$dest/requirements.txt" ]]; then
      "$venv/bin/pip" install --no-cache-dir -r "$dest/requirements.txt"
    fi
    cat > "/usr/local/bin/$tool" <<WRAPPER
#!/usr/bin/env bash
exec "$venv/bin/python" "$dest/${entry:-$tool.py}" "\$@"
WRAPPER
    chmod 0755 "/usr/local/bin/$tool"
  done
fi

if ((${#bundle_tools[@]})); then
  for bundle in "${bundle_tools[@]}"; do
    src="$ROOT/bundle/$bundle"
    if [[ ! -f "$src" ]]; then
      cat >&2 <<EOF
install-tools: bundled tool '$bundle' is missing.
Place the AntiFox release package's tools/$bundle in deploy/worker/bundle/
(or pass BUNDLE=<unzipped release directory> to build.sh). Bundle tools are
shipped by AntiFox releases, not fetched from the internet at build time.
EOF
      exit 5
    fi
    manifest="$ROOT/bundle/VERSIONS.txt"
    if [[ -f "$manifest" ]]; then
      expected=$(awk -F= -v key="$bundle.sha256" '$1 == key { print $2; exit }' "$manifest")
      if [[ -n "$expected" ]]; then
        actual=$(sha256sum "$src" | awk '{print $1}')
        if [[ "$actual" != "$expected" ]]; then
          echo "install-tools: hash mismatch for bundled tool '$bundle' (expected $expected, got $actual)" >&2
          exit 5
        fi
        echo "install-tools: verified $bundle sha256=$actual against release manifest"
      fi
    fi
    run install -m 0755 "$src" "/usr/local/bin/$bundle"
  done
fi

if ((need_templates)); then
  if [[ -d /opt/nuclei-templates ]]; then
    echo "install-tools: nuclei templates already present, leaving untouched"
  else
    run git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates
    if (( ! dry_run )); then
      git -C /opt/nuclei-templates rev-parse HEAD > /opt/nuclei-templates.version
      rm -rf /opt/nuclei-templates/.git
    fi
  fi
fi

if ((dry_run)); then
  echo "install-tools: dry run for profile '$profile' complete"
  exit 0
fi

"$ROOT/acceptance.sh" "$profile"
