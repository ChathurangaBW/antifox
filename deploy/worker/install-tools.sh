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

# Pin lookup: the committed lock (locks/<profile>.lock) records what the
# reviewed image contained. Builds consume it so the same inputs resolve to the
# same versions instead of silently drifting to latest.
pin_of() { # tool -> "method:pkg@pin" (fails when the tool has no lock entry)
  local lock="$ROOT/locks/$profile.lock"
  [[ -f "$lock" ]] || return 1
  awk -F= -v t="$1" '
    !/^#/ && $1 == t { sub(/^[^=]*=/, ""); print; found = 1 }
    END { exit found ? 0 : 1 }
  ' "$lock"
}

pin_after_at() { # tool -> pin part after @ (version, sha256:..., or commit)
  local v
  v=$(pin_of "$1") || return 1
  echo "${v##*@}"
}

verify_manifest() { # name path -> check against bundle/VERSIONS.txt when listed
  local name="$1" src="$2" manifest="$ROOT/bundle/VERSIONS.txt" expected actual
  [[ -f "$manifest" ]] || return 0
  expected=$(awk -F= -v key="$name.sha256" '$1 == key { print $2; exit }' "$manifest")
  [[ -n "$expected" ]] || return 0
  actual=$(sha256sum "$src" | awk '{print $1}')
  if [[ "$actual" != "$expected" ]]; then
    echo "install-tools: hash mismatch for '$name' (expected $expected, got $actual)" >&2
    exit 5
  fi
  echo "install-tools: verified $name sha256=$actual against release manifest"
}

apt_tools=()
apt_pins=()
pdtm_tools=()
pdtm_pins=()
pipx_pkgs=()
pipx_pins=()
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
    apt)       apt_tools+=("$pkg"); apt_pins+=("$(pin_after_at "$tool" || true)") ;;
    pdtm)      pdtm_tools+=("$pkg"); pdtm_pins+=("$(pin_after_at "$tool" || true)") ;;
    pipx)      pipx_pkgs+=("$pkg"); pipx_pins+=("$(pin_after_at "$tool" || true)") ;;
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
  # The base image points at http.kali.org, which redirects to a nearby mirror.
  # Allow an explicit mirror when that one is slow or stale.
  if [[ -n "${KALI_MIRROR:-}" ]] && (( ! dry_run )); then
    for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.sources; do
      [[ -f "$f" ]] || continue
      sed -i "s#^URIs:.*#URIs: ${KALI_MIRROR}#; s#^deb http[^ ]* #deb ${KALI_MIRROR} #" "$f"
    done
  fi
  run apt-get update
  apt_args=()
  for i in "${!apt_tools[@]}"; do
    if [[ -n "${apt_pins[$i]}" ]]; then
      apt_args+=("${apt_tools[$i]}=${apt_pins[$i]}")
    else
      apt_args+=("${apt_tools[$i]}")
    fi
  done
  if (( dry_run )); then
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${apt_args[@]}"
  elif ! env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${apt_args[@]}"; then
    if [[ "${ALLOW_APT_DRIFT:-0}" == "1" ]]; then
      echo "install-tools: pinned apt versions unavailable; retrying unpinned (ALLOW_APT_DRIFT=1)" >&2
      env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${apt_tools[@]}"
    else
      echo "install-tools: pinned apt versions unavailable: ${apt_args[*]}" >&2
      echo "install-tools: the Kali archive keeps only current versions; set ALLOW_APT_DRIFT=1 to accept newer packages" >&2
      exit 6
    fi
  fi
  run find /var/lib/apt/lists -mindepth 1 -delete
fi

if ((${#pdtm_tools[@]})); then
  for i in "${!pdtm_tools[@]}"; do
    pkg="${pdtm_tools[$i]}"
    pin="${pdtm_pins[$i]}"
    # A release-bundle binary is preferred: it is hash-checked and needs no network.
    if [[ -f "$ROOT/bundle/$pkg" ]]; then
      if (( dry_run )); then
        printf '+ install -m 0755 %s /usr/local/bin/%s (from release bundle)\n' "$ROOT/bundle/$pkg" "$pkg"
      else
        verify_manifest "$pkg" "$ROOT/bundle/$pkg"
        install -m 0755 "$ROOT/bundle/$pkg" "/usr/local/bin/$pkg"
      fi
      continue
    fi
    if (( ! dry_run )) && ! command -v pdtm >/dev/null 2>&1; then
      echo "install-tools: pdtm is required for $pkg" >&2
      exit 4
    fi
    run pdtm -install "$pkg"
    if (( ! dry_run )); then
      binary="$HOME/.pdtm/go/bin/$pkg"
      if [[ ! -x "$binary" ]]; then
        echo "install-tools: pdtm did not produce $binary" >&2
        exit 4
      fi
      if [[ "$pin" == sha256:* ]]; then
        actual=$(sha256sum "$binary" | awk '{print $1}')
        if [[ "$actual" != "${pin#sha256:}" ]]; then
          if [[ "${ALLOW_PDTM_DRIFT:-0}" == "1" ]]; then
            echo "install-tools: pdtm drift for $pkg (locked ${pin#sha256:}, got $actual); accepted by ALLOW_PDTM_DRIFT=1" >&2
          else
            echo "install-tools: pdtm drift for $pkg: locked ${pin#sha256:}, pdtm produced $actual" >&2
            echo "install-tools: place the pinned binary in bundle/$pkg or set ALLOW_PDTM_DRIFT=1" >&2
            exit 7
          fi
        fi
      fi
      install -m 0755 "$binary" "/usr/local/bin/$pkg"
    fi
  done
fi

if ((${#pipx_pkgs[@]})); then
  for i in "${!pipx_pkgs[@]}"; do
    spec="${pipx_pkgs[$i]}"
    [[ -n "${pipx_pins[$i]}" ]] && spec="${spec}==${pipx_pins[$i]}"
    run env PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install "$spec"
  done
fi

if ((${#git_tools[@]})); then
  for tool in "${git_tools[@]}"; do
    row=$(lookup "$tool")
    IFS='|' read -r _ _method repo _check _vflag entry <<<"$row"
    dest="/opt/git/$tool"
    venv="/opt/git/$tool-venv"
    run git clone --depth 1 "$repo" "$dest"
    pin=$(pin_after_at "$tool" || true)
    if [[ -n "$pin" ]]; then
      run git -C "$dest" fetch --depth 1 origin "$pin"
      run git -C "$dest" checkout --detach "$pin"
    fi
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
      if (( dry_run )); then
        printf '+ verify %s against %s\n' "$bundle" "$manifest"
      else
        verify_manifest "$bundle" "$src"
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
    pin=$(pin_after_at nuclei-templates || true)
    if [[ -n "$pin" ]]; then
      run git -C /opt/nuclei-templates fetch --depth 1 origin "$pin"
      run git -C /opt/nuclei-templates checkout --detach "$pin"
    fi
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
