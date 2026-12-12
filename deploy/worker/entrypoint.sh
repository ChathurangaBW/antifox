#!/usr/bin/env bash
# Container entrypoint: prepare a writable HOME on the state volume, then hand
# off to the AntiFox binary mounted at /app/antifox.
set -euo pipefail

export HOME="${HOME:-/state/home}"
mkdir -p "$HOME/.config" "$HOME/.cache" "$HOME/.local/bin" "$HOME/nuclei-templates"

# Bake-in templates are read-only; expose them at the path nuclei expects.
if [[ -d /opt/nuclei-templates ]]; then
  if [[ -z "$(find "$HOME/nuclei-templates" -mindepth 1 -maxdepth 1 2>/dev/null)" ]]; then
    rmdir "$HOME/nuclei-templates" 2>/dev/null || true
    ln -sfn /opt/nuclei-templates "$HOME/nuclei-templates"
  fi
fi

# Apply the egress allowlist before the app starts, so a restart never leaves a
# window with unrestricted egress. The ruleset comes from the same generator the
# host-side fallback timer uses.
if [[ -n "${EGRESS_TARGET:-}" && -n "${EGRESS_LLM:-}" && -n "${EGRESS_DNS:-}" ]]; then
  if [[ ! -x /opt/antifox-deploy/egress.sh ]]; then
    echo "entrypoint: EGRESS_* is set but /opt/antifox-deploy/egress.sh is not mounted" >&2
    exit 1
  fi
  dns_args=()
  for resolver in $EGRESS_DNS; do
    dns_args+=(--dns "$resolver")
  done
  /opt/antifox-deploy/egress.sh print --target "$EGRESS_TARGET" --llm "$EGRESS_LLM" "${dns_args[@]}" | nft -f -
  echo "entrypoint: egress allowlist applied before startup"
  # The search endpoint has no stable address. Once DNS is permitted, allow the
  # addresses it resolves to; opt in per deployment. Extra allows are additive
  # and must not prevent startup if one cannot be inserted.
  if [[ "${EGRESS_WEB_SEARCH:-0}" == "1" ]]; then
    ips=$(getent ahostsv4 html.duckduckgo.com 2>/dev/null | awk '{print $1}' | sort -u || true)
    for ip in $ips; do
      nft insert rule inet worker_egress output ip daddr "$ip" tcp dport 443 accept ||
        echo "entrypoint: could not allow DuckDuckGo $ip" >&2
    done
    echo "entrypoint: web search allowed for ${ips:-no resolved address}"
  fi
  for entry in ${EGRESS_ALLOW:-}; do
    host=${entry%%:*}
    port=${entry##*:}
    [[ "$port" == "$entry" ]] && port=443
    if [[ ! "$host" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ || ! "$port" =~ ^[0-9]+$ ]]; then
      echo "entrypoint: ignoring invalid EGRESS_ALLOW entry '$entry'" >&2
      continue
    fi
    nft insert rule inet worker_egress output ip daddr "$host" tcp dport "$port" accept ||
      echo "entrypoint: could not allow $entry" >&2
  done
fi

if [[ ! -x /app/antifox ]]; then
  cat >&2 <<'EOF'
entrypoint: /app/antifox is missing or not executable.
Mount the AntiFox binary read-only, e.g.:
  -v /path/to/antifox:/app/antifox:ro
EOF
  exit 1
fi

exec /app/antifox "$@"
