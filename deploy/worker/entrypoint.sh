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
  /opt/antifox-deploy/egress.sh print --target "$EGRESS_TARGET" --llm "$EGRESS_LLM" --dns "$EGRESS_DNS" | nft -f -
  echo "entrypoint: egress allowlist applied before startup"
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
