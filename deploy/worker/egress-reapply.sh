#!/usr/bin/env bash
# Re-apply the egress allowlist to the persistent worker container.
#
# nftables rules live in the container network namespace and are lost when the
# container restarts. This script is idempotent: it exits immediately when the
# table is already present, otherwise it applies the allowlist from the
# engagement environment file.
#
# Environment (file sourced when present):
#   EGRESS_TARGET   required, engagement CIDR
#   EGRESS_LLM      required, LLM API address (or IPv4:port)
#   EGRESS_DNS      required, resolver address
#   EGRESS_WEB_SEARCH  optional, "1" allows the resolved DuckDuckGo HTML
#                     endpoint on port 443 (the ddgs web-search backend)
#   EGRESS_ALLOW     optional, space-separated IPv4[:port] entries to allow
#                     (for example a local SearXNG instance)
#   WORKER_CONTAINER  container name (default antifox-worker-web)
#   WORKER_EGRESS_ENV environment file path
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
container="${WORKER_CONTAINER:-antifox-worker-web}"
env_file="${WORKER_EGRESS_ENV:-$HOME/.config/antifox/worker-egress.env}"

if [[ -f "$env_file" ]]; then
  set -a
  # shellcheck disable=SC1090
  . "$env_file"
  set +a
fi

pid=$(podman inspect -f '{{.State.Pid}}' "$container" 2>/dev/null || true)
if [[ -z "$pid" || "$pid" == "0" ]]; then
  echo "worker-egress: container '$container' is not running"
  exit 0
fi

export PATH="/usr/sbin:/usr/local/sbin:$PATH"
if podman unshare -- nsenter -t "$pid" -n -- nft list table inet worker_egress >/dev/null 2>&1; then
  exit 0
fi

: "${EGRESS_TARGET:?EGRESS_TARGET is not set (see $env_file)}"
: "${EGRESS_LLM:?EGRESS_LLM is not set (see $env_file)}"
: "${EGRESS_DNS:?EGRESS_DNS is not set (see $env_file)}"

# EGRESS_DNS may list several resolvers (space separated): the container's
# resolv.conf can name more than one, and each must be allowed.
dns_args=()
for resolver in $EGRESS_DNS; do
  dns_args+=(--dns "$resolver")
done

allow_args=()
for entry in ${EGRESS_ALLOW:-}; do
  allow_args+=(--allow "$entry")
done
if [[ "${EGRESS_WEB_SEARCH:-0}" == "1" ]]; then
  # Resolve at apply time: the endpoint has no stable address. Only the HTML
  # search host is needed; snippets link to external sites but are not fetched.
  while read -r ip; do
    [[ -n "$ip" ]] && allow_args+=(--allow "$ip:443")
  done < <(python3 -c 'import socket; print("\n".join(sorted({a[4][0] for a in socket.getaddrinfo("html.duckduckgo.com", 443, socket.AF_INET)})))' 2>/dev/null || true)
  echo "worker-egress: web search allow entries: ${allow_args[*]:-none resolved}"
fi

exec "$here/egress.sh" apply --pid "$pid" \
  --target "$EGRESS_TARGET" --llm "$EGRESS_LLM" "${dns_args[@]}" "${allow_args[@]}"
