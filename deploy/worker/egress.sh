#!/usr/bin/env bash
# Egress allowlist for a worker network namespace.
#
# Default policy is DROP. Only the authorized target scope, the LLM API, the
# platform database, and the approved DNS resolver are reachable.
#
# Usage:
#   ./egress.sh print  --target 10.0.0.0/8 --llm 203.0.113.10 --db 198.51.100.5 --dns 1.1.1.1
#   ./egress.sh apply  ... [--allow 1.2.3.4[:443]] [--pid <container-pid>]
#   ./egress.sh verify ... [--pid <container-pid>]
#
# --allow adds an explicit outbound destination (repeatable), for example the
# resolved address of a web-search endpoint. Nothing is allowed by default.
#
# IPv4 only. Run apply/verify as root (or with CAP_NET_ADMIN in the target
# namespace). --pid applies the rules inside a running container's netns with
# nsenter, which is the intended production path.
set -euo pipefail

mode="${1:-}"
[[ -n "$mode" ]] || { echo "usage: egress.sh print|apply|verify --target CIDR --llm IP --db IP --dns IP [--pid PID]" >&2; exit 2; }
shift || true

targets=()
llms=()
dbs=()
dns_servers=()
allows=()
pid=""
dry_run=0

is_ipv4() { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; }

while (($#)); do
  case "$1" in
    --target)  targets+=("${2:?--target needs a CIDR}"); shift 2 ;;
    --llm)     llms+=("${2:?--llm needs an IPv4 or IPv4:port}"); shift 2 ;;
    --db)      dbs+=("${2:?--db needs an IPv4 or IPv4:port}"); shift 2 ;;
    --dns)     dns_servers+=("${2:?--dns needs an IPv4}"); shift 2 ;;
    --allow)   allows+=("${2:?--allow needs an IPv4[:port]}"); shift 2 ;;
    --pid)     pid="${2:?--pid needs a PID}"; shift 2 ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) echo "egress: unknown argument '$1'" >&2; exit 2 ;;
  esac
done

host_ip() { [[ "$1" == *:* ]] && echo "${1%:*}" || echo "$1"; }
host_port() { [[ "$1" == *:* ]] && echo "${1##*:}" || echo "$2"; }

for entry in "${targets[@]}"; do
  ip="${entry%/*}"
  is_ipv4 "$ip" || { echo "egress: target '$entry' is not an IPv4 CIDR" >&2; exit 2; }
done
for entry in "${llms[@]}" "${dbs[@]}" "${allows[@]}"; do
  is_ipv4 "$(host_ip "$entry")" || { echo "egress: '$entry' is not an IPv4 address" >&2; exit 2; }
done
for entry in "${dns_servers[@]}"; do
  is_ipv4 "$entry" || { echo "egress: DNS '$entry' is not an IPv4 address" >&2; exit 2; }
done

generate() {
  cat <<'EOF'
add table inet worker_egress
flush table inet worker_egress
table inet worker_egress {
  chain output {
    type filter hook output priority 0; policy drop;
    ct state established,related accept
    oifname "lo" accept
    ip daddr 127.0.0.0/8 accept
EOF
  for resolver in "${dns_servers[@]}"; do
    printf '    ip daddr %s udp dport 53 accept\n' "$resolver"
    printf '    ip daddr %s tcp dport 53 accept\n' "$resolver"
  done
  for entry in "${llms[@]}"; do
    printf '    ip daddr %s tcp dport %s accept\n' "$(host_ip "$entry")" "$(host_port "$entry" 443)"
  done
  for entry in "${dbs[@]}"; do
    printf '    ip daddr %s tcp dport %s accept\n' "$(host_ip "$entry")" "$(host_port "$entry" 5432)"
  done
  for entry in "${targets[@]}"; do
    printf '    ip daddr %s accept\n' "$entry"
  done
  for entry in "${allows[@]}"; do
    printf '    ip daddr %s tcp dport %s accept\n' "$(host_ip "$entry")" "$(host_port "$entry" 443)"
  done
  cat <<'EOF'
    counter drop
  }
}
EOF
}

case "$mode" in
  print)
    generate
    ;;
  apply|verify)
    if [[ "$mode" == "apply" ]]; then
      if ((${#targets[@]} == 0 || ${#llms[@]} == 0 || ${#dns_servers[@]} == 0)); then
        echo "egress: apply requires --target, --llm and --dns" >&2
        exit 2
      fi
      if (( ! dry_run )) && (( EUID != 0 )) && [[ -z "$pid" ]]; then
        echo "egress: apply needs root (or --pid for a container namespace)" >&2
        exit 1
      fi
    fi
    if (( dry_run )); then
      generate
      exit 0
    fi
    # Rootless containers own their network namespace through Podman's user
    # namespace, so the rules must be applied from inside that namespace.
    netns_run() {
      local target_pid="$1"
      shift
      if (( EUID == 0 )); then
        nsenter -t "$target_pid" -n -- "$@"
      elif command -v podman >/dev/null 2>&1; then
        podman unshare -- nsenter -t "$target_pid" -n -- "$@"
      else
        echo "egress: entering netns $target_pid needs root or podman" >&2
        return 1
      fi
    }
    if [[ "$mode" == "apply" ]]; then
      if [[ -n "$pid" ]]; then
        ruleset=$(mktemp)
        trap 'rm -f "$ruleset"' EXIT
        generate > "$ruleset"
        netns_run "$pid" nft -f "$ruleset"
      else
        generate | nft -f -
      fi
      echo "egress: applied (policy drop; targets=${targets[*]} dns=${dns_servers[*]})"
    else
      if [[ -n "$pid" ]]; then
        netns_run "$pid" nft list table inet worker_egress
      else
        nft list table inet worker_egress
      fi
    fi
    ;;
  *)
    echo "egress: unknown mode '$mode' (print|apply|verify)" >&2
    exit 2
    ;;
esac
