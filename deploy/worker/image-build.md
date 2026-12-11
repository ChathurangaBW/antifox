# Worker image build (operator-owned step)

This document finishes the worker-profile design. Building the image and
enabling agent execution in it is an operator action; AntiFox itself ships
only the manifests under `profiles/`.

## Build, per profile

```bash
# 1. Start from a pinned base image digest.
# 2. Install exactly the tools listed in profiles/<profile>.txt.
# 3. Record each tool version and SHA-256 back into the manifest.
# 4. Verify every binary resolves and runs --version.
for tool in $(awk '!/^#/ && NF {print $1}' deploy/worker/profiles/recon.txt); do
  command -v "$tool" || { echo "missing: $tool"; exit 1; }
done
# 5. Publish by digest, never by mutable tag.
docker build --tag antifox-worker-recon:UNPINNED .
docker inspect --format '{{index .RepoDigests 0}}' antifox-worker-recon:UNPINNED
```

Catalog tools (nmap, ffuf, gobuster, nikto, whatweb, arjun, impacket,
netexec, certipy, …) are installed during this build from trusted package
sources. They are never installed at task runtime.

## Runtime contract

- Non-root user; read-only root filesystem.
- One writable workspace volume per task; destroyed afterwards.
- No host filesystem mounts, no Docker socket, no host network namespace.
- `tool_runtime_install=false` in AntiFox settings (see
  `deploy/worker-tool-profiles.md`).

## Egress rules (allowlist)

Allow only, deny everything else:

| Destination | Why |
|---|---|
| Authorized target scope (CIDR/DNS list per engagement) | the work itself |
| LLM API endpoint | model calls |
| Platform database / control plane | evidence and reporting |
| DNS resolver | name resolution for the above |

Explicitly deny: package repositories (apt/pip/npm), cloud metadata
169.254.169.254, and any destination not listed above.

iptables sketch (adapt to the runtime's network enforcement):

```bash
nft add table inet worker_egress
nft add chain inet worker_egress output '{ type filter hook output priority 0; policy drop; }'
nft add rule inet worker_egress output ip daddr <TARGET_CIDR> tcp dport '{22,80,443,445,3389,5985}' accept
nft add rule inet worker_egress output tcp dport 443 ip daddr <LLM_API_IP> accept
nft add rule inet worker_egress output udp dport 53 accept   # only via the approved resolver
```

## Acceptance checks

1. Every manifest tool resolves on `PATH` and prints a version.
2. A tool absent from the manifest is reported unavailable, not installed.
3. A connection outside the egress allowlist is refused.
4. With `tool_runtime_install=false`, an install request is refused and audited.
5. The task record carries profile, image digest, tool versions, and egress policy.
