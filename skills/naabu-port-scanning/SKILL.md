---
name: naabu-port-scanning
description: Fast port scanning with the bundled naabu binary. Use to enumerate open TCP ports/services on authorized hosts before service probing and network template scanning.
---

# Naabu port scanning

Naabu (bundled v2.8.0 in `<data>/bin`) enumerates open ports fast. An
open port is an attack-surface fact, not a vulnerability — hand services
to httpx (HTTP) or nuclei network templates next.

## Verify the bundled binary

```bash
naabu -version   # expect: Current Version: 2.8.0
```

## Core commands

```bash
# Known web/service ports on one host
naabu -host example.com -port 80,443,8080,8443,9090 -silent

# Top-100 ports across a list, JSONL evidence to file
naabu -l hosts.txt -tp 100 -silent -json -o ports.jsonl

# Skip slow full scans behind CDN/WAF (only 80,443 there)
naabu -l hosts.txt -tp 100 -exclude-cdn -silent -o ports.txt
```

Flags used above (verified on v2.8.0): `-host`, `-l` list, `-port`,
`-tp` top-ports, `-json` (JSON lines), `-o` output, `-exclude-cdn`,
`-rate` (default 1000 packets/sec), `-s` scan-type (default `c` = CONNECT).

## Mastery notes

- Default scan type is CONNECT, which needs no privileges and works in
  containers. SYN (`-s s`) needs root/CAP_NET_RAW — expect errors
  unprivileged; do not treat those as "host down".
- Lower `-rate` (e.g. 200) on production or IDS-sensitive targets; a
  full 65535-port sweep needs explicit approval.
- Dead/filtered vs closed is ambiguous from timeouts alone — corroborate
  interesting services with a direct connect/banner check.
- Feed `ip:port` results for HTTP services into `httpx-probing`; keep
  non-HTTP services for nuclei network/DNS templates.

## Evidence

Save the JSONL output as a reviewer evidence file (source `naabu`).

## Safety

Scan only authorized hosts/networks, at agreed rates. Port scanning
outside scope is unauthorized access in most engagements — stop and
re-check scope when a target resolves outside the agreed range.

Recon pipeline patterns adapted from
[shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty)
(MIT), `skills/web2-recon`; flags verified against the bundled v2.8.0 binary.
