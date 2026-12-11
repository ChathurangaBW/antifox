---
name: httpx-probing
description: HTTP probing and fingerprinting of live hosts with the bundled httpx binary. Use to turn candidate hosts into a verified live list with status, title, and technology before crawling or template scanning.
---

# Httpx probing

Httpx (bundled v1.13.1 in `<data>/bin`) probes hosts over HTTP(S) and
reports status, title, and technology. Fingerprints are leads, not
vulnerabilities — confirm anything security-relevant manually.

## Verify the bundled binary

```bash
httpx -version   # expect: Current Version: v1.13.1
```

## Core commands

```bash
# Probe a host list; keep the live set for the next stage
cat subs.txt | httpx -silent -sc -title -td -o live.txt

# Single target with known ports
httpx -u https://example.com:8443 -silent -sc -title -td

# Evidence-grade JSONL (include response headers for reviewers)
cat subs.txt | httpx -silent -json -irh -o live.jsonl

# Follow redirects when canonical URLs matter (apex -> www, http -> https)
cat subs.txt | httpx -silent -fr -sc -title -o live.txt
```

Flags used above (verified on v1.13.1): `-sc` status-code, `-title`,
`-td` tech-detect, `-json` (JSONL), `-irh` include-response-header,
`-fr` follow-redirects, `-t` threads (default 50), `-rl` rate-limit
(default 150), `-timeout`.

## Mastery notes

- Deduplicate by final (post-redirect) URL, not input host: apex and
  `www` are one service.
- Lower `-rl`/`-t` on fragile or production targets; raise `-timeout`
  only when latency is the proven problem.
- A 403/404 with a real title is still a live host — do not filter the
  pipeline to 200-only before nuclei unless scope says so.
- `-irr` (full request/response) makes evidence files big and may capture
  sensitive bodies. Prefer `-json` + `-irh` unless the finding needs the body.

## Evidence

Save the JSONL output as a reviewer evidence file (source `httpx`).

## Safety

Probe only authorized hosts. Httpx is high-volume by design — on
third-party or shared infrastructure keep rate limits conservative.

Recon pipeline patterns adapted from
[shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty)
(MIT), `skills/web2-recon`; flags verified against the bundled v1.13.1 binary.
