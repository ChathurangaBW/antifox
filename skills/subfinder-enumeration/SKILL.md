---
name: subfinder-enumeration
description: Passive subdomain enumeration with the bundled subfinder binary. Use when discovering subdomains and attack surface for an authorized domain, before live-host probing.
---

# Subfinder enumeration

Subfinder (bundled v2.17.0 in `<data>/bin`) finds subdomains from passive
sources only — no DNS brute-forcing. Its output is a candidate host list,
not proof anything is live: always resolve/probe candidates next
(`httpx-probing`).

## Verify the bundled binary

```bash
subfinder -version   # expect: Current Version: v2.17.0
```

## Core commands

```bash
# One domain, plain list for chaining
subfinder -d example.com -silent -o subs.txt

# Many domains
subfinder -dL domains.txt -silent -o subs.txt

# JSONL for evidence-grade output (one JSON object per subdomain)
subfinder -d example.com -silent -json > subs.jsonl

# Recursive sources only (sub-subdomains; better for large org mappings)
subfinder -d example.com -silent -recursive -o subs.txt

# Raise concurrency on big lists (default 10)
subfinder -dL domains.txt -silent -t 20 -o subs.txt
```

## Mastery notes

- Deduplicate and sort before probing: `sort -u subs.txt`.
- Some passive sources need API keys (`~/.config/subfinder/provider-config.yaml`).
  Without keys you silently get fewer sources — note which sources ran in
  the report (`-collect-sources` with `-json` shows per-host provenance).
- Filter noise with `-m/-f` (match/filter lists or regex) when a wildcard
  or a noisy source floods the output.
- Empty output usually means source failures or a wrong parent domain,
  not "no subdomains exist". Retry with `-recursive` or check connectivity
  to the passive sources before concluding.

## Evidence

Save the JSONL output as a reviewer evidence file (source `subfinder`) so
originals are preserved for review. Plain lists stay working files for the pipeline.

## Safety

Only enumerate domains the client owns or has authorized in writing.
Passive enumeration is low-impact, but respect source rate limits on
large `-dL` runs.

Recon pipeline patterns adapted from
[shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty)
(MIT), `skills/web2-recon`; flags verified against the bundled v2.17.0 binary.
