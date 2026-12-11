---
name: katana-crawling
description: URL and form crawling with the bundled katana binary. Use to map reachable endpoints, parameters, forms, and JS/XHR surface on authorized web targets before targeted testing.
---

# Katana crawling

Katana (bundled v1.9.0 in `<data>/bin`) crawls web apps and enumerates
URLs, forms, and XHR endpoints. Its map defines where deeper testing
(sqlmap, manual parameter analysis) should aim — a crawl is coverage
evidence, not a vulnerability verdict.

## Verify the bundled binary

```bash
katana -version   # includes: Current version: v1.9.0
```

## Core commands

```bash
# Default crawl from a live URL
katana -u https://example.com -d 3 -silent -o urls.txt

# Include robots.txt/sitemap.xml known files (needs depth >= 3)
katana -u https://example.com -d 3 -kf all -silent -o urls.txt

# JSONL with form extraction — the input surface for injection testing
katana -u https://example.com -d 3 -silent -jsonl -fx -o crawl.jsonl

# Cap pages per domain on large apps
katana -u https://example.com -d 4 -mdp 500 -silent -o urls.txt
```

Flags used above (verified on v1.9.0): `-u` target/list, `-d` depth
(default 3), `-kf` known-files, `-jsonl`, `-fx` form-extraction,
`-xhr` XHR extraction, `-mdp` max-domain-pages, `-or`/`-ob` omit raw/body.

## Mastery notes

- Start from httpx-verified live URLs, not raw subdomain lists.
- JS-heavy apps: add `-xhr` so API endpoints called from scripts are not
  missed; raise depth deliberately (cost grows fast) and cap with `-mdp`.
- Deduplicate and strip assets (`sort -u`, drop static extensions) before
  handing URLs to nuclei or manual review.
- Parameterized URLs and forms are sqlmap candidates — hand them to
  `sqlmap-testing` only after manual confirmation, never blind-bulk.

## Evidence

Save the JSONL output as a reviewer evidence file (source `katana`). Use
`-omit-raw`/`-omit-body` when full request/response capture is not needed
for the finding.

## Safety

Crawl only authorized hosts and paths. Respect `robots`-declared exercise
boundaries agreed with the client, and keep depth/page budgets sane on
production systems.

Recon pipeline patterns adapted from
[shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty)
(MIT), `skills/web2-recon`; flags verified against the bundled v1.9.0 binary.
