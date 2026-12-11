---
name: sqlmap-testing
description: Authorized SQL injection testing with the bundled sqlmap 1.10. Use only after manual confirmation of an injectable parameter, for detection and tightly scoped enumeration/extraction with recorded evidence.
---

# Sqlmap testing

Sqlmap (bundled 1.10) is installed as a managed tree at
`<data>/bin/sqlmap-lib` with a `sqlmap` launcher in `<data>/bin`
(requires `python3` on PATH). It automates detection and exploitation —
the most intrusive tool in the bundle. Manual confirmation comes first;
sqlmap confirms and enumerates, it does not go hunting blindly.

## Verify the bundled binary

```bash
sqlmap --version   # expect: 1.10#stable
```

## Golden rules

1. Confirm manually first: a quote breaking the query, a boolean
   true/false page difference, or a time delay you control. No manual
   signal, no sqlmap run.
2. Always `--batch` in agent runs (never interactive prompts).
3. Start `--level 1 --risk 1` (defaults). Escalate only with a written
   reason in the task notes.
4. Keep `--threads` low on production (default 1) and add `--delay`
   when the target is fragile. `--random-agent` avoids trivial blocks.
5. Data extraction is gated: `--dbs`, `--tables`, `--columns`, `--dump`
   step by step, one scope at a time. Never `--dump-all`, `--os-shell`,
   or `--sql-shell` without explicit written authorization for data
   extraction / OS access in the engagement scope.

## Core commands

```bash
# Detection on one parameterized URL
sqlmap -u "https://example.com/item?id=1" --batch --random-agent

# From a captured request (POST body, headers, cookies)
sqlmap -r burp-request.txt --batch --random-agent

# Multiple confirmed URLs
sqlmap -m confirmed-urls.txt --batch --level 2 --output-dir ./out

# Enumeration ladder (each step separately authorized)
sqlmap -u "https://example.com/item?id=1" --batch --dbs
sqlmap -u "https://example.com/item?id=1" --batch -D appdb --tables
sqlmap -u "https://example.com/item?id=1" --batch -D appdb -T users --columns
sqlmap -u "https://example.com/item?id=1" --batch -D appdb -T users --dump
```

Flags verified against bundled 1.10 (`-hh`): `-u`, `-r`, `-m`, `-l`,
`--batch`, `--level`, `--risk`, `--technique` (default BEUSTQ),
`--threads`, `--delay`, `--random-agent`, `--output-dir`,
`--flush-session`, `-D/-T/-C`, `--dbs/--tables/--columns/--dump`,
`--passwords`. Full help: `sqlmap -hh`.

## Mastery notes

- WAF blocking: try `--tamper` scripts sparingly and record exactly
  which scripts ran; tamper changes payloads, so evidence must quote
  the tampered requests.
- False confidence trap: sqlmap "not injectable" at level 1 is not
  proof of safety — say what was tested (techniques, level/risk).
- Re-running with the same session resumes prior results; use
  `--flush-session` for a clean evidence run.
- Output lands in `~/.local/share/sqlmap/output` by default (or
  `--output-dir`). Preserve the session log + the exact request used.

## Evidence

Record: target URL/parameter, technique + payload evidence quoted from
the request/response, level/risk/technique settings, and enumeration
depth reached. Pair with `sql-injection-testing` for manual methodology.

## Safety

Authorized scope only, in writing, naming the exact parameters/hosts.
Extraction of real data (especially credentials/hashes via
`--passwords`) only when the engagement explicitly includes it —
otherwise stop at proof-of-injection with a minimal, reversible demo.

Enumeration workflow adapted from
[davila7/claude-code-templates](https://github.com/davila7/claude-code-templates)
(MIT) `sqlmap-database-pentesting` (zebbern); flags verified against the
bundled sqlmap 1.10 (`-hh` output).
