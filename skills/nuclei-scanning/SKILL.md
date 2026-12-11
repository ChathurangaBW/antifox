---
name: nuclei-scanning
description: Template-based vulnerability scanning with the bundled nuclei binary and bundled templates. Use for authorized template sweeps that produce importable JSONL evidence; pair with nuclei-evidence-review for triage of saved results.
---

# Nuclei scanning

Nuclei (bundled v3.11.1 in `<data>/bin`, with the official templates tree
extracted to `~/nuclei-templates` on first run) runs YAML templates over
HTTP/DNS/TCP/SSL and more. A matcher hit is a signal to verify, not an
auto-confirmed vulnerability.

## Verify the bundled binary and templates

```bash
nuclei -version                  # expect: Nuclei Engine Version: v3.11.1
ls ~/nuclei-templates            # bundled corpus; -update-templates needs network
```

## Core commands

```bash
# Severity-scoped sweep with evidence-grade JSONL (keeps request/response)
nuclei -l live.txt -severity medium,high,critical -silent -jsonl -o findings.jsonl

# Targeted tag sweep (exposure/config class)
nuclei -l live.txt -tags exposure,config -severity info,low,medium,high -silent -jsonl -o exposure.jsonl

# Explicit template set, gentler rate for fragile targets
nuclei -l live.txt -t ~/nuclei-templates/http/exposures -rl 50 -silent -jsonl -o findings.jsonl

# Validate a custom template before running it
nuclei -validate -t ./my-template.yaml
```

Flags used above (verified on v3.11.1): `-l` list, `-t` templates,
`-tags`, `-severity` (`-s`), `-jsonl`, `-silent`, `-rl` rate-limit
(default 150), `-validate`, `-omit-raw`, `-omit-template`.

## Mastery notes

- Start from httpx-verified live URLs; scope severity/tags to the
  question instead of running the whole corpus at every target.
- Keep request/response pairs for reportable findings (default);
  `-omit-raw`/`-omit-template` shrink bulk sweeps but weaken evidence.
- Templates update independently of the binary. Record template ID,
  severity, and (when available) template revision with every finding —
  see `nuclei-evidence-review` for provenance checks.
- Lower `-rl` on production; some template classes (fuzzing, intrusive
  checks) need explicit client approval beyond "scan the target".
- Zero findings at high severity often means wrong input (dead hosts,
  wrong scheme/ports), not a clean target. Sanity-check one known-live
  URL with an `-tags exposure` pass before concluding.

## Evidence

Save the JSONL output as a reviewer evidence file (sources `nuclei` /
`nuclei-templates`) and keep the original bytes unedited for triage.
Triage verdicts belong in `nuclei-evidence-review`, not in raw output edits.

## Safety

Authorized targets only. Respect agreed rate limits and excluded
template classes (e.g. fuzzing/DOS-tagged templates) unless the
engagement explicitly includes them.

Usage facts verified against the bundled v3.11.1 binary; template-system
background from upstream `projectdiscovery/nuclei` (MIT). Recon pipeline
patterns adapted from
[shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty)
(MIT), `skills/web2-recon`.
