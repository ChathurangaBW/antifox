#!/usr/bin/env python3
"""Reconcile AntiFox's tool inventories.

Joins three separate sources that were previously maintained by hand:

  1. runtime registry  - shell tools in the PostgreSQL `tools` table
  2. worker profiles    - deploy/worker/profiles/*.txt + tools.map
  3. skill registry     - distinct skills in `agent_skill_visibility`

Reports gaps in both directions and exits non-zero when a policy check fails:

  * a registry tool is in no worker profile
  * a profile tool has no tools.map row
  * a tool named in the registry has no associated skill (warning only)

Usage:
  inventory-report.py --host ~/.local/share/antifox-local/socket --port 15434
  inventory-report.py --json dist/inventory.json --markdown dist/inventory.md
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def psql(host: str, port: str, dbname: str, sql: str) -> list[str]:
    cmd = ["psql", "-XAt", "-h", os.path.expanduser(host), "-p", port, "-d", dbname, "-c", sql]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"psql failed: {proc.stderr.strip()}")
    return [line for line in proc.stdout.splitlines() if line]


def load_profiles() -> tuple[dict[str, set[str]], dict[str, str]]:
    profiles: dict[str, set[str]] = {}
    for path in sorted((ROOT / "profiles").glob("*.txt")):
        tools = {
            line.strip()
            for line in path.read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
        profiles[path.stem] = tools

    mapping: dict[str, str] = {}
    for line in (ROOT / "tools.map").read_text().splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            parts = line.split("|")
            mapping[parts[0]] = parts[1]
    return profiles, mapping


def tool_for_skill(skill: str, tools: set[str]) -> str | None:
    """The shipped tool skills are named <tool>-<purpose>."""
    matches = [t for t in tools if skill == t or skill.startswith(t + "-")]
    return max(matches, key=len) if matches else None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default=os.environ.get("ANTIFOX_PG_HOST", "~/.local/share/antifox-local/socket"))
    parser.add_argument("--port", default=os.environ.get("ANTIFOX_PG_PORT", "15434"))
    parser.add_argument("--dbname", default=os.environ.get("ANTIFOX_PG_DB", "postgres"))
    parser.add_argument("--json", help="write the machine-readable report here")
    parser.add_argument("--markdown", help="write the Markdown report here")
    args = parser.parse_args()

    profiles, mapping = load_profiles()
    profile_union = set().union(*profiles.values()) if profiles else set()

    registry = set(psql(args.host, args.port, args.dbname, "select key from tools where kind='shell' order by key"))
    skills = psql(args.host, args.port, args.dbname, "select distinct skill_name from agent_skill_visibility order by 1")
    skill_tools = {s: tool_for_skill(s, registry | profile_union) for s in skills}

    registry_not_profiled = sorted(registry - profile_union)
    profile_not_registered = sorted(profile_union - registry)
    profile_not_mapped = sorted(t for t in profile_union if t not in mapping)
    tools_without_skill = sorted(t for t in sorted(registry | profile_union)
                                 if not any(skill_tools.get(s) == t for s in skills))
    technique_skills = sorted(s for s in skills if skill_tools[s] is None)

    failures = []
    if registry_not_profiled:
        failures.append("registry tools missing from every profile")
    if profile_not_mapped:
        failures.append("profile tools missing from tools.map")

    report = {
        "ok": not failures,
        "counts": {
            "registry": len(registry),
            "profiles": {name: len(tools) for name, tools in profiles.items()},
            "profile_union": len(profile_union),
            "tools_map": len(mapping),
            "skills": len(skills),
            "tool_skills": sum(1 for s in skills if skill_tools[s]),
            "technique_skills": len(technique_skills),
        },
        "registry_not_profiled": registry_not_profiled,
        "profile_not_registered": profile_not_registered,
        "profile_not_mapped": profile_not_mapped,
        "tools_without_skill": tools_without_skill,
        "technique_skills": technique_skills,
        "failures": failures,
    }

    c = report["counts"]
    lines = [
        "# Tool inventory reconciliation",
        "",
        f"Result: **{'PASS' if report['ok'] else 'FAIL'}**",
        "",
        "| Inventory | Count |",
        "|---|---:|",
        f"| Runtime registry | {c['registry']} |",
        f"| Profile union | {c['profile_union']} |",
        f"| tools.map rows | {c['tools_map']} |",
        f"| Skills | {c['skills']} |",
        f"| Tool-specific skills | {c['tool_skills']} |",
        f"| Technique skills | {c['technique_skills']} |",
        "",
    ]
    for name, tools in profiles.items():
        lines.append(f"- `{name}` ({len(tools)}): {', '.join(sorted(tools)) or '(none)'}")
    lines += [
        "",
        "## Registry tools in no profile",
        "",
        ", ".join(registry_not_profiled) or "none",
        "",
        "## Profile tools outside the registry (operator extras)",
        "",
        ", ".join(profile_not_registered) or "none",
        "",
        "## Tools without a specific skill",
        "",
        ", ".join(tools_without_skill) or "none",
        "",
        "## Technique skills (not tied to one tool)",
        "",
        ", ".join(technique_skills) or "none",
        "",
    ]
    if failures:
        lines += ["## Policy failures", ""] + [f"- {f}" for f in failures] + [""]

    text = "\n".join(lines)
    print(text)
    if args.markdown:
        Path(args.markdown).parent.mkdir(parents=True, exist_ok=True)
        Path(args.markdown).write_text(text)
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(json.dumps(report, indent=2) + "\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
