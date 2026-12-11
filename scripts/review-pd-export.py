#!/usr/bin/env python3
"""Import saved ProjectDiscovery JSONL into a local, reviewer-only SQLite ledger.

Supports nuclei, nuclei-templates (reviewer-curated JSONL manifest of template
IDs), httpx, subfinder, katana, naabu, and cvemap (JSONL or a JSON array),
matching the web importer.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys


def reject_nonfinite(value):
    # Python's json accepts NaN/Infinity by default; strict JSON (and the
    # Go API importer) reject them. Used as parse_constant everywhere.
    raise ValueError(f"non-standard JSON constant: {value}")


def required_text(record, key):
    value = record.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"missing or invalid {key}")
    return value


def digest(data):
    return hashlib.sha256(data).hexdigest()


def import_file(db, args):
    inserted = 0
    repeated = 0

    def record_lines(source):
        content = source.read()
        if args.tool == "cvemap" and content.lstrip().startswith(b"["):
            # Yield each array element's original text verbatim (only the
            # surrounding whitespace is trimmed), matching the web importer's
            # RawMessage handling; never re-serialize the parsed value.
            text = content.decode("utf-8")
            decoder = json.JSONDecoder(parse_constant=reject_nonfinite)
            elements = 0
            idx = text.index("[") + 1
            end = len(text)
            # State machine matching a whole-document JSON parse: after a
            # separator comma an element is mandatory, so a trailing comma
            # (or a leading/double comma) is rejected, never silently
            # closed. The empty array [] remains valid (yields nothing).
            need_element = False
            while True:
                while idx < end and text[idx] in " \t\r\n":
                    idx += 1
                if idx >= end:
                    raise ValueError("unterminated JSON array")
                if text[idx] == "]":
                    if need_element:
                        raise ValueError("expected a JSON array element")
                    idx += 1
                    break
                if text[idx] == ",":
                    raise ValueError("expected a JSON array element")
                _, stop = decoder.raw_decode(text, idx)
                elements += 1
                yield text[idx:stop].encode("utf-8")
                idx = stop
                need_element = False
                while idx < end and text[idx] in " \t\r\n":
                    idx += 1
                if idx >= end:
                    raise ValueError("unterminated JSON array")
                if text[idx] == ",":
                    idx += 1
                    need_element = True
                    continue
                if text[idx] == "]":
                    idx += 1
                    break
                raise ValueError("expected , or ] in JSON array")
            if elements == 0:
                # Match the API: an empty export is an error, not a no-op.
                raise ValueError("empty JSON array")
            if text[idx:].strip():
                raise ValueError("trailing data after JSON array")
        else:
            for raw in content.splitlines():
                if raw.strip():
                    yield raw

    with args.file.open("rb") as source:
        for number, raw in enumerate(record_lines(source), 1):
            if not raw.strip():
                continue
            try:
                record = json.loads(raw.decode("utf-8"), parse_constant=reject_nonfinite)
                if not isinstance(record, dict):
                    raise ValueError("expected a JSON object")
                template = ""
                qualifier = ""
                if args.tool == "nuclei":
                    template = required_text(record, "template-id")
                    target = required_text(record, "matched-at")
                    qualifier = record.get("matcher-name")
                    qualifier = qualifier if isinstance(qualifier, str) else ""
                    kind = "match awaiting review"
                elif args.tool == "nuclei-templates":
                    # Mirror the API: id, falling back to template-id; an
                    # optional path is validated and joins the group key.
                    template = record.get("id")
                    if not isinstance(template, str) or not template:
                        template = record.get("template-id")
                    if not isinstance(template, str) or not template.strip():
                        raise ValueError("missing or invalid id")
                    target = template
                    path = record.get("path")
                    if isinstance(path, str) and path:
                        if len(path) > 512 or ".." in path or "\x00" in path:
                            raise ValueError("invalid template path in manifest")
                        qualifier = path
                    kind = "template provenance"
                elif args.tool == "httpx":
                    target = required_text(record, "url")
                    kind = "endpoint observation"
                elif args.tool == "subfinder":
                    target = required_text(record, "host")
                    kind = "candidate hostname"
                elif args.tool == "katana":
                    request = record.get("request")
                    if not isinstance(request, dict):
                        raise ValueError("missing or invalid request")
                    target = required_text(request, "endpoint")
                    qualifier = request.get("method")
                    qualifier = qualifier if isinstance(qualifier, str) else ""
                    kind = "observed route"
                elif args.tool == "naabu":
                    host = record.get("host") or record.get("ip")
                    if not isinstance(host, str) or not host.strip():
                        raise ValueError("missing or invalid host")
                    port = record.get("port")
                    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                        raise ValueError("missing or invalid port")
                    target = f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"
                    qualifier = record.get("protocol")
                    qualifier = qualifier if isinstance(qualifier, str) else ""
                    kind = "port observation"
                else:  # cvemap
                    target = required_text(record, "cve_id")
                    kind = "CVE reference"
            except (UnicodeError, ValueError) as exc:
                raise ValueError(f"line {number}: {exc}") from exc
            # Use a content digest for exact replay and a separate grouping key
            # for comparing observations. Neither key is a verification verdict.
            raw = raw.rstrip(b"\r\n")
            # Match the web/API grouping key: [tool, target, template, qualifier],
            # where qualifier is matcher-name (nuclei), method (katana), or
            # protocol (naabu). Different methods are different observations.
            group = digest(json.dumps([args.tool, target, template, qualifier],
                                      ensure_ascii=True).encode())
            # Canonical digest (sorted keys, compact) so a re-exported record
            # with different key order/spacing deduplicates, matching the API.
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":"),
                                   ensure_ascii=False).encode()
            # Upgrade-safe dedup: rows imported before canonical digests
            # (v2.1.14) carry the hash of their original bytes, and a
            # reformatted retry of such a row matches neither digest, so
            # also compare canonical forms of the stored originals in this
            # run. The import runs in one transaction per invocation.
            exists = db.execute("""
                SELECT 1 FROM observations
                WHERE engagement = ? AND run = ? AND tool = ?
                  AND record_id IN (?, ?)
            """, (args.engagement, args.run, args.tool,
                  digest(canonical), digest(raw))).fetchone()
            if exists is None:
                for (stored,) in db.execute("""
                    SELECT raw FROM observations
                    WHERE engagement = ? AND run = ? AND tool = ?
                """, (args.engagement, args.run, args.tool)):
                    try:
                        stored_record = json.loads(stored.decode("utf-8"))
                    except (UnicodeError, ValueError):
                        continue
                    if json.dumps(stored_record, sort_keys=True,
                                  separators=(",", ":"),
                                  ensure_ascii=False).encode() == canonical:
                        exists = True
                        break
            if exists:
                repeated += 1
                continue
            cur = db.execute("""
                INSERT INTO observations
                  (engagement, run, tool, version, revision, kind, target, template,
                   group_id, record_id, raw)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement, run, tool, record_id) DO NOTHING
            """, (args.engagement, args.run, args.tool, args.version, args.template_revision,
                  kind, target, template, group, digest(canonical), raw))
            inserted += cur.rowcount
            repeated += 1 - cur.rowcount
    return {"inserted": inserted, "already_present": repeated}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path, help="private local ledger path")
    parser.add_argument("--engagement", required=True, help="existing engagement's identifier")
    actions = parser.add_subparsers(dest="action", required=True)
    load = actions.add_parser("import", help="atomically import one saved export")
    load.add_argument("tool", choices=["nuclei", "nuclei-templates", "httpx", "subfinder", "katana", "naabu", "cvemap"])
    load.add_argument("file", type=Path)
    load.add_argument("--run", required=True, help="reuse on retries; change for a later run")
    load.add_argument("--version", help="scanner version, if known")
    load.add_argument("--template-revision", help="Nuclei template revision, if known")
    review = actions.add_parser("review", help="print engagement records as JSON lines")
    review.add_argument("--raw", action="store_true", help="include original untrusted JSON text")
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == "review" and not args.db.is_file():
        parser.error("ledger does not exist")
    db = sqlite3.connect(args.db)
    try:
        if args.action == "review":
            db.row_factory = sqlite3.Row
            for row in db.execute("""
                SELECT run, tool, version, revision, kind, target, template, group_id,
                       record_id, imported_at, CASE WHEN ? THEN raw END AS raw
                FROM observations WHERE engagement = ? ORDER BY rowid
            """, (args.raw, args.engagement)):
                entry = dict(row)
                if args.raw:
                    entry["raw"] = entry["raw"].decode("utf-8")
                else:
                    del entry["raw"]
                print(json.dumps(entry, ensure_ascii=True))
            return
        with db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS observations (
                    engagement TEXT NOT NULL, run TEXT NOT NULL, tool TEXT NOT NULL,
                    version TEXT, revision TEXT, kind TEXT NOT NULL, target TEXT NOT NULL,
                    template TEXT NOT NULL, group_id TEXT NOT NULL, record_id TEXT NOT NULL,
                    raw BLOB NOT NULL, imported_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(engagement, run, tool, record_id)
                )
            """)
            result = import_file(db, args)
        print(json.dumps(result))
    finally:
        db.close()


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, sqlite3.Error) as error:
        sys.exit(str(error))
