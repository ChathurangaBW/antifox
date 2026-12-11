#!/usr/bin/env python3
"""Import saved Nuclei/httpx JSONL into a local, reviewer-only SQLite ledger."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys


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
    with args.file.open("rb") as source:
        for number, raw in enumerate(source, 1):
            if not raw.strip():
                continue
            try:
                record = json.loads(raw.decode("utf-8"))
                if not isinstance(record, dict):
                    raise ValueError("expected a JSON object")
                if args.tool == "nuclei":
                    template = required_text(record, "template-id")
                    target = required_text(record, "matched-at")
                    kind = "match awaiting review"
                else:
                    template = ""
                    target = required_text(record, "url")
                    kind = "endpoint observation"
            except (UnicodeError, ValueError) as exc:
                raise ValueError(f"line {number}: {exc}") from exc
            # Use a content digest for exact replay and a separate grouping key
            # for comparing observations. Neither key is a verification verdict.
            raw = raw.rstrip(b"\r\n")
            group = digest(json.dumps([args.tool, target, template, record.get("matcher-name")],
                                      ensure_ascii=True).encode())
            cur = db.execute("""
                INSERT INTO observations
                  (engagement, run, tool, version, revision, kind, target, template,
                   group_id, record_id, raw)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement, run, tool, record_id) DO NOTHING
            """, (args.engagement, args.run, args.tool, args.version, args.template_revision,
                  kind, target, template, group, digest(raw), raw))
            inserted += cur.rowcount
            repeated += 1 - cur.rowcount
    return {"inserted": inserted, "already_present": repeated}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path, help="private local ledger path")
    parser.add_argument("--engagement", required=True, help="existing engagement's identifier")
    actions = parser.add_subparsers(dest="action", required=True)
    load = actions.add_parser("import", help="atomically import one saved export")
    load.add_argument("tool", choices=["nuclei", "httpx"])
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
