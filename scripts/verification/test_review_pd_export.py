import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "review-pd-export.py"


class ReviewPDExportTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.export = Path(directory) / "export.json"
        self.ledger = Path(directory) / "ledger.db"

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--db", str(self.ledger),
             "--engagement", "fixture", *args],
            capture_output=True, text=True,
        )

    def import_export(self, text, tool="cvemap"):
        self.export.write_text(text, encoding="utf-8")
        return self.cli("import", tool, str(self.export), "--run", "fixture")

    def assert_import(self, text, inserted, repeated, tool="cvemap"):
        result = self.import_export(text, tool)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "inserted": inserted, "already_present": repeated,
        })

    def originals(self):
        result = self.cli("review", "--raw")
        self.assertEqual(result.returncode, 0, result.stderr)
        return [json.loads(line)["raw"] for line in result.stdout.splitlines()]

    def test_distinct_numbers_and_reformatted_retry(self):
        first = '{ "cve_id": "fixture", "score": 9007199254740992.0 }'
        second = '{"cve_id":"fixture","score":9007199254740993.0}'
        self.assert_import(f"[{first},{second}]", 2, 0)
        self.assert_import(
            '{"score":9007199254740993.0,"cve_id":"fixture"}\n' + first, 0, 2,
        )
        self.assertEqual(self.originals(), [first, second])

    def test_equal_value_different_literal_stays_distinct(self):
        one = '{"cve_id":"fixture","n":1.0}'
        one_zero = '{"cve_id":"fixture","n":1.00}'
        big = '{"cve_id":"fixture","n":1e999}'
        bigger = '{"cve_id":"fixture","n":1e9999}'
        self.assert_import("\n".join([one, one_zero, big, bigger]), 4, 0)
        self.assert_import("\n".join([bigger, one_zero, one, big]), 0, 4)
        self.assertEqual(self.originals(), [one, one_zero, big, bigger])

    def test_retry_uses_legacy_original_instead_of_rounded_digest(self):
        higher = '{"cve_id":"fixture","score":9007199254740993.0}'
        lower = '{"cve_id":"fixture","score":9007199254740992.0}'
        self.assert_import(higher, 1, 0)
        db = sqlite3.connect(self.ledger)
        self.addCleanup(db.close)
        with db:
            db.execute("UPDATE observations SET record_id = ?",
                       (hashlib.sha256(lower.encode()).hexdigest(),))
        self.assert_import(higher, 0, 1)
        self.assert_import(lower, 1, 0)
        self.assertEqual(self.originals(), [higher, lower])

    def test_empty_and_malformed_exports_leave_existing_evidence_intact(self):
        seed = '{"cve_id":"seed"}'
        self.assert_import(seed, 1, 0)
        for text in ("", " \r\n\t\n", "[\n ]", '[{"cve_id":"new"},]',
                     '[{"cve_id":"new"},{"cve_id":"bad","score":NaN}]'):
            with self.subTest(text=text):
                result = self.import_export(text)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.originals(), [seed])

    def test_deep_record_retries_and_does_not_block_flat_records(self):
        inner = "1"
        for _ in range(600):
            inner = '{"a":' + inner + "}"
        deep = '{"cve_id":"deep","n":' + inner + "}"
        flat = '{"cve_id":"flat"}'
        self.assert_import(deep, 1, 0)
        self.assert_import(deep, 0, 1)
        self.assert_import(flat, 1, 0)
        self.assertEqual(self.originals(), [deep, flat])

    def test_naabu_non_string_host_falls_back_to_ip(self):
        self.assert_import('{"host":0,"ip":"192.0.2.1","port":443}', 1, 0, "naabu")
        result = self.cli("review")
        self.assertEqual(result.returncode, 0, result.stderr)
        targets = [json.loads(line)["target"] for line in result.stdout.splitlines()]
        self.assertEqual(targets, ["192.0.2.1:443"])

    def test_naabu_port_remains_an_integer(self):
        valid = '{"ip":"2001:db8::1","port":443}'
        self.assert_import(valid, 1, 0, "naabu")
        for port in ("443.0", "true", "1e2", "65536"):
            with self.subTest(port=port):
                result = self.import_export('{"ip":"2001:db8::1","port":' + port + "}", "naabu")
                self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.originals(), [valid])


if __name__ == "__main__":
    unittest.main()
