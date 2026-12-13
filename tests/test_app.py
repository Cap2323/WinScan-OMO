import json, tempfile, unittest, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ml"))
from app.storage import (
    exports,
    save_history,
    list_history,
    load_history,
    csv_safe,
    read_report,
)
from yara_worker import load_rules, matches

ROOT = Path(__file__).resolve().parents[1]


class AppTests(unittest.TestCase):
    def document(self):
        return dict(
            schema_version=3,
            scanner_version="1.0.0",
            started_at="2026-12-11T00:00:00Z",
            root="<script>alert(1)</script>",
            summary=dict(entries=1, suspicious=0, incomplete=0, interrupted=True),
            results=[
                dict(
                    path="=CMD(<script>)",
                    status="not_pe",
                    verdict=dict(
                        status="no_detection",
                        reasons=["<script>bad()</script>"],
                        incomplete=False,
                    ),
                )
            ],
        )

    def test_export_and_history(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.json"
            p.write_text(json.dumps(self.document()))
            h, c = exports(p)
            self.assertNotIn("<script>", h.read_text())
            self.assertIn("&lt;script&gt;", h.read_text())
            self.assertIn("'=CMD", c.read_text(encoding="utf-8-sig"))
            db = Path(d) / "history.db"
            a = save_history(db, p)
            self.assertEqual(a, save_history(db, p))
            self.assertEqual(len(list_history(db)), 1)
            p.unlink()
            self.assertEqual(load_history(db, a)["root"], self.document()["root"])
            with self.assertRaises(FileExistsError):
                exports(p, self.document())

    def test_csv_formula_whitespace(self):
        for x in ["=2+2", "+SUM(1)", "-1+2", "@A", "  =2", "\t=2"]:
            self.assertTrue(csv_safe(x).startswith("'"))

    def test_partial_json_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.json"
            p.write_text('{"results":[]}')
            with self.assertRaises(ValueError):
                read_report(p)

    def test_real_rules(self):
        scanner, digest = load_rules(ROOT / "rules/winscan.yar")
        self.assertEqual(len(digest), 64)
        found = matches(scanner, b"WINSCAN_DEMO_RULE_2026_test", 2)
        self.assertEqual(found[0]["meta"]["kind"], "test")
        self.assertEqual(matches(scanner, b"hello world", 2), [])

    def test_invalid_rules(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.yar"
            p.write_text("rule broken { condition: }")
            with self.assertRaises(Exception):
                load_rules(p)

    def test_includes_disabled(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.yar"
            p.write_text('include "secret.yar"')
            with self.assertRaises(Exception):
                load_rules(p)


if __name__ == "__main__":
    unittest.main()
