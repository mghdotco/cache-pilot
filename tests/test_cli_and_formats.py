from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest
from io import StringIO
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cache_pilot.cli import build_report, main
from cache_pilot.demo import run_demo_resources
from cache_pilot.diff import diff_reports
from cache_pilot.formatters import render


class TestCliAndFormats(unittest.TestCase):
    def test_all_render_formats(self):
        rep = build_report(run_demo_resources())
        self.assertIn("cache-pilot v1.0.0", render(rep, "text"))
        parsed_json = json.loads(render(rep, "json"))
        self.assertEqual(parsed_json["tool"], "cache-pilot")
        parsed_sarif = json.loads(render(rep, "sarif"))
        self.assertEqual(parsed_sarif["version"], "2.1.0")
        self.assertIn("# cache-pilot HTTP Caching", render(rep, "markdown"))
        self.assertIn("::error file=", render(rep, "github"))
        self.assertIn("<title>cache-pilot Audit Report</title>", render(rep, "html"))

    def test_diff_detects_regression(self):
        base = {"overallScore": 95, "resources": [{"target": "/", "findings": []}]}
        cur = {"overallScore": 70, "resources": [{"target": "/", "findings": [{"rule_id": "cache-set-cookie-public", "severity": "critical", "title": "Set-Cookie leak"}]}]}
        res = diff_reports(base, cur, max_drop=5)
        self.assertTrue(res["regressed"])
        self.assertEqual(res["overallDelta"], -25)
        self.assertEqual(len(res["newFindings"]), 1)

    def test_cli_exit_codes_and_diff(self):
        with patch("sys.stdout", new_callable=StringIO) as out:
            code = main(["audit-config", str(ROOT / "examples" / "_headers.good"), "--strict"])
            self.assertEqual(code, 0, msg=out.getvalue())

        with patch("sys.stdout", new_callable=StringIO):
            code = main(["audit-config", str(ROOT / "examples" / "_headers.bad")])
            self.assertEqual(code, 1)

        with tempfile.TemporaryDirectory() as tmp:
            base_p = pathlib.Path(tmp) / "base.json"
            cur_p = pathlib.Path(tmp) / "cur.json"
            main(["audit-config", str(ROOT / "examples" / "_headers.good"), "--format", "json", "--out", str(base_p)])
            main(["audit-config", str(ROOT / "examples" / "_headers.bad"), "--format", "json", "--out", str(cur_p)])
            with patch("sys.stdout", new_callable=StringIO) as diff_out:
                code = main(["diff", str(base_p), str(cur_p), "--max-drop", "5"])
                self.assertEqual(code, 1)
                self.assertIn("Overall", diff_out.getvalue())


if __name__ == "__main__":
    unittest.main()
