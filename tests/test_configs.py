from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cache_pilot.configs import audit_config_file, parse_nginx_headers


class TestConfigs(unittest.TestCase):
    def test_good_and_bad_headers_files(self):
        good = audit_config_file(ROOT / "examples" / "_headers.good")
        self.assertEqual(len(good), 2)
        self.assertTrue(all(r.score >= 90 for r in good))

        bad = audit_config_file(ROOT / "examples" / "_headers.bad")
        self.assertEqual(len(bad), 2)
        bad_rules = {f.rule_id for r in bad for f in r.findings}
        self.assertIn("cache-vary-star", bad_rules)
        self.assertIn("cache-nostore-conflict", bad_rules)

    def test_vercel_and_nginx_parsers(self):
        vercel = audit_config_file(ROOT / "examples" / "vercel.json")
        self.assertEqual(len(vercel), 2)
        self.assertEqual(vercel[0].score, 100)

        nginx_conf = """
        location /assets/app.abcdef12.js {
            add_header Cache-Control "public, max-age=31536000, immutable" always;
        }
        """
        entries = parse_nginx_headers(nginx_conf)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0][0], "/assets/app.abcdef12.js")


if __name__ == "__main__":
    unittest.main()
