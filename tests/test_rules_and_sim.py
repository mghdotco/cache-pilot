from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from cache_pilot.net import validate_target_url
from cache_pilot.parser import parse_headers
from cache_pilot.rules import evaluate_resource
from cache_pilot.simulator import simulate_caching


class TestRulesAndSimulator(unittest.TestCase):
    def test_cdn_cache_control_overrides_origin(self):
        parsed = parse_headers({
            "Cache-Control": "public, max-age=60",
            "CDN-Cache-Control": "public, s-maxage=600, stale-while-revalidate=120",
            "Age": "100",
        })
        sim = simulate_caching(parsed, "html")
        self.assertTrue(sim.browser_cacheable)
        self.assertEqual(sim.browser_ttl_seconds, 60)
        self.assertTrue(sim.cdn_cacheable)
        self.assertEqual(sim.cdn_ttl_seconds, 600)
        self.assertEqual(sim.remaining_fresh_seconds, 500)
        self.assertTrue(sim.supports_swr)

    def test_detects_cookie_leak_vary_star_and_conflicts(self):
        parsed = parse_headers({
            "Cache-Control": "public, private, max-age=604800",
            "Set-Cookie": "auth=secret",
            "Vary": "User-Agent",
            "Access-Control-Allow-Origin": "https://app.example",
        })
        rep = evaluate_resource("https://site.example/", parsed, "html", check_compression=True)
        rules = {f.rule_id for f in rep.findings}
        self.assertIn("cache-public-private-conflict", rules)
        self.assertIn("cache-set-cookie-public", rules)
        self.assertIn("cache-vary-user-agent", rules)
        self.assertIn("cache-cors-missing-vary-origin", rules)
        self.assertIn("cache-html-long-browser-ttl", rules)
        self.assertIn("compression-missing", rules)

    def test_ssrf_blocks_loopback_and_metadata(self):
        for url in ("http://127.0.0.1/", "http://localhost:8080/", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd"):
            with self.assertRaises(ValueError):
                validate_target_url(url, allow_private=False)
        self.assertEqual(validate_target_url("http://127.0.0.1:8080/", allow_private=True), "http://127.0.0.1:8080/")


if __name__ == "__main__":
    unittest.main()
