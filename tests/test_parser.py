from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from cache_pilot.parser import infer_profile, parse_directives, parse_headers


class TestParser(unittest.TestCase):
    def test_parse_directives_valid_and_invalid(self):
        d = parse_directives('public, max-age=60, s-maxage=600, stale-while-revalidate=120, immutable')
        self.assertTrue(d.public)
        self.assertTrue(d.immutable)
        self.assertEqual(d.max_age, 60)
        self.assertEqual(d.s_maxage, 600)
        self.assertEqual(d.stale_while_revalidate, 120)
        self.assertEqual(d.invalid_tokens, [])

        bad = parse_directives("max-age=abc, no-store")
        self.assertTrue(bad.no_store)
        self.assertEqual(len(bad.invalid_tokens), 1)

    def test_parse_headers_and_profiles(self):
        parsed = parse_headers({
            "Cache-Control": "private, max-age=0",
            "CDN-Cache-Control": "public, s-maxage=300",
            "Vary": "Accept-Encoding, Origin",
            "Age": "45",
            "Set-Cookie": "sid=1",
        })
        self.assertEqual(parsed.age, 45)
        self.assertTrue(parsed.set_cookie_present)
        self.assertEqual(parsed.vary, ["accept-encoding", "origin"])
        self.assertIsNotNone(parsed.cdn_cache_control)
        self.assertEqual(infer_profile("/assets/app.9f8a7b6c.js"), "immutable-asset")
        self.assertEqual(infer_profile("/api/v1/items"), "api")
        self.assertEqual(infer_profile("/fonts/inter.woff2"), "font")
        self.assertEqual(infer_profile("/blog/post/"), "html")


if __name__ == "__main__":
    unittest.main()
