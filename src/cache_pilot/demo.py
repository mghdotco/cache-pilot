"""Offline demo fixtures comparing optimal vs misconfigured HTTP caching setups."""
from __future__ import annotations

from .models import ResourceReport
from .parser import infer_profile, parse_headers
from .rules import evaluate_resource

DEMO_RESPONSES = [
    (
        "https://cdn.example/",
        {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "public, max-age=60, s-maxage=600, stale-while-revalidate=120",
            "content-encoding": "br",
            "etag": '"home-v42"',
            "vary": "Accept-Encoding",
        },
    ),
    (
        "https://cdn.example/assets/app.9f8a7b6c.js",
        {
            "content-type": "application/javascript",
            "cache-control": "public, max-age=31536000, immutable",
            "content-encoding": "br",
        },
    ),
    (
        "https://cdn.example/legacy/",
        {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "public, max-age=604800",
            "set-cookie": "session=abc123; Path=/",
            "vary": "*",
        },
    ),
    (
        "https://cdn.example/static/main.a1b2c3d4.css",
        {
            "content-type": "text/css",
            "cache-control": "no-store, max-age=3600",
            "content-encoding": "gzip",
        },
    ),
    (
        "https://cdn.example/api/profile",
        {
            "content-type": "application/json",
            "cache-control": "public, max-age=300",
            "access-control-allow-origin": "https://app.example",
        },
    ),
]


def run_demo_resources() -> list[ResourceReport]:
    out: list[ResourceReport] = []
    for url, hdrs in DEMO_RESPONSES:
        parsed = parse_headers(hdrs)
        profile = infer_profile(url, parsed.content_type)
        out.append(evaluate_resource(url, parsed, profile, status_code=200, check_compression=True))
    return out
