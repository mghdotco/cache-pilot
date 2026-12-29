"""Zero-dependency RFC 9111 HTTP caching, CDN policy, and compression auditor."""
from __future__ import annotations

__version__ = "1.0.0"

from .configs import audit_config_file, parse_netlify_headers, parse_nginx_headers, parse_vercel_headers
from .diff import diff_reports
from .formatters import render
from .parser import infer_profile, parse_directives, parse_headers
from .rules import evaluate_resource
from .simulator import simulate_caching

__all__ = [
    "__version__",
    "audit_config_file",
    "diff_reports",
    "evaluate_resource",
    "infer_profile",
    "parse_directives",
    "parse_headers",
    "parse_netlify_headers",
    "parse_nginx_headers",
    "parse_vercel_headers",
    "render",
    "simulate_caching",
]
