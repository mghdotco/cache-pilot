"""CLI entry point for cache-pilot."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .configs import audit_config_file
from .demo import run_demo_resources
from .diff import diff_reports
from .formatters import render
from .models import AuditReport, ResourceReport
from .net import fetch_and_audit
from .rules import letter_grade


def build_report(resources: list[ResourceReport]) -> AuditReport:
    if resources:
        overall = round(sum(r.score for r in resources) / len(resources))
    else:
        overall = 100
    crit = sum(1 for r in resources for f in r.findings if f.severity == "critical")
    warn = sum(1 for r in resources for f in r.findings if f.severity == "warning")
    info = sum(1 for r in resources for f in r.findings if f.severity == "info")
    return AuditReport(
        tool="cache-pilot",
        version=__version__,
        generated_at=datetime.now(timezone.utc).isoformat(),
        overall_score=overall,
        grade=letter_grade(overall),
        resources=resources,
        total_findings=crit + warn + info,
        critical_count=crit,
        warning_count=warn,
        info_count=info,
    )


def _write_or_print(content: str, out_path: str | None) -> None:
    if out_path:
        p = Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content + "\n", encoding="utf-8")
        print(f"Wrote report to {out_path}", file=sys.stderr)
    else:
        print(content)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="cache-pilot",
        description="Zero-dependency RFC 9111 HTTP caching, CDN policy, and compression auditor.",
    )
    ap.add_argument("-v", "--version", action="version", version=f"cache-pilot {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run built-in offline caching simulation demo")
    p_demo.add_argument("--format", default="text", choices=["text", "json", "markdown", "github", "sarif", "html"])
    p_demo.add_argument("--out", default=None)

    p_cfg = sub.add_parser("audit-config", help="Audit _headers, vercel.json, or nginx.conf")
    p_cfg.add_argument("file", help="Path to header config file")
    p_cfg.add_argument("--config-format", default="auto", choices=["auto", "headers", "vercel", "nginx"])
    p_cfg.add_argument("--format", default="text", choices=["text", "json", "markdown", "github", "sarif", "html"])
    p_cfg.add_argument("--out", default=None)
    p_cfg.add_argument("--fail-below", type=int, default=-1)
    p_cfg.add_argument("--strict", action="store_true")

    p_url = sub.add_parser("audit-url", help="Audit live HTTP(S) URLs (SSRF-protected)")
    p_url.add_argument("urls", nargs="+", help="One or more http(s) URLs")
    p_url.add_argument("--timeout", type=int, default=12)
    p_url.add_argument("--allow-private", action="store_true")
    p_url.add_argument("--format", default="text", choices=["text", "json", "markdown", "github", "sarif", "html"])
    p_url.add_argument("--out", default=None)
    p_url.add_argument("--fail-below", type=int, default=-1)
    p_url.add_argument("--strict", action="store_true")

    p_diff = sub.add_parser("diff", help="Compare two JSON audit reports for CI regression gating")
    p_diff.add_argument("baseline", help="Baseline JSON report path")
    p_diff.add_argument("current", help="Current JSON report path")
    p_diff.add_argument("--max-drop", type=int, default=5)
    p_diff.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)

    if args.command == "demo":
        rep = build_report(run_demo_resources())
        _write_or_print(render(rep, args.format), args.out)
        return 0

    if args.command == "diff":
        try:
            base = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
            cur = json.loads(Path(args.current).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            print(f"error: failed to load reports: {exc}", file=sys.stderr)
            return 2
        res = diff_reports(base, cur, max_drop=args.max_drop)
        print(json.dumps(res, indent=2) if args.json else res["summary"])
        return 1 if res["regressed"] else 0

    if args.command == "audit-config":
        try:
            resources = audit_config_file(Path(args.file), fmt=args.config_format)
        except Exception as exc:  # noqa: BLE001
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        resources = []
        for u in args.urls:
            try:
                resources.append(fetch_and_audit(u, timeout=args.timeout, allow_private=args.allow_private))
            except Exception as exc:  # noqa: BLE001
                print(f"error fetching {u}: {exc}", file=sys.stderr)
                return 2

    rep = build_report(resources)
    _write_or_print(render(rep, args.format), args.out)

    if args.fail_below >= 0 and rep.overall_score < args.fail_below:
        return 1
    if args.strict and (rep.critical_count > 0 or rep.warning_count > 0):
        return 1
    return 1 if rep.critical_count > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
