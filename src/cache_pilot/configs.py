"""Static header configuration parsers for Netlify/Cloudflare `_headers`, `vercel.json`, and Nginx."""
from __future__ import annotations

import json
import re
from pathlib import Path

from .models import ResourceReport
from .parser import infer_profile, parse_headers
from .rules import evaluate_resource


def parse_netlify_headers(content: str) -> list[tuple[str, dict[str, str]]]:
    """Parse Netlify / Cloudflare Pages `_headers` file format."""
    rules: list[tuple[str, dict[str, str]]] = []
    current_path: str | None = None
    current_headers: dict[str, str] = {}

    for raw in content.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw[0].isspace():
            if current_path is not None:
                rules.append((current_path, current_headers))
            current_path = stripped
            current_headers = {}
        elif current_path is not None and ":" in stripped:
            k, v = stripped.split(":", 1)
            lk = k.strip().lower()
            val = v.strip()
            current_headers[lk] = f"{current_headers[lk]}, {val}" if lk in current_headers else val

    if current_path is not None:
        rules.append((current_path, current_headers))
    return rules


def parse_vercel_headers(content: str) -> list[tuple[str, dict[str, str]]]:
    """Parse header rules from a `vercel.json` configuration."""
    data = json.loads(content)
    rules: list[tuple[str, dict[str, str]]] = []
    for entry in data.get("headers", []):
        source = str(entry.get("source", "/"))
        hdrs: dict[str, str] = {}
        for item in entry.get("headers", []):
            key = str(item.get("key", "")).strip().lower()
            val = str(item.get("value", "")).strip()
            if key:
                hdrs[key] = f"{hdrs[key]}, {val}" if key in hdrs else val
        rules.append((source, hdrs))
    return rules


def parse_nginx_headers(content: str) -> list[tuple[str, dict[str, str]]]:
    """Parse `add_header` directives grouped by Nginx `location` blocks."""
    rules: list[tuple[str, dict[str, str]]] = []
    active_loc: str | None = None
    active_headers: dict[str, str] = {}

    for raw in content.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        loc_match = re.match(r"^location\s+(?:[=~^*]+\s+)?(\S+)\s*\{?", line)
        if loc_match:
            if active_loc is not None and active_headers:
                rules.append((active_loc, active_headers))
            active_loc = loc_match.group(1)
            active_headers = {}
            continue
        if line.startswith("}"):
            if active_loc is not None and active_headers:
                rules.append((active_loc, active_headers))
            active_loc = None
            active_headers = {}
            continue
        hdr_match = re.match(r'^add_header\s+([A-Za-z0-9\-]+)\s+"?([^";]+)"?(?:\s+always)?;', line)
        if hdr_match and active_loc is not None:
            k = hdr_match.group(1).lower()
            v = hdr_match.group(2).strip()
            active_headers[k] = f"{active_headers[k]}, {v}" if k in active_headers else v

    if active_loc is not None and active_headers:
        rules.append((active_loc, active_headers))
    return rules


def detect_config_format(path: Path, content: str) -> str:
    name = path.name.lower()
    if name.endswith(".json") or content.lstrip().startswith("{"):
        return "vercel"
    if name.endswith(".conf") or "add_header " in content:
        return "nginx"
    return "headers"


def audit_config_file(path: Path, fmt: str = "auto") -> list[ResourceReport]:
    """Load and audit a static header configuration file."""
    content = path.read_text(encoding="utf-8")
    resolved = detect_config_format(path, content) if fmt == "auto" else fmt
    if resolved == "vercel":
        entries = parse_vercel_headers(content)
    elif resolved == "nginx":
        entries = parse_nginx_headers(content)
    else:
        entries = parse_netlify_headers(content)

    reports: list[ResourceReport] = []
    for pattern, hdrs in entries:
        parsed = parse_headers(hdrs)
        profile = infer_profile(pattern, parsed.content_type)
        # Static config files typically do not declare Content-Encoding directly.
        reports.append(evaluate_resource(pattern, parsed, profile, status_code=200, check_compression=False))
    return reports
