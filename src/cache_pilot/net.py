"""SSRF-safe HTTP fetcher for live caching audits."""
from __future__ import annotations

import ipaddress
import socket
import urllib.parse
import urllib.request

from .models import ResourceReport
from .parser import infer_profile, parse_headers
from .rules import evaluate_resource


def is_blocked_ip(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def validate_target_url(raw_url: str, allow_private: bool = False) -> str:
    parsed = urllib.parse.urlparse(raw_url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed.")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("URL must include a hostname.")
    if not allow_private:
        if host == "localhost" or host.endswith((".localhost", ".local")):
            raise ValueError(f"Blocked private host '{host}'. Pass --allow-private for local staging.")
        try:
            if is_blocked_ip(host):
                raise ValueError(f"Blocked private/reserved IP '{host}'.")
        except ValueError as exc:
            if "Blocked private" in str(exc):
                raise
            infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
            for info in infos:
                ip_val = info[4][0]
                if is_blocked_ip(ip_val):
                    raise ValueError(f"Host '{host}' resolved to blocked IP '{ip_val}'.")
    return parsed.geturl()


def fetch_and_audit(url: str, timeout: int = 12, allow_private: bool = False, profile: str = "") -> ResourceReport:
    safe_url = validate_target_url(url, allow_private=allow_private)
    req = urllib.request.Request(
        safe_url,
        headers={
            "User-Agent": "cache-pilot/1.0 (+https://mghdotco.ir)",
            "Accept-Encoding": "br, gzip, deflate",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        hdrs: dict[str, str] = {}
        for k, v in resp.headers.items():
            lk = k.lower()
            hdrs[lk] = f"{hdrs[lk]}, {v}" if lk in hdrs else v
        raw_cookies = resp.headers.get_all("Set-Cookie") if hasattr(resp.headers, "get_all") else None
        if raw_cookies:
            hdrs["set-cookie"] = " || ".join(raw_cookies)
        status = getattr(resp, "status", 200)
        parsed = parse_headers(hdrs)
        resolved_profile = profile or infer_profile(safe_url, parsed.content_type)
        return evaluate_resource(safe_url, parsed, resolved_profile, status_code=status, check_compression=True)
