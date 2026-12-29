"""RFC 9111 HTTP caching and CDN header parser."""
from __future__ import annotations

import re

from .models import CacheDirectives, ParsedHeaders

INT_DIRECTIVES = {
    "max-age": "max_age",
    "s-maxage": "s_maxage",
    "stale-while-revalidate": "stale_while_revalidate",
    "stale-if-error": "stale_if_error",
}

FLAG_DIRECTIVES = {
    "public": "public",
    "private": "private",
    "no-cache": "no_cache",
    "no-store": "no_store",
    "must-revalidate": "must_revalidate",
    "proxy-revalidate": "proxy_revalidate",
    "immutable": "immutable",
    "no-transform": "no_transform",
}

HASHED_ASSET_RE = re.compile(
    r"(?:[.\-_][0-9a-f]{8,}|\.[0-9a-zA-Z]{8,}\.(?:js|mjs|css|woff2?|png|jpe?g|webp|avif|svg))$",
    re.I,
)


def parse_directives(raw_value: str) -> CacheDirectives:
    """Parse a Cache-Control / CDN-Cache-Control / Surrogate-Control header value."""
    out = CacheDirectives(raw=raw_value.strip())
    if not out.raw:
        return out

    for part in out.raw.split(","):
        token = part.strip()
        if not token:
            continue
        if "=" in token:
            key, val = token.split("=", 1)
            k = key.strip().lower()
            v = val.strip().strip('"')
            if k in INT_DIRECTIVES:
                if re.fullmatch(r"\d+", v):
                    setattr(out, INT_DIRECTIVES[k], int(v))
                else:
                    out.invalid_tokens.append(f"{k}={v} (expected non-negative integer)")
            else:
                # Extension or unknown parameterized directive (keep note only if clearly malformed)
                if not re.fullmatch(r"[a-z0-9\-]+", k):
                    out.invalid_tokens.append(token)
        else:
            k = token.lower()
            if k in FLAG_DIRECTIVES:
                setattr(out, FLAG_DIRECTIVES[k], True)
            elif not re.fullmatch(r"[a-z0-9\-]+", k):
                out.invalid_tokens.append(token)
    return out


def parse_headers(headers: dict[str, str]) -> ParsedHeaders:
    """Normalize and parse HTTP response headers into structured caching metadata."""
    low: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.strip().lower()
        low[lk] = f"{low[lk]}, {v.strip()}" if lk in low else v.strip()

    cc = parse_directives(low.get("cache-control", ""))
    cdn_raw = (
        low.get("cdn-cache-control")
        or low.get("cloudflare-cdn-cache-control")
        or low.get("vercel-cdn-cache-control")
        or ""
    )
    cdn_cc = parse_directives(cdn_raw) if cdn_raw else None
    surrogate_raw = low.get("surrogate-control", "")
    surrogate_cc = parse_directives(surrogate_raw) if surrogate_raw else None

    vary_tokens = [v.strip().lower() for v in low.get("vary", "").split(",") if v.strip()]
    age_raw = low.get("age", "").strip()
    age_val = int(age_raw) if re.fullmatch(r"\d+", age_raw) else None

    return ParsedHeaders(
        raw=low,
        cache_control=cc,
        cdn_cache_control=cdn_cc,
        surrogate_control=surrogate_cc,
        vary=vary_tokens,
        etag=low.get("etag", ""),
        last_modified=low.get("last-modified", ""),
        expires=low.get("expires", ""),
        age=age_val,
        content_type=low.get("content-type", ""),
        content_encoding=low.get("content-encoding", "").lower(),
        set_cookie_present="set-cookie" in low and bool(low["set-cookie"]),
        access_control_allow_origin=low.get("access-control-allow-origin", ""),
    )


def infer_profile(target: str, content_type: str = "") -> str:
    """Infer resource caching profile from URL/pattern and Content-Type."""
    clean = target.split("?", 1)[0].split("#", 1)[0].lower()
    ct = content_type.lower()

    if "/api/" in clean or clean.startswith("/api") or "application/json" in ct:
        return "api"
    if clean.endswith((".woff2", ".woff", ".ttf", ".otf")) or "font/" in ct:
        return "font"
    if clean.endswith((".png", ".jpg", ".jpeg", ".webp", ".avif", ".gif", ".svg", ".ico")) or "image/" in ct:
        return "immutable-asset" if HASHED_ASSET_RE.search(clean) else "image"
    if clean.endswith((".js", ".mjs", ".css")):
        if HASHED_ASSET_RE.search(clean) or "/_next/static/" in clean or "/assets/" in clean and re.search(r"-[a-z0-9]{6,}\.", clean):
            return "immutable-asset"
        return "static-asset"
    if clean.endswith((".html", ".htm", "/")) or "text/html" in ct:
        return "html"
    return "static-asset" if "." in clean.rsplit("/", 1)[-1] else "html"
