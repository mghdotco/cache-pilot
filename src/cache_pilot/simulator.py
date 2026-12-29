"""Multi-tier Browser -> Shared CDN Edge -> Origin cache behavior simulator."""
from __future__ import annotations

from .models import CacheDirectives, ParsedHeaders, SimulationResult


def _browser_ttl(cc: CacheDirectives) -> tuple[bool, int]:
    if cc.no_store:
        return False, 0
    if cc.no_cache:
        return False, 0
    if cc.max_age is not None:
        return cc.max_age > 0, cc.max_age
    return False, 0


def _cdn_ttl(parsed: ParsedHeaders) -> tuple[bool, int, str]:
    # RFC 9213: targeted CDN-Cache-Control / Surrogate-Control overrides generic Cache-Control for shared caches.
    effective = parsed.cdn_cache_control or parsed.surrogate_control or parsed.cache_control
    source = (
        "CDN-Cache-Control"
        if parsed.cdn_cache_control
        else ("Surrogate-Control" if parsed.surrogate_control else "Cache-Control")
    )

    if effective.no_store or effective.private or effective.no_cache:
        return False, 0, source
    if "*" in parsed.vary:
        return False, 0, f"{source} (blocked by Vary: *)"
    if effective.s_maxage is not None:
        return effective.s_maxage > 0, effective.s_maxage, source
    if effective.max_age is not None:
        return effective.max_age > 0, effective.max_age, source
    return False, 0, source


def simulate_caching(parsed: ParsedHeaders, profile: str) -> SimulationResult:
    """Simulate freshness lifetimes across browser and shared CDN tiers."""
    browser_ok, browser_ttl = _browser_ttl(parsed.cache_control)
    cdn_ok, cdn_ttl, cdn_source = _cdn_ttl(parsed)
    effective_cdn = parsed.cdn_cache_control or parsed.surrogate_control or parsed.cache_control

    supports_swr = bool(
        (parsed.cache_control.stale_while_revalidate or 0) > 0
        or (effective_cdn.stale_while_revalidate or 0) > 0
    )
    supports_revalidation = bool(parsed.etag or parsed.last_modified)
    age = parsed.age or 0
    remaining = max(0, cdn_ttl - age) if cdn_ok else max(0, browser_ttl - age)

    notes: list[str] = []
    if browser_ok:
        notes.append(f"Browser stores response fresh for {browser_ttl}s.")
    elif parsed.cache_control.no_store:
        notes.append("Browser must NOT store this response (no-store).")
    elif parsed.cache_control.no_cache:
        notes.append("Browser must revalidate before every reuse (no-cache).")
    else:
        notes.append("No explicit browser freshness lifetime (falls back to heuristics).")

    if cdn_ok:
        notes.append(f"Shared CDN edge caches response for {cdn_ttl}s via {cdn_source}.")
    else:
        notes.append(f"Shared CDN bypasses cache ({cdn_source}).")

    if parsed.set_cookie_present and cdn_ok:
        notes.append("WARNING: Set-Cookie present on a CDN-cacheable response (session leak risk).")
    if supports_swr:
        swr_val = max(
            parsed.cache_control.stale_while_revalidate or 0,
            effective_cdn.stale_while_revalidate or 0,
        )
        notes.append(f"Supports background refresh (stale-while-revalidate={swr_val}s).")
    if supports_revalidation:
        notes.append("Conditional 304 revalidation enabled (ETag/Last-Modified present).")

    return SimulationResult(
        profile=profile,
        browser_cacheable=browser_ok,
        browser_ttl_seconds=browser_ttl,
        cdn_cacheable=cdn_ok,
        cdn_ttl_seconds=cdn_ttl,
        supports_swr=supports_swr,
        supports_revalidation=supports_revalidation,
        remaining_fresh_seconds=remaining,
        notes=notes,
    )
