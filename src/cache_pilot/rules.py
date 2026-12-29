"""RFC 9111 caching, CDN safety, compression, and Core Web Vitals asset policy rules."""
from __future__ import annotations

from .models import Finding, ParsedHeaders, ResourceReport, SimulationResult
from .simulator import simulate_caching

IMMUTABLE_MIN_TTL = 30 * 24 * 3600  # 30 days
STATIC_MIN_TTL = 3600  # 1 hour
HTML_MAX_BROWSER_TTL = 3600  # 1 hour without CDN separation

COMPRESSIBLE_PROFILES = {"html", "static-asset", "immutable-asset", "api"}


def letter_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def evaluate_resource(
    target: str,
    parsed: ParsedHeaders,
    profile: str,
    status_code: int = 200,
    check_compression: bool = True,
) -> ResourceReport:
    """Evaluate caching, CDN, vary/cookie safety, and compression rules for one resource."""
    sim: SimulationResult = simulate_caching(parsed, profile)
    findings: list[Finding] = []
    cc = parsed.cache_control

    def add(rule_id: str, sev: str, cat: str, title: str, msg: str, rec: str, impact: int, ev: str = "") -> None:
        findings.append(Finding(rule_id, sev, cat, target, title, msg, rec, impact, ev))

    # 1. Directive syntax errors
    for label, d in (
        ("Cache-Control", cc),
        ("CDN-Cache-Control", parsed.cdn_cache_control),
        ("Surrogate-Control", parsed.surrogate_control),
    ):
        if d and d.invalid_tokens:
            add(
                "cache-invalid-directive",
                "critical",
                "syntax",
                f"Malformed {label} directive(s)",
                f"Invalid tokens detected: {', '.join(d.invalid_tokens)}.",
                "Fix directive syntax to comply with RFC 9111.",
                20,
                d.raw,
            )

    # 2. Conflicting directives
    if cc.public and cc.private:
        add(
            "cache-public-private-conflict",
            "critical",
            "security",
            "Conflicting public and private directives",
            "Cache-Control includes both public and private directives.",
            "Remove public if responses contain user-specific data, otherwise remove private.",
            25,
            cc.raw,
        )
    if cc.no_store and (cc.immutable or (cc.max_age or 0) > 0):
        add(
            "cache-nostore-conflict",
            "warning",
            "syntax",
            "no-store combined with positive max-age or immutable",
            "no-store prevents caching, making max-age/immutable ineffective.",
            "Choose either no-store for sensitive data or a clean caching TTL.",
            10,
            cc.raw,
        )

    # 3. Missing Cache-Control altogether
    if not cc.raw and not parsed.cdn_cache_control and not parsed.surrogate_control:
        add(
            "cache-missing-header",
            "warning" if profile != "api" else "info",
            "caching",
            "Missing Cache-Control header",
            "Browser and CDN caches must fall back to unpredictable heuristic freshness.",
            "Declare an explicit Cache-Control header matched to the resource profile.",
            14,
        )

    # 4. Security leak: Set-Cookie on CDN-cacheable or explicitly public response
    declared_public_cache = (
        cc.public
        or (cc.s_maxage or 0) > 0
        or (parsed.cdn_cache_control is not None and not parsed.cdn_cache_control.no_store and not parsed.cdn_cache_control.private)
    )
    if parsed.set_cookie_present and (sim.cdn_cacheable or declared_public_cache):
        add(
            "cache-set-cookie-public",
            "critical",
            "security",
            "Set-Cookie returned on CDN-cacheable response",
            "A shared CDN may cache personalized Set-Cookie headers and leak user sessions across visitors.",
            "Add Cache-Control: private, no-store (or strip Set-Cookie at CDN edge) for cacheable public assets.",
            35,
            cc.raw,
        )

    # 5. Vary hygiene
    if "*" in parsed.vary:
        add(
            "cache-vary-star",
            "warning",
            "cdn",
            "Vary: * disables shared CDN caching",
            "Wildcard Vary forces every request to bypass shared edge caches.",
            "Replace Vary: * with specific request headers such as Accept-Encoding.",
            15,
            ", ".join(parsed.vary),
        )
    if "user-agent" in parsed.vary:
        add(
            "cache-vary-user-agent",
            "warning",
            "cdn",
            "Vary: User-Agent fragments cache hit ratio",
            "Thousands of User-Agent strings collapse CDN cache efficiency and inflate TTFB.",
            "Use responsive CSS/JS or Client Hints instead of varying entire responses by User-Agent.",
            12,
            ", ".join(parsed.vary),
        )
    if parsed.access_control_allow_origin and parsed.access_control_allow_origin != "*" and "origin" not in parsed.vary:
        add(
            "cache-cors-missing-vary-origin",
            "warning",
            "security",
            "Dynamic CORS header missing Vary: Origin",
            f"Access-Control-Allow-Origin is '{parsed.access_control_allow_origin}' without Vary: Origin.",
            "Add Origin to the Vary header so caches don't serve one origin's CORS response to another.",
            12,
            parsed.access_control_allow_origin,
        )

    # 6. Profile-specific policies
    if profile == "immutable-asset":
        if cc.no_store:
            add(
                "cache-static-nostore",
                "critical",
                "caching",
                "Hashed/immutable asset explicitly marked no-store",
                "Disabling caching on fingerprinted static assets severely harms repeat-view LCP and bandwidth.",
                "Set Cache-Control: public, max-age=31536000, immutable for content-hashed assets.",
                24,
                cc.raw,
            )
        elif not sim.browser_cacheable or sim.browser_ttl_seconds < IMMUTABLE_MIN_TTL:
            add(
                "cache-immutable-short-ttl",
                "warning",
                "caching",
                "Hashed/immutable asset has short or missing max-age",
                f"Browser TTL is {sim.browser_ttl_seconds}s (recommended: 31536000s / 1 year).",
                "Set Cache-Control: public, max-age=31536000, immutable for content-hashed assets.",
                18,
                cc.raw,
            )
        if not cc.immutable:
            add(
                "cache-missing-immutable",
                "info",
                "caching",
                "Content-hashed asset lacks immutable directive",
                "Without immutable, browsers may send unnecessary conditional revalidation requests on reload.",
                "Append `immutable` to Cache-Control for fingerprinted JS/CSS/font/image URLs.",
                5,
                cc.raw,
            )
    elif profile in ("static-asset", "image", "font"):
        if cc.no_store:
            add(
                "cache-static-nostore",
                "critical",
                "caching",
                "Static asset explicitly marked no-store",
                "Disabling caching on static assets severely harms repeat-view LCP and bandwidth.",
                "Serve static assets with a positive max-age (plus immutable if content-hashed).",
                24,
                cc.raw,
            )
        elif not sim.browser_cacheable or sim.browser_ttl_seconds < STATIC_MIN_TTL:
            add(
                "cache-static-short-ttl",
                "warning",
                "caching",
                "Static asset TTL below 1 hour",
                f"Resource ({profile}) TTL is only {sim.browser_ttl_seconds}s.",
                "Cache unhashed static assets for at least 1h-7d (with ETag/stale-while-revalidate).",
                12,
                cc.raw,
            )
    elif profile == "html":
        if sim.browser_ttl_seconds > HTML_MAX_BROWSER_TTL and not parsed.cdn_cache_control and not cc.s_maxage:
            add(
                "cache-html-long-browser-ttl",
                "warning",
                "caching",
                "HTML document has overly long browser max-age",
                f"Browser caches HTML for {sim.browser_ttl_seconds}s, risking stale deployments and broken chunk references.",
                "Keep browser max-age short (0-300s) and use s-maxage or CDN-Cache-Control for edge caching.",
                14,
                cc.raw,
            )
        if sim.cdn_cacheable and not sim.supports_swr:
            add(
                "cache-html-missing-swr",
                "info",
                "cdn",
                "CDN-cached HTML missing stale-while-revalidate",
                "Adding stale-while-revalidate improves tail TTFB during edge cache refreshes.",
                "Add stale-while-revalidate=60 (or higher) to Cache-Control / CDN-Cache-Control.",
                4,
                cc.raw,
            )
    elif profile == "api":
        if sim.cdn_cacheable and not cc.public and cc.s_maxage is None and not parsed.cdn_cache_control:
            add(
                "cache-api-implicit-shared",
                "info",
                "security",
                "API endpoint implicitly cacheable without explicit public/s-maxage",
                "API endpoints returning JSON should explicitly state private/no-store or public/s-maxage.",
                "Declare Cache-Control: private, no-store for user data or explicit s-maxage for public APIs.",
                6,
                cc.raw,
            )

    # 7. Conditional revalidation check
    if not sim.supports_revalidation and not cc.no_store and not cc.immutable and profile in ("html", "static-asset", "image"):
        add(
            "cache-missing-validator",
            "info",
            "caching",
            "Missing ETag and Last-Modified validators",
            "Without validators, clients cannot use lightweight 304 Not Modified revalidation.",
            "Enable ETag or Last-Modified headers at the origin or CDN.",
            5,
        )

    # 8. Compression check (for live responses / when enabled)
    if check_compression and profile in COMPRESSIBLE_PROFILES and not target.endswith((".png", ".jpg", ".jpeg", ".webp", ".avif", ".woff2")):
        enc = parsed.content_encoding
        if not enc:
            add(
                "compression-missing",
                "warning",
                "compression",
                "Text resource not compressed (missing br/zstd/gzip)",
                "Uncompressed HTML/JS/CSS/JSON increases transfer size and hurts LCP.",
                "Enable Brotli (`br`) or gzip compression at your web server or CDN.",
                10,
            )
        elif enc == "gzip":
            add(
                "compression-prefer-brotli",
                "info",
                "compression",
                "Using gzip instead of Brotli/Zstd",
                "Brotli typically reduces JS/CSS/HTML payloads by 14-20% vs gzip.",
                "Enable Brotli (`br`) negotiation in addition to gzip fallback.",
                2,
                enc,
            )

    penalty = sum(f.impact for f in findings)
    score = max(0, min(100, 100 - penalty))
    return ResourceReport(
        target=target,
        profile=profile,
        status_code=status_code,
        score=score,
        grade=letter_grade(score),
        simulation=sim,
        findings=findings,
        headers=parsed.raw,
    )
