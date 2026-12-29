# Changelog

## v1.0.0 — 2026-12-29

Initial release of **cache-pilot**.

- Zero-dependency Python 3.10+ RFC 9111 / RFC 9213 HTTP caching & CDN header parser and two-tier simulator.
- Pre-deploy config auditors for Netlify/Cloudflare `_headers`, `vercel.json`, and Nginx `location` blocks.
- Security/CDN/compression rules including `Set-Cookie` leaks, `Vary: *`/`User-Agent`, CORS `Vary: Origin`, `immutable` TTL enforcement, and Brotli preference.
- SSRF-safe live URL fetcher, CI diff regression gate, and 6 export formats (`text`, `json`, `markdown`, `github`, `sarif`, `html`).
