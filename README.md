# cache-pilot

**Zero-dependency Python 3.10+ RFC 9111 HTTP caching, CDN header policy, compression, and static asset config auditor — with Browser→CDN simulation, CI diff regression gate, HTML matrix report, and SARIF v2.1.0 export.**

[![CI](https://github.com/mghdotco/cache-pilot/actions/workflows/ci.yml/badge.svg)](https://github.com/mghdotco/cache-pilot/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-22c55e.svg)](#features)

Built and maintained by **[MGH.CO](https://mghdotco.ir)** — Web performance engineering, Core Web Vitals, technical SEO, and AI-search (GEO/AEO) optimization.

## Architecture

```mermaid
flowchart LR
  SRC["Live URL / _headers / vercel.json / nginx.conf"] --> PAR["RFC 9111 Header Parser"]
  PAR --> SIM["Browser → Shared CDN Edge Simulator"]
  PAR --> RUL["Caching, Security & Compression Rules"]
  SIM --> RUL
  RUL --> FMT["Text / JSON / MD / HTML / GitHub / SARIF"]
  FMT --> DIFF["CI Regression Diff Gate"]
```

## Features

- **Zero dependencies** — pure Python 3.10+ standard library.
- **RFC 9111 & RFC 9213 parsing:** `Cache-Control`, `CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`, `Vercel-CDN-Cache-Control`, `Surrogate-Control`, `Vary`, `ETag`, `Last-Modified`, `Age`, `Set-Cookie`, `Access-Control-Allow-Origin`, and `Content-Encoding`.
- **Two-tier simulator:** computes exact browser TTL, shared CDN edge TTL, remaining freshness (`TTL - Age`), `stale-while-revalidate`, and `304` revalidation support.
- **Pre-deploy static config auditing:** Netlify/Cloudflare Pages `_headers`, `vercel.json`, and Nginx `location` / `add_header` blocks.
- **High-signal defect checks:** `Set-Cookie` leaks on CDN-cacheable responses, `public`+`private` conflicts, `no-store`+`max-age` conflicts, `Vary: *` and `Vary: User-Agent` poisoning, dynamic CORS without `Vary: Origin`, overly long HTML browser TTLs, missing `immutable` / short TTL on hashed bundles, missing `br`/`gzip` compression, and malformed directive syntax.
- **SSRF-safe live URL auditing** — blocks loopback, RFC 1918 private, link-local, and cloud metadata IPs by default (`--allow-private` opt-in for staging).
- **6 export formats:** `text`, `json`, `markdown`, `github` Actions annotations, **`sarif` v2.1.0**, and standalone dark-slate **`html`** matrix report.

## Quick Start

```bash
git clone https://github.com/mghdotco/cache-pilot.git
cd cache-pilot
python3 -m pip install -e .

# Run built-in offline demo
cache-pilot demo

# Generate standalone HTML matrix report or SARIF for CI
cache-pilot demo --format html --out cache-report.html
cache-pilot demo --format sarif --out cache-report.sarif

# Audit static config files before deploying
cache-pilot audit-config --strict examples/_headers.good
cache-pilot audit-config examples/vercel.json

# Audit live URLs
cache-pilot audit-url https://example.com https://example.com/assets/app.js

# Fail CI on caching score regression
cache-pilot diff baseline.json current.json --max-drop 5
```

## Development

```bash
python3 -m unittest discover -s tests -v
```

## License

[MIT](./LICENSE) © 2026 [MGH.CO](https://mghdotco.ir) — Core Web Vitals, caching, and technical SEO audits at [mghdotco.ir/audit](https://mghdotco.ir/audit/).
