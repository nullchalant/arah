# ARAH — Adaptive Recon & Assessment Harness

**created by nullchalant**

**Single-target recon → tech-detect → detection checks → PoC.**

ARAH is a compact, dependency-free (Go stdlib only) harness for assessing **one host at a time**:
it fingerprints the stack, runs a curated set of safe detection checks, optionally orchestrates
[nuclei](https://github.com/projectdiscovery/nuclei) templates matched to the detected tech, and
emits a Markdown + JSON report where **every finding carries a copy‑paste reproduction command**.

> ⚠️ Use only against systems you are **authorized** to test. ARAH is scope‑locked, rate‑limited
> and **GET‑only** by default — but authorization is still your responsibility.

---

## Why

Most tooling is built for *breadth* (scan a thousand hosts). ARAH is built for *depth on one*:
- Precise **tech fingerprint** from headers, cookies, HTML and JS globals.
- **Own wordlists** selected per detected techstack (only probes what's relevant).
- **Hybrid nuclei**: reuses the real nuclei engine (never reimplements matchers/DSL).
- **Detect + repro**, not blind exploitation — output is evidence + a `curl` you run yourself.
- Zero dependencies: `go build` → one static binary.

---

## Install

```bash
git clone <your-repo> arah && cd arah
go build -trimpath -ldflags "-s -w" -o arah .
# or: make build
```

Requirements: Go 1.21+. Optional: `nuclei` on `PATH` for the hybrid template layer.

---

## Usage

```bash
# passive: recon + tech-detect only (safe, a few GETs)
./arah -u https://target.example

# active: add your own detection checks (GET-only, rate-limited)
./arah -u https://target.example --authorized

# tweak
./arah -u https://target.example --authorized -rate 2 -severity medium,high,critical -o out/
```

| Flag | Default | Meaning |
|------|---------|---------|
| `-u` | — | Target URL / single host (required) |
| `-authorized` | `false` | Confirm authorization; enables active GET checks |
| `-rate` | `3` | Max requests/sec |
| `-severity` | `medium,high,critical` | nuclei severities to run |
| `-nuclei` | `true` | Use nuclei if installed (hybrid) |
| `-o` | `./arah-out/<host>` | Output directory |
| `-ua` | Chrome UA | Custom User-Agent |
| `-ua-random` | `false` | Random browser UA from the built-in pool |
| `-proxy` | — | `http://host:port` or `socks5://user:pass@host:port` |
| `-timeout` | `25` | Per-request timeout (seconds) |
| `-retries` | `1` | Retry count on network errors |
| `-header` | — | Extra header `Key: Value` (repeatable) |
| `-cookie` | — | Cookie header (e.g. for authenticated checks) |
| `-insecure` | `true` | Skip TLS certificate verification |
| `-threads` | `0` | nuclei concurrency (`-c`) |
| `-silent` | `false` | Suppress banner + summary (still writes report) |
| `-json` | `false` | Print the report JSON to stdout |

Output: `report.md`, `report.json`, and `evidence/<finding>.txt`.

### Stealth & anonymity

```bash
# rotate to a random real browser UA
./arah -u https://t --authorized -ua-random

# route everything through a proxy (socks5 → DNS resolved at the proxy = better anonymity)
./arah -u https://t --authorized -proxy socks5://user:pass@10.0.0.1:1080
./arah -u https://t --authorized -proxy http://127.0.0.1:8080   # e.g. Burp / Caido

# authenticated checks + custom headers
./arah -u https://t --authorized -cookie 'session=...' -header 'Authorization: Bearer ...'
```

> The proxy is applied to **both** ARAH's own requests **and** the nuclei subprocess.
> A proxy improves anonymity but is **not** a license to scan — keep `-rate` low and stay
> within each program's rules of engagement.

---

## What it does today (v0.2)

- **Recon**: status, title, server, redirects (in-scope only), `robots.txt`, `sitemap.xml`,
  same-host route extraction, TLS certificate summary (subject/issuer/expiry/SANs).
- **Tech-detect**: built-in signature DB — servers (Apache/nginx/IIS/LiteSpeed/Caddy/Coyote…),
  platforms/CDN/WAF (Heroku/Vercel/Netlify/CloudFront/Cloudflare/Akamai/Fastly/F5/ALB),
  languages (PHP/ASP.NET/Java/Express), JS (Next.js/React/Vue/Angular/Nuxt/Gatsby/jQuery),
  CMS/frameworks (WordPress/Joomla/Drupal/Laravel/Django/Rails/Spring/Tomcat/CodeIgniter).
- **Checks** (each → Finding + repro):
  - `.env`, `.git/config`, `.git/HEAD`, `.DS_Store`, backup `.zip`, `phpinfo()`, `mod_status`
  - `composer.json` / `composer.lock` / `package.json` (version disclosure)
  - `swagger`/`openapi`, Spring `actuator` (+ `/env`), ASP.NET `web.config` / `appsettings.json` / `trace.axd`
  - WordPress REST users, Laravel Telescope/Horizon, Tomcat manager
  - security headers review, CORS reflection, `OPTIONS` methods
- **Hybrid nuclei**: tech → nuclei `-tags`, non-intrusive excluding `dos,fuzz,intrusive,brute-force,default-login`, JSONL normalised into findings.
- **Guardrails**: single-host scope lock (redirects off-host are not followed), global rate limiter,
  GET-only, every result reproducible.

---

### v0.2 additions

- **Random User-Agent** (`-ua-random`, built-in browser pool) and custom `-ua`.
- **Proxy support** (`-proxy`): HTTP(S) natively, **SOCKS5** via a bundled stdlib dialer
  (no external deps); user:pass auth; applied to checks *and* nuclei.
- **Config plumbing**: `-timeout`, `-retries`, `-header` (repeatable), `-cookie`,
  `-insecure`, `-threads` (nuclei `-c`), `-silent`, `-json`.

## Architecture

```
main.go                 CLI + orchestration
internal/httpx          scope-locked, rate-limited HTTP engine
internal/recon          fingerprint + route/robots/sitemap/TLS
internal/tech           signature DB + Detect()
internal/wordlists      generic + per-techstack path lists
internal/checks         own detection checks -> Findings (+repro)
internal/nuclei         optional hybrid: run real nuclei, parse JSONL
internal/report         report.md / report.json / evidence/
internal/model          shared types
```

Each check is small, pure and testable; the wordlists and signature DB are data you can extend
without touching logic.

> Developer map + debugging guide: see **[`STATE.md`](STATE.md)** (file→function map, data flow,
> "where to add X" recipes).

---

## Roadmap

- **v0.2** — tag every finding with the offensive *skill/technique* it implements
  (e.g. `skill: offensive-api-security`); soft-404 detection; favicon mmh3 hashing;
  JS-endpoint extraction; OpenAPI → auto request crafting; bounded concurrency.
- **v0.3** — YAML check definitions (nuclei-lite), profiles `safe|standard|aggressive`,
  SARIF export, Burp/Caido request export for manual replay.
- **later** — optional "repro runner" that executes the generated PoCs behind a hard scope guard
  and captures evidence automatically.

---

## Legal

For authorized security testing only — your own assets, bug-bounty scopes that permit automation,
or engagements with written permission. Do not run ARAH (especially `-authorized`/nuclei) against
programs that forbid automated scanning. You are responsible for staying within scope and rate limits.

## Credits

Uses [nuclei](https://github.com/projectdiscovery/nuclei) as an optional external engine.
ARAH itself is pure Go stdlib.

**ARAH — Adaptive Recon & Assessment Harness**, created by **nullchalant**.

License: MIT.
