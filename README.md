# ARAH — Adaptive Recon & Assessment Harness

**created by nullchalant**

**Single-target recon → tech-detect → detection checks → PoC.**

ARAH is a compact, dependency-free (Go stdlib only) harness for assessing **one host at a time**:
it fingerprints the stack, runs a curated set of safe detection checks, optionally orchestrates
[nuclei](https://github.com/projectdiscovery/nuclei) templates matched to the detected tech, and
emits a Markdown + JSON report where **every finding carries a copy‑paste reproduction command**.

> ⚠️ Use only against systems you are **authorized** to test. ARAH is scope‑locked, rate‑limited
> and **GET‑only** by default — but authorization is still your responsibility.

> **Status:** feature‑frozen at **v0.4.2** (2026‑11‑30). Maintenance only — fixes, wordlist/signature
> updates and docs. Keeping it small, fast and quiet is the point.

## Author & canonical repository

Created by **nullchalant** — canonical source: **https://github.com/nullchalant/arah**

ARAH is MIT-licensed: you are free to fork, modify and redistribute it. The license requires
keeping the copyright notice — in [`LICENSE`](LICENSE) and in the SPDX headers of every source
file. If you publish a patched build, please keep the attribution and link back to the canonical
repository. The **ARAH name and logo are not granted** by the MIT license.

- Go module path: `github.com/nullchalant/arah` (imports in a fork still point at the origin).
- Banner and generated reports carry: `vX.Y.Z, by nullchalant · github.com/nullchalant/arah`.
- Attribution for redistributors: see [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Portfolio: **https://nullchalant.github.io/**

## Website

A self-contained landing page lives in [`docs/index.html`](docs/index.html) and is
GitHub-Pages-ready (no build step, no external assets):

**Settings → Pages → Deploy from a branch → `main` / `/docs`**

→ live at **https://nullchalant.github.io/arah/** once enabled.

Update the version string in `docs/index.html` when releasing.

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

### One command (recommended)

```bash
git clone <your-repo> arah && cd arah
./install.sh            # or: bash install.sh
```

The installer:

- checks Go (≥ 1.21) and builds `arah` (optional `--install-go` bootstraps Go into `~/.local/go`);
- installs **nuclei** via `go install` if it is missing, updates its templates;
- leaves **httpx** optional (`--with-httpx`) — ARAH has its own HTTP engine; httpx is only a
  fleet-recon companion if you want to feed per-host targets in.

```bash
./install.sh --help              # all options
./install.sh --with-httpx        # + httpx
./install.sh --no-nuclei         # build only
./install.sh --bin-dir ~/.local/bin
./install.sh --update            # refresh nuclei/httpx to @latest
./install.sh --dry-run           # print actions, change nothing
```

Without the script (or for plain builds):

```bash
# install straight from GitHub (Go ≥ 1.21)
go install github.com/nullchalant/arah@latest

# or build the clone
go build -trimpath -ldflags "-s -w" -o arah .   # or: make build
# or: make setup   (runs install.sh)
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
| `-ua-file` | — | File with UA candidates (one per line); one is picked per run |
| `-ua-random` | `false` | Random browser UA from the built-in pool |
| `-wordlist` | — | Extra probe-path file (repeatable; one path per line or bare name, `#` comments) |
| `-max-probes` | `120` | Hard cap on probe paths per run (10–1000) |
| `-proxy` | — | `http://host:port` or `socks5://user:pass@host:port` |
| `-timeout` | `25` | Per-request timeout (seconds) |
| `-retries` | `1` | Retry count on network errors |
| `-header` | — | Extra header `Key: Value` (repeatable) |
| `-cookie` | — | Cookie header (e.g. for authenticated checks) |
| `-insecure` | `true` | Skip TLS certificate verification |
| `-threads` | `0` | nuclei concurrency (`-c`) |
| `-silent` | `false` | Suppress banner + summary (still writes report) |
| `-json` | `false` | Print the report JSON to stdout (progress moves to stderr) |
| `-no-color` | `false` | Disable ANSI colours in the live UI (also honours `NO_COLOR`) |

Output: `report.md`, `report.json`, and `evidence/<finding>.txt`.

### Custom wordlists & User-Agent lists

Built-ins stay the default; custom files are optional and additive.

```bash
# extra probe paths (repeatable; one per line or bare name; '#' comments)
./arah -u https://target --authorized -wordlist engagement-paths.txt -wordlist vendor-paths.txt

# SecLists works directly (bare names are normalized to "/name")
./arah -u https://target --authorized \
  -wordlist /usr/share/seclists/Discovery/Web-Content/common.txt -max-probes 300

# pick one UA per run from your own list
./arah -u https://target --authorized -ua-file uas.txt
```

- UA precedence: `-ua` > `-ua-file` > `-ua-random` > built-in default.
- Probe priority: built-ins (≤90) → robots/sitemap (≤30) → your `-wordlist`, capped by
  `-max-probes` (default 120). Site-advertised paths are never starved by a big wordlist.
- Files are bounded (2 MiB; 5000 paths / 128 UAs); invalid lines are skipped.
- `-ua-file` chooses one UA **per run** (consistent fingerprint), not per request.
- Built-ins cover 28 generic paths + per-framework lists (WordPress, Joomla, Drupal, Laravel,
  Spring, Django, Rails, Next.js, Nuxt, Gatsby, PHP, Express, Magento, Symfony, Flask, FastAPI,
  CodeIgniter, Tomcat, Jenkins, Vue/React/Angular).

### Live progress UI

ARAH renders a sqlmap-style live console: phase headers, a streaming spinner + gradient
progress bar, request/rate counters, ETA, and findings printed the moment they are found.

```
   ▄▀█ █▀█ ▄▀█ █ █   v0.3.0
   █▀█ █▀▄ █▀█ █▀█   Adaptive Recon & Assessment Harness
                     by nullchalant

  ┌────────────────────────────────────────────────────────────┐
  │ target  https://target.example                             │
  │ mode    ACTIVE · GET-only · rate-limited · scope-locked    │
  │ rate    3 req/s                                            │
  └────────────────────────────────────────────────────────────┘

  ▸ 1/5 · RECON  ·  root fetch · title · route extraction ───────────────
  ▸ 3/5 · ACTIVE CHECKS  ·  header audit · CORS · wordlist probes ───────
  ⠹ 3/5 ACTIVE CHECKS  ███████████░░░░░░░░░░░  58%  27/47  ✦ 2  req 34  ⚡3.1/s  ⏱ 00:09  eta 00:06  ·  /.git/config
  [07:45:09] [+] HIGH      Exposed .env (config/secrets)
                        ↳ https://target.example/.env
```

- Progress goes to **stdout** normally; with `-json` it moves to **stderr** so stdout stays valid JSON.
- Piping (`| tee`, `> log`) automatically disables animation and prints plain 10% progress lines.
- `-silent` disables the UI entirely; `-no-color` / `NO_COLOR=1` drops ANSI only.
- While nuclei runs, its own stats JSON drives the bar (`nuclei · N matched`); findings stream live.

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

## What it does today (v0.4)

- **Recon**: status, title, server, redirects (in-scope only), `robots.txt`, `sitemap.xml`,
  same-host route extraction, TLS certificate summary (subject/issuer/expiry/SANs).
- **Tech-detect**: built-in signature DB — servers (Apache/nginx/IIS/LiteSpeed/Caddy/Coyote…),
  platforms/CDN/WAF (Heroku/Vercel/Netlify/CloudFront/Cloudflare/Akamai/Fastly/F5/ALB),
  languages (PHP/ASP.NET/Java/Express), JS (Next.js/React/Vue/Angular/Nuxt/Gatsby/jQuery),
  CMS/frameworks (WordPress/Joomla/Drupal/Laravel/Django/Rails/Spring/Tomcat/CodeIgniter/
  Symfony/Flask/FastAPI/Magento/Jenkins).
- **Checks** (each → Finding + repro):
  - `.env`, `.git/config`, `.git/HEAD`, `.DS_Store`, backup `.zip`, `phpinfo()`, `mod_status`
  - `composer.json` / `composer.lock` / `package.json` (version disclosure)
  - `swagger`/`openapi`, Spring `actuator` (+ `/env`), ASP.NET `web.config` / `appsettings.json` / `trace.axd`
  - WordPress REST users, Laravel Telescope/Horizon, Tomcat manager
  - security headers review, CORS reflection, `OPTIONS` methods
  - robots.txt/sitemap-derived paths, directory listing (CWE-548), session-cookie flags,
    uncommon/leaky headers (`logged-in-user`, `x-debug-*`, `server-timing`…)
  - VCS/IDE/credential leftovers (`.svn/entries`, `.hg/requires`, `.idea/workspace.xml`,
    `.htpasswd`, `.npmrc`) + framework-specific path sets
- **Hybrid nuclei**: tech → nuclei `-tags`, non-intrusive excluding `dos,fuzz,intrusive,brute-force,default-login`, JSONL normalised into findings.
- **Guardrails**: single-host scope lock (redirects off-host are not followed), global rate limiter,
  GET-only, every result reproducible.
- **WAF-aware**: fingerprints Cloudflare, Akamai, Imperva, Sucuri, AWS WAF, Azure Front Door,
  DataDome, F5, Barracuda, FortiWeb (headers/cookies); challenge/block pages are never validated
  as findings — ARAH backs off, honours `Retry-After`, and flags results as possibly masked.

---

### v0.4.2 (identity / maintenance)

- Canonical Go module path **`github.com/nullchalant/arah`** (imports point back to the origin).
- **SPDX + copyright headers** in every source file (`SPDX-License-Identifier: MIT`).
- Banner and generated reports include the author and canonical repo URL.
- README + `CONTRIBUTING.md` attribution guidance (MIT requires keeping the notice; forks welcome).

### v0.4.1 (maintenance)

- **Framework wordlists expanded**: 28 generic paths + per-framework sets for WordPress, Joomla,
  Drupal, Laravel, Spring, Django, Rails, Next.js/Nuxt/Gatsby, PHP, Express, Magento, Symfony,
  Flask, FastAPI, CodeIgniter, Tomcat, Jenkins, Vue/React/Angular. New tech signatures:
  Symfony, Flask, FastAPI, Magento, Jenkins.
- **New validators**: `.htpasswd`, `.npmrc`, `.idea/workspace.xml`, `.hg/requires`.
- **External wordlists**: `-wordlist` now accepts bare names (SecLists-ready) and the probe
  budget is configurable with `-max-probes` (default 120).

### v0.4 additions

- **Robots/sitemap-driven probing**: `Disallow`/`Allow` entries and sitemap URLs are merged into the
  probe list (capped) — paths the site itself advertises finally get tested.
- **New checks**: directory listing (CWE-548), session-cookie flags (Secure/HttpOnly/SameSite),
  uncommon/leaky headers; extensionless paths fall back to a directory-listing validator.
- **WAF-awareness** (detection only, no bypass): vendor fingerprint expansion, challenge/block page
  detection, polite auto-backoff on 429/503 + `Retry-After`, and a report caveat when a WAF is present.
- **Hygiene**: ARAH+nuclei duplicate findings are de-duplicated; malformed `-ua` values are flagged.
- **Custom input files**: repeatable `-wordlist` probe lists and `-ua-file` UA candidates — the
  built-ins remain the defaults, and everything is capped to protect the request budget.

### v0.3 additions

- **Live progress UI** (`internal/ui`): phase tracker, animated spinner, gradient progress
  bar with percent/count/ETA, request rate (`⚡`), hit counter, streamed findings, summary box.
- **Nuclei streaming**: results and stats are read line-by-line (no more buffering the whole
  scan); stats JSON never leaks into findings.
- `-no-color`, `NO_COLOR` support, automatic plain-text fallback for non-TTY output.
- Regression tests for nuclei line parsing and UI truncation.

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
internal/nuclei         optional hybrid: run real nuclei, stream JSONL + stats
internal/waf            WAF fingerprint + block/challenge detection (no bypass)
internal/report         report.md / report.json / evidence/
internal/ui             live console: banner, phases, spinner, bar, summary
internal/model          shared types
```

Each check is small, pure and testable; the wordlists and signature DB are data you can extend
without touching logic.

> Developer map + debugging guide: see **[`STATE.md`](STATE.md)** (file→function map, data flow,
> "where to add X" recipes).

---

## Roadmap

- **v0.5** — tag every finding with the offensive *skill/technique* it implements
  (e.g. `skill: offensive-api-security`); soft-404 detection; favicon mmh3 hashing;
  JS-endpoint extraction; OpenAPI → auto request crafting; bounded concurrency.
- **v0.6** — YAML check definitions (nuclei-lite), profiles `safe|standard|aggressive`,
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
