# ARAH — Adaptive Recon & Assessment Harness

**created by nullchalant**

**One host, full surface: fingerprint → JS/source-map mapping → detection checks → reflection/DOM → replayable findings.**

ARAH is a compact, dependency-free (Go stdlib only) harness for assessing **one host at a time**:
it fingerprints the stack, runs a curated set of safe detection checks, optionally orchestrates
[nuclei](https://github.com/projectdiscovery/nuclei) templates matched to the detected tech, and
emits a Markdown + JSON report where **every finding carries a copy‑paste reproduction command**.

> ⚠️ Use only against systems you are **authorized** to test. ARAH is scope‑locked, rate‑limited
> and **GET‑only** by default — but authorization is still your responsibility.

> **Status:** **v0.13.0** (2026‑12‑02) — bug‑bounty‑grade reporting: CWE/CVSS/status/
> impact/remediation enrichment, executive summary, overview table, tech‑matched
> techniques with follow‑ups, per‑finding `submissions/` drafts (`-submissions`,
> `-submissions-min`, `-program`), and an **unknowns journal** (`-journal`) for
> unmatched tech, unclassified findings and unusual headers. Includes grouped help,
> XSS depth (CSP, URL attributes, postMessage), soft‑404, JS surface/source maps,
> CI output, `surface.json` and `-update`.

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
- **Reflection‑first**: harvest parameters, send one inert canary, classify where it lands, then
  prove only the exploit the reflection permits (open redirect / reflected XSS).
- **Surface discovery**: GAU/waybackurls/katana URL lists, a bounded crawl, and Arjun‑lite
  parameter guessing so unlinked endpoints like `/blog?q=` are still tested.
- **DOM‑XSS awareness**: static source→sink analysis of inline and same‑host scripts —
  catches client‑side XSS that server‑side reflection can never see.
- **JS surface**: same‑host bundles → public source maps → extracted sources, API paths,
  client routes, feature flags, and redacted credential candidates (`-js`).
- **Bug‑bounty report**: every finding enriched with CWE, indicative CVSS, status,
  impact, remediation and references; a per‑finding `submissions/` draft and a
  tech‑matched technique matrix with manual follow‑ups.
- **Unknowns journal**: unmatched tech, unclassified findings and unusual headers are
  persisted to `journal.json` / `journal.md` for human review — never auto‑merged.
- Zero dependencies: `go build` → one static binary.

---

## Install

### One command (recommended)

```bash
git clone <your-repo> arah && cd arah
./install.sh            # or: bash install.sh
```

The installer:

- checks Go against the version declared in `go.mod` (currently 1.26) and builds `arah`
  (optional `--install-go` bootstraps Go into `~/.local/go`);
- installs **nuclei** via `go install` if it is missing, updates its templates;
- leaves **httpx** optional (`--with-httpx`) — ARAH has its own HTTP engine; httpx is only a
  fleet-recon companion if you want to feed per-host targets in;
- leaves **gau** optional (`--with-gau`) — feeds historical URLs to `-gau`/`-urls`;
- leaves **dalfox** optional (`--with-dalfox`) — suggested for headless DOM‑XSS verification.

```bash
./install.sh --help              # all options
./install.sh --with-httpx        # + httpx
./install.sh --with-gau          # + gau
./install.sh --with-dalfox       # + dalfox
./install.sh --no-nuclei         # build only
./install.sh --bin-dir ~/.local/bin
./install.sh --update            # refresh nuclei/httpx/gau/dalfox to @latest
./install.sh --dry-run           # print actions, change nothing
```

Without the script (or for plain builds):

```bash
# install straight from GitHub (Go matching go.mod, currently 1.26)
go install github.com/nullchalant/arah@latest

# or build the clone
go build -trimpath -ldflags "-s -w" -o arah .   # or: make build
# or: make setup   (runs install.sh)
```

Requirements: Go matching `go.mod` (currently 1.26). Optional on `PATH`: `nuclei`
(hybrid templates), `gau` (`-gau`), `dalfox` (DOM verification suggestion),
`httpx` (fleet-recon companion).

### Updating ARAH

Fastest path (requires the Go toolchain from `go.mod` and network access):

```bash
arah -update
```

It builds `github.com/nullchalant/arah@latest` into a temp dir, checks that the new
binary reports itself as ARAH, writes a timestamped `.bak-…` beside the current
binary, then atomically replaces it. Read-only/system-wide installs (e.g.
`/usr/local/bin` without root) fail with a clear message. Nothing auto-updates: the
flag is explicit.

> **Bootstrap note:** `-update` was added in **v0.8.4**. Builds older than that do not
> have the flag — do a **one-time** update with `go install
> github.com/nullchalant/arah@latest` (or `git pull && ./install.sh --bin-dir …`).
> After that, `arah -update` works for all future releases.
>
> **Proxy lag:** the Go module proxy can take a few minutes to index a new commit.
> If `-update` reports “already up to date” (or “registry reports … older”), retry
> later; nothing is downgraded.

If Go is unavailable (or you prefer a clone-based update), use the method you
installed with. Check the current version first:

```bash
arah -version
```

| Installed via | Update command |
|---|---|
| `./install.sh --bin-dir ~/.local/bin` | `cd <repo> && git pull --ff-only && ./install.sh --bin-dir ~/.local/bin` |
| `make setup` | `cd <repo> && make update` (or `make update BIN_DIR=~/.local/bin`) |
| plain clone + `go build` | `cd <repo> && git pull --ff-only && go build -o arah .` |
| `go install github.com/nullchalant/arah@latest` | `go install github.com/nullchalant/arah@latest` |
| copied binary only | reinstall via `go install …@latest`, or clone + `./install.sh --bin-dir <dir>` |

Notes:

- `install.sh --update` refreshes **companion tools** (nuclei/httpx/gau/dalfox) to
  `@latest`; it does not pull ARAH itself. Use `git pull` (or `make update`) for ARAH.
- If `arah` still runs an old binary after updating, check resolution and clear the
  shell cache: `which -a arah && hash -r` (bash) or `rehash` (zsh).

---

## Usage

```bash
# passive: recon + tech-detect only (safe, a few GETs)
./arah -u https://target.example

# active: own detection checks + reflection pass (GET-only, rate-limited)
./arah -u https://target.example --authorized

# XSS-focused: discover params on every found path (finds unlinked /blog?q=)
./arah -u https://target.example --authorized -xss -max-params 80

# feed historical URLs (gau / waybackurls / katana) or let ARAH run gau itself
gau target.example | ./arah -u https://target.example --authorized -xss -urls -
./arah -u https://target.example --authorized -xss -gau -nuclei=false

# seed a single endpoint directly (path + query are preserved)
./arah -u 'https://target.example/blog?q=' --authorized -xss

# opt-in control testing: context payload ladder on confirmed reflections only
./arah -u 'https://target.example/blog?q=' --authorized -xss -payloads basic
./arah -u https://target.example --authorized -payloads advanced -payload-file my-payloads.txt

# GF-style shaping: tag every endpoint, or restrict probing to a bug class
./arah -u https://target.example --authorized -xss                 # tags land in surface.json
./arah -u https://target.example --authorized -xss -gf xss,redirect # probe only matching endpoints
./arah -gf list                                                    # show the pattern catalogue

# DOM-XSS static pass runs by default with -authorized; disable with -domxss=false
./arah -u 'https://target.example/blog?q=' --authorized -xss
# deep DOM mining: minified app bundles + inline event handlers
./arah -u https://target.example --authorized -xss -domxss-deep -domxss-scripts 25

# JS surface: bundles, public source maps, endpoints/flags, credential candidates
./arah -u https://target.example --authorized -js
# cap the work / skip extraction
./arah -u https://target.example --authorized -js -js-scripts 30 -js-maps 3 -js-extract=false

# tweak
./arah -u https://target.example --authorized -rate 2 -severity medium,high,critical -o out/
```

| Flag | Default | Meaning |
|------|---------|---------|
| `-u` | — | Target URL or host (required); a path/query becomes a seed endpoint |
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
| `-soft404` | `true` | Suppress wildcard/catch-all probe responses using a random-path baseline |
| `-surface` | `true` | Run the reflection pass (open redirect + reflected XSS) with `-authorized` |
| `-xss` | `false` | XSS-focused pass: parameter discovery on every path + XSS proofs only |
| `-urls` | — | GAU/waybackurls/katana URL list (`-` = stdin, must be piped; repeatable) |
| `-param-words` | — | Extra parameter names for discovery (repeatable; one per line) |
| `-gau` | `false` | Run the local `gau` binary to collect historical URLs (opt-in) |
| `-crawl-pages` | `5` | Pages crawled for links/forms in the reflection pass (1–50) |
| `-max-params` | `40` | Max parameterized endpoints probed by the reflection pass (5–200) |
| `-gf` | — | GF-style pattern filter (`xss`, `redirect`, `ssrf`, `sqli`, …; comma list, `list` prints). Tags are always written to `surface.json` |
| `-domxss` | `true` | Static DOM‑XSS source→sink check in inline/external JS (needs `-authorized`) |
| `-domxss-deep` | `false` | Deep DOM mining: minified app bundles + inline event handlers (needs `-authorized`) |
| `-domxss-scripts` | `10` | Max external scripts analysed by the DOM pass (1–100) |
| `-js` | `true` | JS surface pass: same-host bundles, public source maps, endpoints/flags, credential candidates (needs `-authorized`) |
| `-js-scripts` | `20` | Max JS bundles analysed by the JS pass (1–100) |
| `-js-maps` | `5` | Max source maps downloaded by the JS pass (1–20) |
| `-js-max-mb` | `32` | Per-map download cap in MiB (1–128) |
| `-js-extract` | `true` | Extract `sourcesContent` to `<out>/js-src/` |
| `-payloads` | `off` | Opt‑in context payload ladder: `off`, `basic`, `advanced` (needs `-authorized`) |
| `-payload-file` | — | Custom XSS payloads, one per line (`{{TOKEN}}` substituted; repeatable) |
| `-max-payloads` | `6` | Max payloads per confirmed reflection context (1–50) |
| `-proxy` | — | `http://host:port` or `socks5://user:pass@host:port` |
| `-timeout` | `25` | Per-request timeout (seconds) |
| `-retries` | `1` | Retry count on network errors |
| `-header` | — | Extra header `Key: Value` (repeatable; sent to checks **and** nuclei) |
| `-cookie` | — | Cookie header (e.g. for authenticated checks) |
| `-insecure` | `true` | Skip TLS certificate verification |
| `-threads` | `0` | nuclei concurrency (`-c`) |
| `-silent` | `false` | Suppress banner + summary (still writes report) |
| `-json` | `false` | Print the report JSON to stdout (progress moves to stderr) |
| `-min-severity` | `info` | Minimum severity written to `report.md` / `report.json` / SARIF (`info`…`critical`) |
| `-fail-on` | — | Exit code 2 when any finding is at/above this severity (CI gate) |
| `-sarif` | `false` | Write `report.sarif` (SARIF 2.1.0) |
| `-submissions` | `true` | Write per-finding bug-bounty drafts to `<out>/submissions/` |
| `-submissions-min` | `low` | Minimum severity for submission drafts (`info`…`critical`) |
| `-program` | — | Program name shown in the report and drafts |
| `-journal` | — | Unknowns journal path (default `<out>/journal.json`; `off` disables) |
| `-journal-max` | `300` | Max journal entries (10–2000) |
| `-no-color` | `false` | Disable ANSI colours in the live UI (also honours `NO_COLOR`) |
| `-version` | `false` | Print the version and exit |
| `-update` | `false` | Self-update to the latest module (`go install` + atomic replace) |

Output: `report.md`, `report.json`, `evidence/<finding>.txt`, `submissions/` drafts
(low+ by default), `journal.json` / `journal.md` when unfamiliar observations exist,
plus `jssurface.json` and `js-src/` when the JS pass runs, and `report.sarif` with
`-sarif`.

**One-page command map:** [`docs/CHEATSHEET.md`](docs/CHEATSHEET.md) — goal → command,
JS surface, reflection/XSS, DOM/postMessage, reporting/CI, lab recipes, troubleshooting.

### Bug-bounty reporting

```bash
arah -u https://target --authorized -program 'Example VDP' -o out/
# out/report.md          full assessment document (scope, exec summary, overview,
#                        per-finding steps/evidence/impact/remediation/references)
# out/submissions/       one draft per finding (low+ by default) + README index
# out/journal.md         unfamiliar observations (tech, findings, headers)
# out/report.sarif        with -sarif
```

- Finding metadata: **CWE**, **indicative CVSS**, **status** (confirmed /
  potential / candidate / informational / template-reported), impact,
  remediation, expected result, technique, references.
- **Tech-matched techniques**: the detected stack selects the technique table
  (WordPress REST/XML-RPC, Spring Actuator, Laravel Telescope, IIS config,
  Angular CSTI, SPA source maps, WAF masking, …) with manual follow-ups.
- **Journal**: unmatched `Server`/`X-Powered-By`/cookie signals, unclassified
  findings and unusual headers are appended to a deduped store with a suggestion
  (`add a tech signature`, `add a report class`, …). Review first; ARAH never
  edits its own signature/wordlist databases.
- `-submissions-min info` includes informational drafts; `-submissions=false`
  writes only the report.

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

### Surface reflection pass (open redirect + reflected XSS)

With `-authorized`, ARAH runs a reflection‑first pass after the path checks:

1. **Harvest** — imported `-urls`/`-gau` history, same‑host links with query strings,
   `GET` form fields, robots/sitemap URLs, plus a bounded crawl (`-crawl-pages`) → up to
   `-max-params` `(URL, parameter)` pairs.
1b. **Discover** — append common reflection names (`q`, `s`, `search`, …) to every
   discovered path, so `/blog?q=` is tested even when nothing links to it. Use `-xss`
   for XSS‑only probes plus discovery, or `-param-words` to extend the name list.
2. **Canary** — one inert token per parameter. Redirect‑shaped parameters get
   `https://arah.invalid/<token>` (RFC 2606 reserved; never resolves).
3. **Classify** — `Location` header, meta‑refresh, or JS location sink; otherwise HTML
   text / attribute / **URL attribute** (`href`, `src`, `action`, `formaction`, `data`,
   `xlink:href`, …) / unquoted / script / rcdata / comment.
4. **Prove** — an inert proof string (`"'><b id=…>`) confirms raw HTML injection. ARAH
   never sends an executing payload; the manual PoC lives in the description.
5. **Report** — evidence + `curl` repro for every hit.
6. **Map** — every tested parameter is written to `surface.json`
   (`url`, `param`, `source`, `context`, `encoding`, status, CSP, proof, finding ID).
   It is the hand‑off artifact for a separate control‑testing stage.

Gates: no finding without the run's canary; WAF challenge/block pages are discarded;
state‑changing parameters are skipped; same‑host redirects are not findings; encoded
reflections are not findings. CSP severity now reflects the **policy quality**: a
host‑allowlist policy (`'self'`, explicit hosts, no `unsafe-inline`/`unsafe-eval`)
downgrades XSS to Medium; a weak policy (unsafe‑inline/eval, wildcard, `data:`) does
not mitigate and stays High. URL‑attribute reflections start as a Low manual‑review
finding; the opt‑in ladder adds `javascript:` / `data:` / encoded‑scheme payloads and
upgrades it when one survives.

#### GF‑style pattern shaping (v0.9)

Every harvested endpoint is matched against a curated, RE2‑safe subset of the
community GF patterns (`tomnomnom/gf`, `1ndianl33t/Gf-Patterns`) and the matched
rule names are written to `surface.json` (`gf: ["xss","redirect"]`). `-gf` turns
tagging into a filter: only endpoints matching a requested bug class are probed.

```
./arah -u https://target.example --authorized -xss -gf xss,redirect
./arah -gf list          # pattern catalogue
```

Rules: `xss`, `redirect`, `ssrf`, `ssti`, `sqli`, `lfi`, `rce`, `debug_logic`,
`upload_fields`, `idor`, `interestingparams`, `php_source`, `graphql`.
Tagging is passive (no extra requests); filtering runs before any probe.

#### Opt‑in payload ladder (phase 2)

`-payloads basic|advanced` or `-payload-file` adds context‑specific payloads, but
**only** to reflections already confirmed by the inert proof — or to filtered
reflections where a decoder‑aware payload provably bypasses the filter:

| Context | Basic examples |
|---|---|
| `text` | `<svg onload=…>`, `<img src=x onerror=…>`, `<details open ontoggle=…>` |
| `attribute` | `" autofocus onfocus=… x="`, `' autofocus onfocus=… x='` |
| `unquoted` | `onmouseover=… autofocus` |
| `comment` | `--><svg onload=…>` (also attempted inertly, no JS) |
| `rcdata` | `</title><svg onload=…>`, `</textarea><img src=x onerror=…>` |
| `script`/`style` | `';alert(…);//`, `</script><svg onload=…>` |

`advanced` adds the filter‑bypass families from the PortSwigger XSS cheat sheet and
the HackXpert RXSS ladder: case variation (`<sCript>`), HTML‑entity parentheses
(`&lpar;`/`&#40;`), entity‑encoded `<`/`>`, double URL‑encoding, space→`/`,
`<body onscroll>` + `autofocus`, and template‑literal `${…}` breakouts. Payloads are
matched after server‑side decoding, so an entity or double‑encoded payload is only
reported when its executable form reaches the response.

`-max-payloads` caps attempts per endpoint; the first surviving payload is reported.
Confirmation is **server‑side reflection** — browser execution is not verified by ARAH
(use a headless browser / DOM tool for that). Default `-payloads off` keeps the pass
detection‑only.

#### DOM‑based XSS and DOM mining (static, v0.8+)

Server‑side reflection can never see client‑side sinks (`el.innerHTML = urlParam`).
The `DOM SURFACE` phase fetches up to `-crawl-pages` pages plus same‑host scripts and
flags URL sources (`location.search`, `location.hash`, `location.toString`,
`document.URL`, `document.documentURI`, `document.baseURI`, `document.referrer`,
`URLSearchParams`, `window.name`, …) that plausibly flow into HTML/JS sinks
(`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`,
`new Function`, string `setTimeout`, `srcdoc`, jQuery `.html/.append/.before…`,
`setAttribute('on…')`, `location.assign`, `window.open`, `dangerouslySetInnerHTML`,
`v-html`, `[innerHTML]`, `bypassSecurityTrust*`, …).

- Findings are **Medium “potential”** and include a manual repro URL (and a
  `dalfox --deep-domxss` suggestion). No payload is sent in this phase.
- **DOM mining** also covers inline event‑handler attributes that wire a source to a
  sink (`onerror="document.body.innerHTML=location.hash"`), never visible to the
  server.
- **postMessage**: a `message` listener that reaches an HTML/JS sink within 2 KB
  without an apparent `event.origin` check is reported as a Medium potential
  cross-origin DOM‑XSS finding, with a cross-window repro.
- `-domxss-deep` extends mining to minified application bundles (stricter 600‑byte
  proximity + mandatory parameter extraction keeps vendor noise out) and raises the
  script budget with `-domxss-scripts`.
- To cut noise: vendor bundles are skipped, fixed navigation (`location.href = '/x'`)
  is not a source, and a proximity/variable‑flow check replaces plain co‑occurrence.
  It is still static analysis — confirm execution in a browser.
- Disable with `-domxss=false`.

#### JS surface: bundles, source maps, endpoints (v0.10+)

The `JS SURFACE` phase (`-js`, default true with `-authorized`) enumerates same‑host
`<script src>` bundles from the root and seed pages, then for each bundle:

- detects a source map from `//# sourceMappingURL=…`, the `SourceMap` response header,
  or the `.js.map` convention;
- downloads it within a per‑map cap (`-js-max-mb`, default 32) and a bounded budget
  (`-js-maps`, default 5);
- parses the v3 map and writes first‑party `sourcesContent` into
  `<out>/js-src/<bundle>/` (`-js-extract`, default true);
- maps API paths (`/api/…`, `/graphql`, `/v1/…`), client `path:"…"` routes,
  `features["…"]` flags and parameter names (`?x=`, `.get('x')`, `params:{…}`);
- hands its endpoints and parameters to the later passes, bounded and same-host:
  template segments (`{id}`, `${id}`, `:id`) become `1` and join the ACTIVE CHECKS
  probe list; the same URLs join the reflection harvest; JS parameter names extend
  the discovery wordlist when discovery is already enabled;
- scans for narrow credential candidates (AWS access key, private key, GitHub/Slack/
  Stripe tokens, Google API key, SAS `sig=`, Bot Framework Direct Line secret) and
  records them **redacted** in `jssurface.json`.

Findings: **Low `Public source map exposes application source (CWE-538)`**, and — only
when a strong pattern matches — **Medium `Hardcoded credential candidate (CWE-798)`**.
Candidates are never validated or replayed; third‑party scripts and out‑of‑scope maps
are skipped. Like the DOM pass, this is static: the JavaScript is never executed.

Full method: [`docs/METHODOLOGY-SURFACE-REFLECTION.md`](docs/METHODOLOGY-SURFACE-REFLECTION.md).
Capability inventory and phase-alignment audit:
[`docs/CAPABILITIES-AND-PHASES.md`](docs/CAPABILITIES-AND-PHASES.md).

### Bug-bounty identification headers

Most programs require a researcher/automation header on **every** request. Use
`-header` (repeatable); ARAH applies it to its own checks and forwards it to nuclei:

```bash
./arah -u https://target.example --authorized \
  -header 'X-Bug-Bounty: your-handle' \
  -header 'User-Agent: Intigriti-yourhandle- Mozilla/5.0 (Windows NT 10.0; Win64; x64) ...' \
  -rate 2
```

- Header names vary by program — `X-Bug-Bounty`, `X-HackerOne-Research`,
  `X-Bugcrowd`, or a program-specific name. Check the brief; don't guess.
- `-header 'User-Agent: …'` becomes the effective UA (banner, tests, nuclei).
- Newlines are rejected (`-header` validation and the nuclei forwarder), so a header
  cannot inject extra lines.

Full guide (platform headers, propagation matrix, UA precedence, secrets, program
checklist): [`docs/HEADERS-AND-IDENTIFICATION.md`](docs/HEADERS-AND-IDENTIFICATION.md).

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

## What it does today (v0.5)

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
  - **surface reflection** (v0.5+): open redirect (CWE-601) and reflected XSS (CWE-79) via
    URL import (gau), parameter discovery, inert canary, context classification and proof string
  - **surface map + payload ladder** (v0.7): `surface.json` hand-off + opt-in
    `-payloads basic|advanced` control testing on confirmed contexts
  - **DOM-XSS static pass** (v0.8): URL source → HTML sink analysis in inline and
    same-host scripts, for XSS that never appears in the server response
- **Hybrid nuclei**: tech → nuclei `-tags`, non-intrusive excluding `dos,fuzz,intrusive,brute-force,default-login`, JSONL normalised into findings.
- **Guardrails**: single-host scope lock (redirects off-host are not followed), global rate limiter,
  GET-only, every result reproducible.
- **WAF-aware**: fingerprints Cloudflare, Akamai, Imperva, Sucuri, AWS WAF, Azure Front Door,
  DataDome, F5, Barracuda, FortiWeb (headers/cookies); challenge/block pages are never validated
  as findings — ARAH backs off, honours `Retry-After`, and flags results as possibly masked.

---

### v0.13.0 (bug-bounty reporting + unknowns journal)

- **Finding enrichment**: `report.Enrich` adds CWE, indicative CVSS, status
  (confirmed/potential/candidate/informational/template-reported), impact,
  remediation, expected result, technique and references. Nuclei templates keep
  their own CWE/CVSS/references.
- **Full report**: run configuration (mode, rate, UA, headers by name, phases,
  requests), scope & methodology, executive summary, findings overview table, and
  per-finding steps/evidence/impact/remediation/references.
- **Tech-matched techniques**: detected stack → technique table and manual
  follow-ups (WordPress, Spring Boot, Laravel, IIS/ASP.NET, Tomcat, Jenkins,
  Angular, SPA frameworks, jQuery, web servers, Python frameworks, PHP, CMS, WAF).
- **Submissions**: `<out>/submissions/NN-<sev>-<id>.md` per finding (default low+)
  + README index; `-submissions-min`, `-program`, `-submissions=false`.
- **Unknowns journal** (`internal/journal`): deduped `journal.json` + grouped
  `journal.md` for unmatched tech, unclassified findings and unusual headers, with
  suggestions; `-journal <path>` / `off`, `-journal-max`.
- SARIF rules/results now carry `cwe`, `status` and `cvss` properties.
- Tests: enrichment classes/tech context, technique matrix, report sections,
  submissions filtering, journal dedupe/save/load/cap.

### v0.12.1 (grouped help)

- `arah -h` now prints named sections instead of one alphabetical flag dump:
  **Target & modes**, **Recon & path checks**, **Reflection & XSS**, **DOM surface**,
  **JS surface**, **Nuclei**, **Identity/transport/stealth**, **Output & CI**,
  **Maintenance**, then examples and doc links. Unlisted (new) flags fall back to
  “Other”, so nothing can disappear from `-h`. Custom `flag.Usage` + `printFlag`
  keep the type/default rendering consistent with the standard library.

### v0.12.0 (XSS depth: CSP analysis, URL attributes, postMessage)

- **CSP analysis** (`internal/csp`, passive): distinguishes a real mitigation
  (nonce/hash, `strict-dynamic`, host allowlist) from a bypassable policy
  (`unsafe-inline` without nonce, `unsafe-eval`, wildcard/bare-scheme/`data:`),
  plus hardening gaps (`object-src`, `base-uri`). Informational finding; XSS
  severity now follows the policy quality instead of mere header presence.
- **URL-attribute context**: reflections inside `href/src/action/formaction/data/
  xlink:href` are classified separately; the opt-in ladder adds `javascript:`,
  `data:text/html`, tab/newline/entity-encoded scheme payloads.
- **Extra HTML5 payloads** in the advanced ladder: `input autofocus onfocus`,
  `video/source onerror`, `marquee onstart`, `svg animate onbegin`.
- **postMessage origin check** (`internal/domxss`): message listener + sink without
  `event.origin` validation → Medium potential cross-origin DOM-XSS.
- Tests: CSP policy matrix, URL-attribute classification/ladder, postMessage cases.

### v0.11.0 (compact release: soft-404, JS handoff, CI output)

- **Soft-404 baseline** (`-soft404`, default on): one random-path GET per run; a
  probe that matches the catch-all (same status + identical normalized body, or a
  near-identical length with the same content-type class for 200s) is never
  validated. Counters land in the report note.
- **JS handoff**: `JS SURFACE` now runs before the probe/reflection passes. Templated
  endpoints (`{id}`, `${id}`, `:id` → `1`) join the ACTIVE CHECKS probe list and the
  reflection harvest; parameter names (`?x=`, `.get('x')`, `params:{…}`) extend
  discovery when it is enabled. `Params` is exported in `jssurface.json`/`report.md`.
- **CI output**: `-min-severity` trims the report/SARIF, `-fail-on` exits 2 when a
  finding at/above the threshold exists, `-sarif` writes SARIF 2.1.0
  (`report.sarif`) with one rule per finding ID and error/warning/note levels.
- Tests: soft-404 matching + wildcard httptest, JS param extraction and probe-path
  normalization, SARIF envelope/rules/levels.

### v0.10.0 (JS surface + source maps)

- **`internal/jsmap`**: new `JS SURFACE` phase. Same-host bundles → source-map
  detection (`sourceMappingURL`, `SourceMap` header, `.js.map`) → v3 map parsing →
  first-party `sourcesContent` extraction (`<out>/js-src/`), API/route/feature-flag
  mapping, and redacted credential candidates (`jssurface.json`).
- **Findings**: Low *Public source map exposes application source (CWE-538)* and,
  only for strong patterns, Medium *Hardcoded credential candidate (CWE-798)*.
- **Guardrails**: `-js-scripts`, `-js-maps`, `-js-max-mb`, `-js-extract`; GET-only,
  scope-locked, no JavaScript execution, no credential replay; third-party and
  out-of-scope maps skipped.
- **`httpx`**: `DoLimit`/`GetLimit` with a per-request body cap and `Truncated` flag
  (keeps default 5 MiB for normal requests).
- Tests: map detection/parsing, extraction path safety, secret redaction, end-to-end
  httptest run.

### v0.9.0 (GF patterns + DOM mining + bypass ladder)

- **`internal/gf`**: embedded GF‑style rule set (`xss`, `redirect`, `ssrf`, `ssti`,
  `sqli`, `lfi`, `rce`, `debug_logic`, `upload_fields`, `idor`, `interestingparams`,
  `php_source`, `graphql`). Every surface endpoint is tagged (`surface.json`); `-gf`
  restricts probing to matching endpoints; `-gf list` prints the catalogue.
- **Deep DOM mining**: expanded source/sink sets, inline event‑handler mining,
  `document.documentURI/baseURI`, `location.toString`, framework sinks, and
  `-domxss-deep` (minified bundles, stricter proximity, `-domxss-scripts` budget).
- **Lab‑derived ladder**: comment/RCDATA inert breakout (no JS) in the default pass;
  advanced payload families for case, entity, double‑URL‑encode, space/parenthesis
  bypass, `<body onscroll>`, and JS template‑literal breakouts; decode‑aware survival
  matching; filter fingerprinting (`html-encoded`, `url-encoded`, `uppercase
  transform`, `'>' stripped`) in `surface.json`.
- Ladder can now confirm a filtered context when a bypass payload provably reaches the
  body in executable form; escaping‑only filters stay negative.
- Tests: GF classification/filtering, comment breakout, entity decode, double URL
  decode, deep minified mining, inline‑handler mining.

### v0.8.6 (update decision)

- `-update` now distinguishes newer/same/older registry versions: it replaces only
  when newer (or unparsable), says “already up to date” on equal, and never
  downgrades.
- README notes Go module proxy lag; retry later instead of forcing.
- Tests for the update decision.

### v0.8.5 (self-update polish)

- Clean `new: vX.Y.Z` line in `-update` output.
- README bootstrap note: builds before v0.8.4 must update once via `go install`/clone;
  `arah -update` covers every release after that.

### v0.8.4 (self-update)

- **`arah -update`**: builds `github.com/nullchalant/arah@latest` with the local Go
  toolchain, sanity-checks the new binary (`-version`), backs up the current binary
  (`.bak-<timestamp>`), and atomically replaces it.
- Clear failure for read-only/system-wide installs; clone and `go install` workflows
  remain documented as fallbacks.
- Tests for the env override, file-copy, and output-tail helpers.

### v0.8.3 (update path)

- **`arah -version`** prints the version, expansion and canonical repo.
- **Documented update commands** per install method (clone + `install.sh`,
  `make update`, `go install …@latest`), plus the PATH/`hash -r` caveat.
- **`make update [BIN_DIR=…]`** pulls the clone and reruns the installer.

### v0.8.2 (installer)

- **Go minimum derived from `go.mod`** (currently 1.26) — the installer can no longer
  pass its check and then fail the build on an older toolchain.
- **New optional installs**: `--with-gau` (historical URLs for `-gau`) and
  `--with-dalfox` (headless DOM‑XSS verification suggestion); both respect `--update`.
- Installer summary and “next” hints include the reflection/DOM and `-xss` modes.
- README requirements now match `go.mod`.

### v0.8.1 (header forwarding)

- **`-header` now reaches nuclei**: custom headers (e.g.
  `X-Bug-Bounty: handle`, `X-HackerOne-Research: handle`) are forwarded as nuclei
  `-H` arguments, not just applied to ARAH's own requests.
- `-header 'User-Agent: …'` becomes the effective UA for the banner, checks and nuclei.
- Newlines rejected in `-header` values; duplicates (UA/Cookie) are not forwarded twice.
- Tests for header propagation (`httpx`) and nuclei argument building.

### v0.8.0 (static DOM-XSS)

- **New `internal/domxss` pass** (`DOM SURFACE`, on with `-authorized`): analyses
  inline scripts and same-host JS for URL sources flowing into HTML/JS sinks — the class
  of XSS that never appears in the server response.
- **Noise controls**: vendor/minified bundles skipped, `location.href = …` not a source,
  proximity/variable-flow check instead of raw co-occurrence, stable per-script findings.
- Findings are Medium “potential” with a browser repro URL; no payload is sent.
- `-domxss=false` disables the phase.

### v0.7.0 (seed + surface map + payload ladder)

- **Full‑URL seeds**: `-u https://host/blog?q=` preserves the path/query as a seed
  endpoint (scope still pinned to the host).
- **`surface.json`**: machine‑readable map of every tested parameter (`context`,
  `encoding`, status, CSP, proof, finding ID) for a separate control‑testing stage;
  also summarised in `report.md`.
- **Opt‑in payload ladder**: `-payloads off|basic|advanced`, `-payload-file`,
  `-max-payloads`. Runs only on inert‑proof‑confirmed contexts; server‑side reflection
  is confirmed, browser execution is not. Default stays `off`.

### v0.6.0 (surface discovery)

- **GAU-style URL sources**: `-urls` imports history from gau/waybackurls/katana
  (`-` reads stdin, repeatable); `-gau` runs the local binary if installed.
- **Parameter discovery**: common reflection names are appended to every discovered
  path (word-outer/path-inner, budget-aware) — unlinked endpoints like `/blog?q=`
  are now covered.
- **`-xss` mode**: discovery on + XSS-only probes; `-param-words` extends the name list,
  `-crawl-pages` tunes the crawl depth.
- Root page is included as a discovery target (`/?s=…`-style search).

### v0.5.0 (surface reflection)

- **New `internal/reflect` pass** (with `-authorized`): harvests parameterized endpoints from
  links, GET forms, robots/sitemap and a bounded crawl, then runs the reflection pipeline.
- **Open redirect (CWE-601)**: canary URL on redirect‑shaped parameters, absolute and
  protocol‑relative variants; confirms `Location` or client‑side redirect sinks.
- **Reflected XSS (CWE-79)**: context classification + an inert `<b>` proof string; no
  executing payload is sent. CSP downgrades severity, encoded reflections are dropped.
- **Safety**: state‑changing parameters skipped; per‑run canary; WAF‑aware.
- New flags `-surface` (default `true`) and `-max-params` (default `40`).
- Methodology: [`docs/METHODOLOGY-SURFACE-REFLECTION.md`](docs/METHODOLOGY-SURFACE-REFLECTION.md).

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
