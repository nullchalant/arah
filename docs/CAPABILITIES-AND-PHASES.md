# ARAH Capabilities & Phase Alignment — v0.13.0

This is the map of **what each phase does**, **what it is allowed to do**, and
**where the boundaries are**. Use it before adding a feature: a phase that answers
two unrelated questions is how a small scanner turns into a noisy one.

---

## 1. Purpose and non-goals

**Purpose:** assess **one host** with a GET-first, scope-locked pipeline that
fingerprints, discovers, detects, proves (server-side), and reports — every finding
with a copy-paste reproduction.

**Non-goals (by design):**

- fleet/multi-host scanning, subdomain enumeration, port scanning;
- authenticated POST/PUT/DELETE workflows (a cookie/header can be supplied, methods stay GET);
- exploitation, C2, persistence, WAF bypass;
- browser execution proof (DOM findings are static leads, not confirmed alerts);
- executing downloaded JavaScript (the JS surface pass reads text only);
- validating or replaying credentials found in client code;
- DoS / rate abuse.

---

## 2. Pipeline

```
RECON → FINGERPRINT → [JS SURFACE] → [ACTIVE CHECKS] → [SURFACE REFLECTION] → [DOM SURFACE] → [NUCLEI] → REPORT
          always        -authorized    -authorized      -authorized            -authorized     optional   always
                                      (-js)            (-surface|-xss)        (-domxss)
```

| Gate | Condition | Default |
|---|---|---|
| JS SURFACE | `-authorized` AND `-js` | `-js=true` |
| ACTIVE CHECKS | `-authorized` | off |
| SURFACE REFLECTION | `-authorized` AND (`-surface` OR `-xss`) | `-surface=true` |
| DOM SURFACE | `-authorized` AND `-domxss` | `-domxss=true` |
| NUCLEI | `-nuclei` AND binary on PATH | on |
| REPORT | always | on |

Phase count in the live UI is computed from the same conditions, so the progress
header always matches the phases that actually run.

---

## 3. Capability inventory

### RECON (`internal/recon`, always)
- Root GET: status, title, server headers, body.
- Same-host route extraction from links (`href`/`src`).
- `robots.txt` (`Allow`/`Disallow`), `sitemap.xml` (`<loc>`).
- TLS certificate summary (subject/issuer/validity/SANs).
- WAF challenge/block detection on the root response.

### FINGERPRINT (`internal/recon`, always)
- Tech signature DB (servers, CDN/WAF, languages, JS, CMS/frameworks).
- CDN/WAF names surfaced for report notes and rate caution.

### ACTIVE CHECKS (`internal/checks`, `-authorized`)
- Header audit (HSTS/CSP/XCTO/XFO/Referrer-Policy/Permissions-Policy).
- **CSP policy review** (`internal/csp`, passive): flags unsafe-inline without a
  nonce, unsafe-eval, wildcard/bare-scheme/data: sources, missing object-src/base-uri.
  Informational; XSS severity follows the policy quality.
- Uncommon/leaky headers (`logged-in-user`, `x-debug-*`, `x-envoy-*`, …).
- Session-cookie flags (Secure/HttpOnly/SameSite).
- CORS reflection/wildcard checks (one `Origin` request).
- `OPTIONS` method advertisement (the only non-GET request in ARAH's own engine).
- Path probes: built-in generic + per-tech + robots/sitemap + `-wordlist`, capped by `-max-probes`.
- **Soft-404 baseline**: one random-path GET; a probe with the same status and an
  identical normalized body (or, for 200s, a near-identical length with the same
  content-type class) is a catch-all response and is never validated (`-soft404`, default on).
- Content validators (`.env`, `.git/config|HEAD`, manifests, `.htpasswd`, `.npmrc`,
  `.idea`, `.hg`, backups, `phpinfo`, `server-status`, Swagger/OpenAPI, Actuator,
  `web.config`, `appsettings.json`, `trace.axd`, Dockerfiles, Telescope, Tomcat,
  directory listing, WordPress users, `security.txt`).
- WAF-masked responses are never validated; the client backs off.

### SURFACE REFLECTION (`internal/reflect`, `-authorized` + `-surface`/`-xss`)
1. **Harvest** — `-u` seed → `-urls`/`-gau` history → root links/GET forms →
   robots/sitemap → bounded crawl (`-crawl-pages`).
2. **Discover** — `DefaultParamWords` × discovered paths (word-outer), `-param-words`;
   root page included; state-changing names skipped.
3. **Canary** — one inert per-run token per parameter; redirect-shaped params get
   `https://arah.invalid/<token>` (absolute + protocol-relative).
4. **Classify** — `Location`/meta-refresh/JS sink, or HTML text/attribute/URL-attribute
   (`href/src/action/…`)/unquoted/script/style/rcdata/comment; encoding raw vs encoded.
5. **Prove** — one inert `"'><b id=…>` string; no executing payload.
6. **Control testing (opt-in)** — `-payloads basic|advanced` / `-payload-file`,
   context-matched ladder, `-max-payloads`, only on confirmed contexts. URL
   attributes get `javascript:`/`data:`/encoded-scheme payloads; the advanced text
   ladder includes auto-firing HTML5 vectors.
7. **Map** — one `surface.json` entry per tested parameter.

### DOM SURFACE (`internal/domxss`, `-authorized` + `-domxss`)
- Inline scripts from root/seed/crawled pages + same-host external scripts; with
  `-domxss-deep`, minified bundles (≤ `-domxss-scripts`) and inline `on*=` handlers.
- URL sources: `location.search/hash/href/toString`, `document.URL/documentURI/
  baseURI/referrer/location`, `URLSearchParams`, `window.name/window.location`,
  message listeners.
- Sinks: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`,
  `new Function`, string `setTimeout`, `srcdoc`, jQuery inserters,
  `setAttribute('on…|srcdoc|href|src')`, `location.assign/replace`, `window.open`,
  `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`, `bypassSecurityTrust*`.
- Flow gate (variable on sink line or ≤3 KB; 600 bytes in minified bundles with a
  required parameter extraction), vendor filtering, fixed navigation stripped.
- **postMessage**: a message listener reaching a sink within 2 KB without an
  `event.origin` check → Medium potential cross-origin DOM-XSS finding.
- Output: Medium “potential” finding + browser repro URL. **No payload sent.**

### JS SURFACE (`internal/jsmap`, `-authorized` + `-js`)
- Same-host `<script src>` bundles from the root and seed pages (≤ `-js-scripts`).
- Source-map detection: `//# sourceMappingURL=…` comment, `SourceMap` header, or the
  `.js.map` convention.
- Map download within `-js-max-mb` and ≤ `-js-maps`; v3 parsing; first-party
  `sourcesContent` extraction into `<out>/js-src/<bundle>/` (`-js-extract`).
- Mapping: API paths (`/api`, `/graphql`, `/v1`, `/rest`, `/internal`), client
  `path:"…"` routes, `features["…"]`/`flags["…"]` names, parameter names
  (`?x=`, `.get('x')`, `params:{…}`).
- Handoff: templated endpoints (`{id}`, `${id}`, `:id` → `1`) join the ACTIVE CHECKS
  probe list and the reflection harvest; JS parameter names extend the discovery
  wordlist when discovery is enabled. Bounded, same-host, GET-only.
- Credential candidates (narrow patterns: AWS access key, private key, GitHub/Slack/
  Stripe tokens, Google API key, SAS `sig=`, Bot Framework Direct Line secret),
  stored **redacted** in `jssurface.json`.
- Output: Low *Public source map exposes application source (CWE-538)*; Medium
  *Hardcoded credential candidate (CWE-798)* only for strong patterns.
- **No JavaScript execution, no credential validation or replay**; third-party scripts
  and out-of-scope maps are skipped.

### GF SHAPING (`internal/gf`, always)
- Every harvested endpoint is matched against GF-style rules (`xss`, `redirect`,
  `ssrf`, `ssti`, `sqli`, `lfi`, `rce`, `debug_logic`, `upload_fields`, `idor`,
  `interestingparams`, `php_source`, `graphql`).
- Tags are written to `surface.json`; `-gf` restricts probing to matching endpoints.
- Passive: matching adds no requests.

### NUCLEI (optional hybrid)
- Real nuclei engine, tech→`-tags`, severity filter, non-intrusive tag exclusions.
- Findings normalised into ARAH's model with `Source: nuclei`.

### REPORT (`internal/report`, always)
- `report.md`, `report.json`, `evidence/<id>.txt`.
- **Enrichment** (`Enrich`): CWE, indicative CVSS, status, impact, remediation,
  expected result, technique and references per finding; tech-specific text is
  appended only where it applies.
- **Assessment document**: run configuration (mode, rate, UA, header names, phases,
  requests), scope/methodology, executive summary, findings overview table, and
  per-finding steps/evidence/impact/remediation/references.
- **Tech-matched techniques**: detected stack → technique table + manual follow-ups.
- **Submissions**: `submissions/NN-<sev>-<id>.md` per finding (default low+) plus an
  index; `-submissions`, `-submissions-min`, `-program`.
- `surface.json` when the reflection map is non-empty; `jssurface.json` and `js-src/`
  when the JS pass runs.
- `report.sarif` (2.1.0) with `-sarif`; rules/results carry cwe/status/cvss.
  `-min-severity` filters the report/SARIF; `-fail-on` sets exit code 2 without
  aborting the report.

### JOURNAL (`internal/journal`, end of run)
- Persists unfamiliar observations to `<out>/journal.json` + grouped `journal.md`
  (deduped with first/last seen and counts, bounded by `-journal-max`).
- Sources: unmatched `Server`/`X-Powered-By`/cookie signals, unclassified findings
  (`Technique: Manual review`), unusual debug/backend headers.
- Each entry carries a suggestion (add a tech signature, report class, header rule).
  **Human review only** — ARAH never edits its own signature/wordlist databases.
- `-journal <path>` (default `<out>/journal.json`) or `off`.
- Severity-sorted findings; dedupe is URL+title (keeps the more severe).

---

## 4. Phase alignment matrix

| Phase | Input | Output | Changes target? | Sends exploit payload? | Confirmation |
|---|---|---|---|---|---|
| RECON | base URL, client | headers/body/routes/robots/sitemap/TLS | no | no | observed |
| FINGERPRINT | root response | tech + WAF list | no | no | signature |
| JS SURFACE | root/seed HTML, bundles | source-map/secret findings, `jssurface.json`, extracted sources | no (GET only) | no | static parse |
| ACTIVE CHECKS | recon data, JS paths, `-wordlist` | exposure/misconfig findings | no (GET + OPTIONS) | no | content validator |
| SURFACE REFLECTION | seed, URLs, JS URLs, routes, forms | redirect/XSS findings, map | no (GET only) | **opt-in only** | canary + inert proof |
| DOM SURFACE | root/seed/routes, JS | potential DOM-XSS findings | no (GET only) | no | static flow |
| NUCLEI | target, tech | template findings | template-dependent | template-dependent | template matcher |
| REPORT | findings, map | artifacts | no | no | — |

---

## 5. Shared invariants

- **Scope lock:** every request must match the `-u` host; off-host redirects are not
  followed (`ErrUseLastResponse`).
- **Global rate limit:** one limiter for all ARAH modules; `-rate` is the ceiling.
- **WAF-aware:** challenge/block/429/503 responses are discarded, never validated,
  and trigger polite backoff (`Retry-After` respected).
- **One UA per run** (`-ua` > `-ua-file` > `-ua-random` > default; `-header User-Agent`
  overrides and becomes the effective UA), optional proxy.
- **Custom headers everywhere:** `-header` values are applied to every ARAH request
  **and** forwarded to nuclei (`-H`) — required for bug-bounty identification headers
  (`X-Bug-Bounty`, `X-HackerOne-Research`, program-specific names). Newlines rejected.
  Details: [`HEADERS-AND-IDENTIFICATION.md`](HEADERS-AND-IDENTIFICATION.md).
- **Every finding has a Repro**; `Source` is `arah` or `nuclei`.
- **Default is detection-only.** The only phase that sends attacking payloads is the
  payload ladder, and it is `off` unless explicitly enabled.
- **UI discipline:** modules never print to stdout directly; they use `ui.*`.

---

## 6. Audit — aligned vs. tensions (v0.13.0)

**Aligned:**

- Phase gates and the UI phase count are derived from the same booleans.
- Each phase answers one question: *what is it*, *what stack*, *what is exposed*,
  *where does input land*, *does client JS sink input*, *what external templates say*.
- Server-side proof and client-side analysis are separate findings with different
  titles; they do not overwrite each other.
- The payload ladder is proof-gated, capped, opt-in, and `-authorized`-only.
- All traffic goes through the same scope/rate/WAF client.

**Tensions / gaps:**

1. **DOM page coverage does not consume reflection-discovered pages.**
   `domxss` uses recon routes + the seed; `reflect` may crawl paths/parameters that
   recon never saw. *Recommendation:* export the crawled page URLs in
   `reflect.Stats` and feed them to `domxss` (small, low-risk change).
2. **Duplicate crawl fetches.** Both `reflect` and `domxss` fetch up to
   `-crawl-pages` pages. Budget can reach ~2× the crawl. *Recommendation:* shared
   page cache module later; document the current cost.
3. **“GET-only” wording.** ACTIVE CHECKS sends one `OPTIONS`. The accurate phrasing
   is “GET-first (+ a single OPTIONS probe)”. *Recommendation:* adjust README tagline.
4. **Nuclei is outside ARAH's method guarantee.** Its templates may use non-GET
   requests. Already documented; keep the non-intrusive tags/severity filters.
5. **Payload ladder can send `alert()` payloads.** They are inert server-side but
   executing in a browser; keep default `off` and authorized-only.
6. **`surface.json` covers server-side reflection only.** DOM findings live in
   `report.json`. *Recommendation:* either keep (intentional separation) or add a
   future `dom_surface.json` with `context: dom`.
7. **Same page, two findings.** A page with both a reflected and a DOM sink yields
   two differently-titled findings. Intentional: different root causes.

**Verdict:** the phases are aligned and the tool's purpose is intact — detection by
default, mapping artifacts additive, exploitation explicitly opt-in. The only gap
worth fixing next is #1 (DOM should see reflection-discovered pages); #2–#4 are
documentation/optimization, #5–#7 are deliberate boundaries.

---

## 7. Run modes

```bash
# passive
arah -u https://target

# authorized default: checks + reflection + DOM (no payloads)
arah -u https://target --authorized

# minimal: path checks only
arah -u https://target --authorized -surface=false -domxss=false

# XSS focus: discovery + server-side proof + DOM analysis
arah -u 'https://target/blog?q=' --authorized -xss

# mapping artifact for a separate control-testing stage
arah -u https://target --authorized -xss -o out/
# → out/surface.json

# opt-in control testing on confirmed server-side contexts
arah -u 'https://target/blog?q=' --authorized -xss -payloads basic

# no external engine
arah -u https://target --authorized -nuclei=false

# JS surface: bundles, public source maps, endpoints/flags (writes jssurface.json + js-src/)
arah -u https://target --authorized -js

# JS surface with a tight budget (no source extraction)
arah -u https://target --authorized -js -js-scripts 10 -js-maps 2 -js-extract=false

# CI: report from medium up, fail on high, machine-readable SARIF
arah -u https://target --authorized -min-severity medium -fail-on high -sarif
# → report.md / report.json / report.sarif; exit 2 when a high+ finding exists

# Bug-bounty report: enriched findings + per-finding drafts + unknowns journal
arah -u https://target --authorized -program 'Example VDP' -o out/
# → out/report.md, out/submissions/, out/journal.md
```

---

## 8. Request budget (defaults)

| Phase | Requests |
|---|---|
| RECON | 3 (root, robots, sitemap) |
| ACTIVE CHECKS | 4 generic + 1 soft-404 baseline + ≤ `-max-probes` (120) |
| SURFACE REFLECTION | ≤ `-crawl-pages` (5) + endpoints × (1–4) + ladder ≤ `-max-payloads` |
| DOM SURFACE | seed (≤1) + ≤ `-crawl-pages` (5) + ≤ 10 scripts |
| JS SURFACE | seed (≤1) + ≤ `-js-scripts` (20) bundles + ≤ `-js-maps` (5) maps |
| NUCLEI | external engine |

All requests share the global rate limiter; WAF responses widen the gap.

---

## 9. Change-control checklist for a new phase

1. It must answer **one** new question that no existing phase answers.
2. Gate it behind `-authorized` if it sends anything beyond the reconnaissance GETs.
3. Use the shared `httpx.Client` (scope, rate, WAF) — no side channels.
4. Return `[]model.Finding` + a `Stats` struct; every finding needs a `Repro`.
5. Give it a distinct `Category` and `ID` prefix.
6. If it can send payloads, make it opt-in, cap it, and gate it on a confirmed context.
7. Add negative tests (encoded/filtered/WAF/vendor) as carefully as positive ones.
8. Update: `STATE.md` symbol map, this file, README flags, and the methodology doc.
