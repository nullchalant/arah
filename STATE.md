# ARAH — Developer STATE & Function Map

**Adaptive Recon & Assessment Harness** · created by **nullchalant**
One host, full surface: fingerprint → JS/source-map mapping → detection checks → reflection/DOM → replayable findings.
Version: **v0.13.0** · Last updated: **2026-12-02**

> Purpose of this file: a living **map** of the codebase so we can debug fast and know
> exactly *where* to add a function. **Update this file whenever you add/move a function.**
> Path root: `/mnt/e/tools/arah/`.

---

## 0. TL;DR status

- Pure Go stdlib (no deps). Single binary. `go build` → `arah`.
- Canonical module path `github.com/nullchalant/arah`; every `.go` file carries a
  copyright + `SPDX-License-Identifier: MIT` header; banner/report include author + repo URL.
- Pipeline: `main → httpx → recon → tech → jsmap → checks → reflect → domxss → nuclei(optional) → report`, with a live
  `internal/ui` renderer fed by every stage (phases, bar, streamed hits).
- Guardrails: scope‑locked single host, global rate limit, GET‑only, retries, optional proxy, UA randomizer.
- WAF-aware (v0.4): vendor fingerprint + challenge/block detection, polite auto-backoff (`Retry-After`),
  masked responses never validated. **No bypass traffic — detection only.**
- Reflection pass (v0.5/0.6, `internal/reflect`): harvest params (links, GET forms,
  robots/sitemap, `-urls`/`-gau` history, bounded crawl) + **parameter discovery** on every
  path → inert per-run canary → context classification → proof-gated **open redirect
  (CWE-601)** and **reflected XSS (CWE-79)**. `-xss` = XSS-only + discovery. Never sends an
  executing payload; state-changing params skipped. Method:
  `docs/METHODOLOGY-SURFACE-REFLECTION.md`.
- Seed + map + control testing (v0.7): a path/query in `-u` becomes a seed endpoint;
  every tested parameter is exported to `surface.json`; `-payloads basic|advanced`
  runs a context ladder **only** on inert-proof-confirmed contexts (server-side
  reflection confirmed, browser execution not verified).
- DOM surface (v0.8, `internal/domxss`): static source→sink analysis of inline and
  same-host JS for client-side XSS that never appears in the server response.
  Potential findings (Medium) with a browser repro; vendor/minified scripts skipped,
  proximity/variable-flow gate. `-domxss` (default true with `-authorized`).
- GF shaping (v0.9, `internal/gf`): every endpoint is matched against a curated
  GF-pattern subset (`xss`, `redirect`, `ssrf`, `ssti`, `sqli`, `lfi`, `rce`,
  `debug_logic`, `upload_fields`, `idor`, `interestingparams`, `php_source`,
  `graphql`). Tags land in `surface.json`; `-gf` restricts probing to matches.
- DOM mining + bypass ladder (v0.9): expanded sources/sinks, inline-handler mining,
  `-domxss-deep` (minified bundles, `-domxss-scripts`); inert comment/RCDATA
  breakout; advanced entity / double-URL-encode / case / space-paren payload
  families; decode-aware survival matching; filter fingerprint in the surface map.
- JS surface (v0.10, `internal/jsmap`): same-host bundles → public source maps →
  first-party `sourcesContent` extracted to `<out>/js-src/`, API/route/feature-flag
  mapping, redacted credential candidates (`jssurface.json`). Low source-map
  disclosure (CWE-538) + Medium strong-secret candidate (CWE-798); GET-only, no JS
  execution, no credential replay. `-js` (default true with `-authorized`).
  Runs before ACTIVE CHECKS/reflection: templated endpoints (→ `1`) join the probe
  list and harvest URLs; JS parameter names extend discovery when enabled.
- Bug-bounty reporting (v0.13, `internal/report`): `Enrich` adds CWE/CVSS/status/
  impact/remediation/expected/technique/refs; full report (run config, scope,
  exec summary, overview, per-finding sections); tech-matched technique matrix;
  `submissions/` drafts; SARIF cwe/status/cvss. Unknowns journal
  (`internal/journal`): unmatched tech, unclassified findings, unusual headers →
  `journal.json`/`journal.md` with suggestions (human review only).
- XSS depth (v0.12): CSP policy analysis (`internal/csp`; weak vs mitigating),
  URL-attribute context + `javascript:`/`data:` ladder, extra HTML5 payloads, and
  postMessage origin-check findings (`internal/domxss`).
- Compact release (v0.11): soft-404 baseline (`-soft404`), JS→checks/reflection
  handoff, and CI output (`-min-severity`, `-fail-on`, `-sarif` → `report.sarif`).
- Self-update (v0.8.4): `arah -update` builds `@latest` with the local Go toolchain,
  sanity-checks the new binary, backs up the current one and atomically replaces it.
  `-version` prints the build; no auto-update.
- Verified: passive (example.com) + active vs local throwaway server (env HIGH / .git/config MED / composer LOW / headers INFO).
  Live UI verified under a PTY (spinner, gradient bar, ETA, streamed hits, marquee during nuclei);
  `-json` stdout verified valid; `go test ./...` green (nuclei parser, UI truncation, WAF detector,
  robots paths, cookie/header signals, throttle backoff, dedupe, UA validation).

---

## 1. File → responsibility

| File | Responsibility | Change here when… |
|------|----------------|-------------------|
| `main.go` | CLI flags, orchestration, summary/JSON output | adding a flag, wiring new modules |
| `install.sh` | One-command setup: Go check (min from `go.mod`)/bootstrap, nuclei + templates, optional httpx/gau/dalfox, build, `--bin-dir` | installer flags / dependency list |
| `docs/index.html` | Self-contained GitHub Pages landing page (+`.nojekyll`) | site content / version badge |
| `docs/METHODOLOGY-SURFACE-REFLECTION.md` | The reflection/control-testing methodology (SRM) | method changes |
| `docs/CAPABILITIES-AND-PHASES.md` | Capability inventory + phase-alignment audit + change-control checklist | new phase/flag, boundary review |
| `docs/CHEATSHEET.md` | One-page command map (goal → command, JS, XSS, DOM, CI, labs, troubleshooting) | new flag/mode or workflow change |
| `docs/HEADERS-AND-IDENTIFICATION.md` | Bug-bounty headers: `-header`, propagation (checks + nuclei), platform names, UA precedence, secrets, checklist | header/UA behaviour, engagement setup |
| `internal/model/model.go` | Shared types (`Report`, `Finding`, `TechResult`, `TLSInfo`, `Severity`) | adding a field to the report/finding |
| `internal/httpx/httpx.go` | Scope‑locked, rate‑limited HTTP engine (`Options`, `Client`, `Do`); `Requests()` counter | request behavior, retries, proxy wiring |
| `internal/httpx/socks5.go` | Minimal SOCKS5 dialer (RFC 1928/1929) | socks auth/edge cases |
| `internal/httpx/useragents.go` | Browser UA pool + `RandomUA()` | adding UAs |
| `internal/recon/recon.go` | Root fetch, title, routes, robots/sitemap, TLS | new passive recon signal |
| `internal/tech/tech.go` | Signature DB + `Detect()` | new tech signature |
| `internal/wordlists/wordlists.go` | Generic + per‑tech path lists | new probe paths |
| `internal/checks/checks.go` | Own detection checks → Findings + repro | new vulnerability check |
| `internal/reflect/reflect.go` | Surface Reflection Method: harvest params, canary, classify, prove redirect/XSS | new reflection check / canary rule |
| `internal/domxss/domxss.go` | Static DOM-XSS: URL source → HTML sink in inline/external JS | new DOM source/sink rule |
| `internal/jsmap/jsmap.go` | JS surface: bundles, source maps, source extraction, endpoints/flags, redacted secrets | new JS rule / artifact field |
| `internal/csp/csp.go` | CSP policy analysis: weak vs mitigating, hardening gaps | new CSP rule |
| `internal/report/enrich.go` | Finding metadata (CWE/CVSS/status/impact/remediation/refs) + tech text/techniques | new finding class / tech text |
| `internal/report/submissions.go` | Per-finding bug-bounty drafts + index | submission format |
| `internal/journal/journal.go` | Unknowns journal (dedupe, JSON + markdown, suggestions) | new journal source/kind |
| `internal/nuclei/nuclei.go` | Hybrid: run real nuclei, stream JSONL findings + stats | nuclei flags / tag mapping / stats parsing |
| `internal/waf/waf.go` | WAF vendor fingerprint + block/challenge detection | new vendor or block-page marker |
| `internal/report/report.go` | `report.md`, `report.json`, `evidence/` | output format |
| `internal/ui/ui.go` | Live console: banner, phases, spinner, gradient bar, log lines, summary | new UI element / colours / layout |
| `internal/ui/width_unix.go` | `TIOCGWINSZ` terminal width (linux/darwin/BSD) | width detection |
| `internal/ui/width_other.go` | `COLUMNS` fallback for other OSes | width detection |

---

## 2. Symbol map (grep‑friendly)

### `main.go`
- `main()` — flags → `ui.New` → UA resolve (`-ua` > `-ua-file` > `-ua-random` > default) → load
  `-wordlist`/`-urls`/`-param-words`/`-payload-file` files (+ optional `-gau`) → `httpx.New` (+ `SetPhases`) →
  `ui.Banner` → `recon.Run` → (`checks.Run` if `-authorized`) →
  (`reflect.Run` if `-authorized` and `-surface`/`-xss`) → (`domxss.Run` if `-authorized`
  and `-domxss`) → (`nuclei.Run` if available) →
  dedupe/WAF notes → phase REPORT → `report.Write` → `ui.Finish` → summary / JSON / silent.
- `gauURLs(host)` — optional local gau run (90s timeout, ≤5000 URLs).
- `validParamName(s)` — accepts `[A-Za-z0-9_.\-\[\]]`, 1–64 chars.
- `headerValue(h, key)` — case-insensitive lookup for `-header` values (effective UA).
- `-version` / `-update` handled before `-u`: `selfUpdate()` builds
  `updateModule` with `GOBIN=<tmp>`, sanity-checks `-version`, write-probes the target
  dir, backs up (`.bak-<timestamp>`), stages and renames atomically.
- helpers: `copyFile(src,dst,mode)`, `withEnv(env,kv)` (replaces GOBIN), `tailText(s,n)`.
- `-header` rejects newline-bearing values; values are passed to `httpx.Options.Headers`
  and `nuclei.Options.Headers` (forwarded as `-H`).
- `normalize(t string) (base, host, seed string, err error)` — scheme default; `base` is
  `scheme://host`; a path/query in `-u` becomes `seed` (passed to `reflect.Input.Seed`).
- `wafFromTech(techs []model.TechResult) []string` — cdn/waf/lb names.
- `uaLooksMalformed(ua string) bool` — catches `-ua=true`-style mistakes (warning only).
- `dedupeFindings(fs []model.Finding) ([]model.Finding, int)` — URL+title de-dup, keeps the more severe.
- `maskProxy(p string) string`, `sanitizeHost(h string) string`, `severityRank(s string) int`
  (`-min-severity` / `-fail-on`; 0 = unknown/off).
- help: `usage()` (grouped `-h`; called via `flag.Usage`), `usageGroups`
  (named sections + flag names), `printFlag(w,f)` and `defaultSuffix(f)`
  (type/default rendering); unlisted flags fall back to “Other”.
- consts: `version, name, expanded, author, defaultUA`.

### `internal/model`
- `type Severity string` + `Sev{Info,Low,Medium,High,Critical}` + `(Severity) Rank() int`.
- `Finding{ID,Title,Severity,Category,Target,URL,Evidence,Repro,Description,Tech,Source}`.
- `TechResult{Name,Category,Evidence,Confidence}`.
- `TLSInfo{Subject,Issuer,NotBefore,NotAfter,DNSNames}`.
- `SurfaceEntry{URL,Param,Source,Context,Encoding,Status,ContentType,CSP,Proof,Redirect,FindingID,Severity}` —
  one mapped parameter; written to `surface.json`.
- `Report{Tool,Target,Host,StartedAt,FinishedAt,Status,Title,Server,PoweredBy,TLS,Tech,WAF,Routes,Robots,Sitemap,Findings,Surface,Notes}`.

### `internal/httpx`
- `Options{PerSec,UA,ScopeHost,Timeout,Retries,Proxy,Insecure,Cookie,Headers}`.
- `New(o Options) (*Client, error)` — builds transport, applies proxy (http/https native, socks5 via dialer), sets `CheckRedirect` (stops off‑host), rate gap.
- `Client` fields: `hc,ua,minGap,mu,next,scopeHost,retries,cookie,headers,Proxy,throttles`.
- `(c) InScope(rawurl) bool` · `(c) wait()` (rate limiter) · `(c) Get(rawurl)` · `(c) Do(method, rawurl, headers) (*Response,error)` (retries + polite backoff).
- `(c) SlowDown()`, `(c) backoff(retryAfter)` — gap ×1.5 (cap 2 s), `Retry-After` deferral (cap 15 s),
  called automatically on 429/503 (and 403 with `Retry-After`). `Throttles() int`, `MinGap() time.Duration`,
  `parseRetryAfter(v) time.Duration`.
- `socks5Dialer{addr,user,pass}` · `DialContext(ctx,network,addr)` · `handshake(conn,target)`.
- `UserAgents []string` · `RandomUA() string` · `RandomFrom(list []string) string` ·
  `LoadUAFile(path) ([]string,error)` (one UA/line, `#` comments, 1 MiB / 128 cap).

### `internal/recon`
- `Info{Status,Title,Server,PoweredBy,Headers,Body,Tech,Routes,Robots,Sitemap,TLS,Notes}`.
- `Run(c *httpx.Client, base string, u *ui.UI) *Info` — emits phases `RECON` + `FINGERPRINT` and logs each step;
  calls `waf.Detect` on the root response and notes a challenge/block page.
- helpers: `extractRoutes(base, body) []string`, `tlsInfo(base) *model.TLSInfo`.
- regexes: `titleRe, linkRe, locRe, spaceRe`.

### `internal/tech`
- `Sig{Name,Category,Headers,Cookies,Body,Confidence}` · `(Sig) match(h,lb,cb)`.
- `Signatures []Sig` — the DB (`grep -n 'Signatures =' internal/tech/tech.go`).
- `Detect(h http.Header, body []byte, setCookies []string) []model.TechResult`.

### `internal/wordlists`
- `Generic []string` — 28 generic paths (config/VCS/IDE/credential leftovers).
- `ByTech map[string][]string` — per-framework sets: wordpress, joomla, drupal, laravel, spring,
  django, rails, next.js/nextjs, nuxt, gatsby, vue, react, angular, php, express, magento, symfony,
  flask, fastapi, codeigniter, tomcat, jenkins (keys = lowercase tech keyword).
- `ForTech(techs []model.TechResult) []string` — Generic + matching tech lists, de-duplicated.
- `LoadFile(path) ([]string,error)` — user probe paths from `-wordlist`: `#` comments, bare names
  normalized to `/name` (SecLists-ready), URLs/traversal/spaces skipped, 2 MiB / 5000 cap.
- `LoadLines(path,max) ([]string,error)` — generic one-per-line loader for `-urls` and
  `-param-words`: `#` comments, dedupe, 4 MiB cap, `-` = stdin.
- Tests: `wordlists_test.go` (loader, framework lists).

### `internal/checks`
- `type Input{Base,UA,Headers,Tech,Extra,Robots,Sitemap,MaxProbes,Soft404,UI}` — everything the checks need
  from recon; `Extra` = user paths from `-wordlist`, `MaxProbes` = `-max-probes` (0 → 120),
  `Soft404` = `-soft404` (random-path baseline).
- `type Stats{BaselineOK,BaselineStatus,BaselineBytes,Probed,Suppressed}` — returned by `Run`.
- `type valFn func(status int, body []byte, ct string) (bool, string, model.Severity)`.
- `Run(c *httpx.Client, in Input) ([]model.Finding, []string, Stats)`
  — phase `ACTIVE CHECKS`; `u.Bar(i,total,path)` per probe; `u.Hit(...)` streams each finding;
  WAF challenge/block responses are skipped (never validated) and trigger `c.SlowDown()`.
- soft-404: `fetchSoft404` (one random-path GET), `soft404.matches` (status + normalized body,
  or near-identical length with the same content-type class for 200s), `normalizeBody`,
  `sameCTClass`, `randomHex`; matching probes are counted in `Stats.Suppressed` and skipped.
- generic: `headerAudit`, `headerSignals` (uncommon headers), `cookieAudit` (session flags),
  `corsCheck`, `optionsCheck`.
- dispatch: `validatorFor(path string) valFn`  ← **switch that maps path → validator**;
  extensionless paths fall back to `dirListVal` (`hasExtension`).
- validators: `envVal, gitCfgVal, gitHeadVal, jsonManifestVal, jsonPackagesVal, dsStoreVal, zipVal,
  phpinfoVal, serverStatusVal, swaggerVal, secTxtVal, wpUsersVal, actuatorEnvVal, actuatorVal,
  webConfigVal, appSettingsVal, traceVal, dockerfileVal, composeVal, procfileVal, tomcatVal,
  telescopeVal, dirListVal, htpasswdVal, npmrcVal, ideaVal, hgRequiresVal`.
- paths: `buildProbes(techs, extra, robots, max)` — built-ins ≤90, then robots/sitemap, then user
  list, all capped by `max` (default 120); `robotsPaths(robots, sitemap)` (Disallow/Allow + sitemap
  paths, cap 30), `mergePaths(base, extra, max)` (dedupe, cap).
- helpers: `sessionish`, `interestingHeader`, `hasExtension`, `snippet`, `curlRepro`, `slug`.
- Tests: `checks_test.go` (robots, probe caps, dir listing, cookie/header signals, validator fallback).

### `internal/reflect`
- `type Input{Base,UA,Routes,Sitemap,RootBody,Seed,URLs,ParamWords,GF,XSSOnly,PayloadLevel,CustomPayloads,MaxPayloads,MaxParams,MaxPages,UI}`.
- `type Stats{Mode,Endpoints,Discovered,Tagged,Probes,Skipped,Map}` · `DefaultParamWords` (31 discovery names).
- `internal/gf`: `Match(rawURL)`, `MatchAny(rawURL, want)`, `ParseNames`, `Known`, `Names`, `Describe`; rules at `defs`.
- `Run(c *httpx.Client, in Input) ([]model.Finding, Stats)` — phase `SURFACE REFLECTION`;
  harvest → canary → classify → prove (→ opt-in payload ladder); `u.Bar/Hit` streamed;
  WAF-masked responses skipped. `Stats.Map` holds one `model.SurfaceEntry` per endpoint.
- harvest: `harvest` (imported URLs → routes/sitemap/root → bounded crawl → param discovery),
  `harvestHTML` (links with query + GET-form field names), `crawlCandidates` (≤`MaxPages`
  discovered pages, root excluded), `addPath`/`addURL` (same-host, asset-filtered, capped).
- discovery: `DefaultParamWords` × discovered paths, word-outer/path-inner; `-param-words`
  extends the list; state-changing names skipped.
- GF: `harvest.addURL` tags each URL via `gf.MatchAny(uu, in.GF)`; non-empty `in.GF`
  drops non-matching endpoints before probing; tags → `SurfaceEntry.GF`, `Stats.Tagged`.
- canary/prove: `probe(c, in, token, ep, u)` (redirect variants → location/meta/JS checks →
  detection canary → inert `<b>` proof → comment/RCDATA breakout → optional ladder),
  returns findings + one map entry; `newToken`, `withParam` (percent-encodes → shell-safe
  repro), `withRawParam` (double-encoded values), `confirmedRedirect`, `clientRedirect`,
  `breakoutProof`, `fingerprint` (filter class in `SurfaceEntry.Proof`).
- classify: `classify` (text/attribute/attribute-url/unquoted/script/style/rcdata/comment),
  `urlAttribute` + `urlAttrRe` (href/src/action/formaction/data/xlink:href/…), `isHTML`.
- control testing: `payloadLadder`, `contextPayloads` (candidate matrix per context),
  `runLadder` (decode-aware `survives`), `candidate`/`plainCand`/`entityCand`/`rawCand`/
  `doublePercent`, `candidateURL`, `payloadsEnabled`, `payloadLevel`, `maxPayloads`,
  `payloadFinding`.
- findings: `redirectFinding`, `xssFinding` (CSP-aware severity via `csp.Mitigates`),
  `manualFinding` (script context), `manualURLFinding` (URL attribute; javascript:/data: review),
  `payloadFinding` (context payload reflected; execution unverified).
- safety/helpers: `redirectish`, `unsafeParam` (state-changing skip), `assetPath`, `masked`,
  `sameHost`, `resolve`, `windowAround`, `slug`.
- Tests: `reflect_test.go` (classification, harvest, redirect/payload gates, encoded-reflection
  negative, CSP downgrade, surface map, payload ladder accepted/not-run, httptest end-to-end
  redirect + XSS).

### `internal/domxss`
- `type Input{Base,UA,Seed,Routes,RootBody,MaxPages,MaxScripts,Deep,UI}` · `type Stats{Pages,Scripts}`.
- `Run(c *httpx.Client, in Input) ([]model.Finding, Stats)` — phase `DOM SURFACE`; analyses
  root + seed + ≤`MaxPages` routes and ≤`MaxScripts` same-host scripts; no payload sent.
- `analyzePage` (inline scripts; queues same-host `src=` scripts with the referring page),
  `analyzeScript` (runs `analyzeFlow` + `analyzeMessages`),
  `analyzeFlow` (source+sink co-occurrence + flow gate; tight 600-byte mode for minified
  bundles, requires a parameter extraction), `analyzeMessages` (message listener + sink
  within 2 KB without `.origin` → Medium potential postMessage DOM-XSS),
  `analyzeHandlers` (inline `on*=` attributes
  with an embedded source→sink flow), `proximityOK` (var-on-sink-line or ≤limit bytes),
  `sourceVars`, `readUse`, `stripNavLiterals` (drops fixed navigation before source match).
- sources: `location.search/hash/href/toString`, `document.URL/documentURI/baseURI/referrer/
  location`, `URLSearchParams`, `window.name/window.location`, message listeners.
  sinks: inner/outerHTML, insertAdjacentHTML, document.write, eval, `new Function`, string
  setTimeout/Interval, srcdoc, jQuery inserters, setAttribute(on/srcdoc/href/src),
  location.assign/replace, window.open, dangerouslySetInnerHTML, v-html, [innerHTML],
  bypassSecurityTrust*. `guessParam` reads the parameter from `.get()`/`getParameter`/`?x=`.
- noise: `vendorScript` (swagger-ui/jQuery/React/… ), `minified` (one huge line or >300 KB;
  skipped unless `Deep`).
- repro: `reproURL` (`?param=` or `#`), finding is Medium "potential" with a browser URL
  and a `dalfox --deep-domxss` suggestion.
- Tests: `domxss_test.go` (inline flow, external script, no sink, navigation assignment,
  no-flow-far-apart, vendor/minified skip, hash repro, deep minified mining, inline handler).

### `internal/csp`
- `type Issue{Directive,Problem,Bypass}` · `type Analysis{Present,Policy,Issues,Strong,ScriptWeak}`.
- `Analyze(header) Analysis` — splits comma-separated policies; `parse` → directives;
  `script()` (script-src-elem → script-src → default-src), `scriptWeak()`
  (unsafe-inline without nonce/strict-dynamic, unsafe-eval, wildcard/bare scheme/
  data:/blob:), `issues()` (script policy + object-src/base-uri hardening gaps).
- `Mitigates(header) bool` — any policy with a non-weak script policy (intersection
  semantics). Used by `reflect.severityFor` and the ACTIVE CHECKS finding.
- Tests: `csp_test.go` (strong nonce, unsafe-inline, nonce-inert unsafe-inline,
  host allowlist, wildcard/data, missing directives, multiple policies).

### `internal/jsmap`
- `type Input{Base,RootBody,Seed,MaxScripts,MaxMaps,MaxMapBytes,OutDir,Extract,UI}` ·
  `type Stats{Bundles,Maps,Sources,FirstParty,Endpoints,Routes,Flags,Secrets,Skipped}`.
- `ProbePaths(endpoints,max)`, `ProbeURLs(base,endpoints,max)` — templated endpoints
  (`{id}`/`${id}`/`:id` → `1`), assets/wildcards dropped; feed checks + reflection.
- `analyzeText` also collects parameter names (`?x=`, `.get('x')`, `params:{…}`) into
  `JSSurface.Params` (reserved object keys filtered).
- `Run(c *httpx.Client, in Input) ([]model.Finding, Stats, *model.JSSurface)` — phase
  `JS SURFACE`; root + seed `<script src>` → same-host bundles → map detection
  (`sourceMappingURL` comment, `SourceMap` header, `.js.map`) → v3 parse → extraction.
- `collectScripts` (same-host filter, third-party skipped), `detectMapURL`, `parseMap`,
  `analyzeText` (endpoints/routes/`features["…"]`), `scanText`/`scanSecrets`
  (narrow patterns, redacted), `mapFinding` (Low CWE-538), `secretFinding` (Medium
  CWE-798 for strong patterns), `extractSources` (first-party, 500 files / 64 MiB cap),
  `safeName` (traversal-safe), `redact`, `slug`, `masked` (WAF backoff).
- Output: `<out>/jssurface.json`; sources under `<out>/js-src/<bundle>/`.
- Tests: `jsmap_test.go` (map detection/parse, extraction safety, redaction, httptest E2E).

### `internal/nuclei`
- `Options{Rate,Threads,Severity,Proxy,RandomAgent,UA,Cookie,Headers}` — `Headers` carries
  `-header` values (bug-bounty identification headers) into the subprocess.
- `buildArgs(target, techs, o)` — assembles nuclei args; forwards custom headers as `-H`,
  skips UA/Cookie duplicates and newline-bearing values.
- `Options{Rate,Threads,Severity,Proxy,RandomAgent,UA,Cookie}`.
- `Available() bool` · `tagsFor(techs) []string`.
- `Run(target string, techs []model.TechResult, o Options, u *ui.UI) ([]model.Finding,error)` — phase `NUCLEI`;
  streams stdout/stderr line-by-line via `cmd.StdoutPipe`/`StderrPipe` and a `sync.WaitGroup`.
- `parseFinding(line,target) (model.Finding,bool)` — JSONL result → Finding; **stats lines and empty
  template IDs return false**.
- `parseStats(line) (cur,total int, matched string, ok bool)` — nuclei stats JSON (`requests/total/matched`)
  → progress bar label `nuclei · N matched`.
- structs: `njson` (finding), `nstats` (stats).
- regexes: `templatesRe, statsRe, matchedRe, tsRe` (stderr log filter).
- Tests: `nuclei_test.go` (stats must never become a finding).

### `internal/ui`
- `Config{Enabled,Color,Animated,Out}` · `New(cfg) *UI` · `IsTTY(w) bool`.
- `(u) SetPhases(n)`, `Phase(name,desc)` (auto‑closes previous with duration/hits), `Bar(cur,total,label)`
  (total≤0 = marquee), `Hit(sev,title,url)`, `Info/OK/Warn/Err`, `Banner(Banner)`, `Summary(rep,md,json)`, `Finish()`.
- internals: 90 ms `loop()` spinner/ticker, `statusSegs()` (spinner, phase, gradient bar, %, count, hits,
  req, rps, elapsed, ETA, current path), `drawLocked()` (`\r`+`\x1b[K` repaint), `render(segs,max)`
  (ANSI‑aware truncation), `boxLocked(rows,w)`, `gradColor(t)`, `plainBar(pct)`, `clip`, `fmtDur`.
- colour: xterm‑256, severity map `sevColor`; phase palette `phasePalette`; falls back to plain text when
  not a TTY or `NO_COLOR`/`-no-color`.

### `internal/waf`
- `Signal{Vendor,Blocked,Challenge,Status,Evidence}` · `(Signal) Masked() bool`.
- `Detect(status int, h http.Header, body []byte) Signal` — vendor from headers/cookies
  (`vendors` table), then body markers (`challengeMarkers`, `blockMarkers`), first 256 KiB only.
- `matchVendor`, `appendEvidence`.
- Tests: `waf_test.go` (CF challenge, Incapsula/F5 block, benign page, plain 403, vendor-only cookie).

### `internal/report`
- `Write(outdir string, rep model.Report, opt Options) (mdPath, jsonPath string, err error)` —
  enriches findings, builds the technique matrix, writes `report.json`, `evidence/`,
  `surface.json`, `report.md`; `Options{Submissions, MinSeverity, Program}` also writes
  `submissions/`.
- `Options{Submissions bool; MinSeverity model.Severity; Program string}`.
- `Enrich(f *model.Finding, tech []model.TechResult)` — fills CWE/CVSS/status/impact/
  remediation/expected/technique/references; keeps nuclei-provided CWE/CVSS; appends
  tech-specific text (`techTexts`) only where it applies.
- `metaFor(f)` — class table (reflected XSS, payload ladder, URL attribute, postMessage,
  DOM, open redirect, source map, secret candidate, nuclei, exposure/config titles by
  title, generic IDs, category fallback). `exposureMeta`, `cweURL`.
- `TechniquesFor(tech)` — tech-matched technique rows with manual follow-ups.
- report sections: `writeRunTable`, `writeScope`, `writeSummary`, `writeOverview`,
  `writeFindings`, `writeTechniques`, `writeAppendix`; `jsMapCount`, `runOr`,
  `escapeTable`, `sanitize`.
- `writeSubmissions` / `buildSubmission` — one draft per finding (min severity + program)
  with summary/asset/severity/repro/evidence/impact/remediation/scope/references.
- `WriteSARIF(outdir, rep, toolVersion) (path, err)` — SARIF 2.1.0 (`report.sarif`), one rule
  per finding ID, level error/warning/note (`sarifLevel`), artifact URI = finding URL
  (target fallback), properties cwe/status/cvss. Tests: `sarif_test.go`.
- Tests: `report_test.go` (enrichment, tech context, technique matrix, report sections,
  submissions filtering, no-submissions mode).

### `internal/journal`
- `Entry{Kind,Value,Evidence,Phase,Host,Suggestion,FirstSeen,LastSeen,Count}` ·
  `Store{Path,Max,Entries,index,New,Overflow}`.
- `New(path,max)` · `Load(path,max)` (missing file = empty) · `Add(kind,value,evidence,phase,host)`
  (dedupe, count++, cap) · `Save()` (JSON + grouped Markdown) · `Markdown()` · `suggest(kind)`.
- Journal kinds wired in `main`: `tech-unmatched` (`techHints`), `interesting-header`
  (`journalHeader`), `unclassified-finding` (enriched `Technique == "Manual review"`).

---

## 3. Data flow

```
main.main
  ├─ normalize(-u) ────────────────► base, host
  ├─ httpx.New(Options{...proxy,UA,rate...}) ► *Client  (scope=host, rate gap, retries)
  ├─ ui.New(Config{Enabled,Color,Animated,Out}) ► *UI  (stdout; stderr when -json) → SetPhases/Banner
  ├─ recon.Run(client, base, ui) ► Info{headers,body,tech,routes,robots,sitemap,tls}
  │     ├─ Phase RECON → root GET → title + routes (+ waf.Detect on root)
  │     ├─ Phase FINGERPRINT → tech.Detect(...) + robots/sitemap + TLS
  │     └─ ui.Info/OK/Warn per step
  ├─ [if -authorized && -js] jsmap.Run(client, Input{RootBody,Seed,MaxScripts,MaxMaps,OutDir})
  │     ├─ Phase JS SURFACE → bundles → sourceMappingURL/SourceMap/.map → parse → extract
  │     │   first-party sources (js-src/) → endpoints/routes/flags/params → redacted secrets
  │     ├─ handoff: ProbePaths → checks Extra; ProbeURLs → reflect URLs; Params → discovery
  │     └─ Low CWE-538 + Medium CWE-798 (strong only) → jssurface.json + report note
  ├─ [if -authorized] checks.Run(client, Input{...,Extra,Robots,Sitemap,Soft404,UI})
  │     ├─ Phase ACTIVE CHECKS → headerAudit/headerSignals/cookieAudit/cors/options → ui.Hit
  │     ├─ fetchSoft404 (1 random path) → matching probes suppressed (Stats.Suppressed)
  │     └─ paths = buildProbes(tech, -wordlist, robots/sitemap, JS paths) (caps 90/100/120)
  │          per path: ui.Bar → GET → waf.Detect (masked ⇒ skip + SlowDown) → soft404 → validatorFor → ui.Hit
  ├─ [if -authorized && (-surface || -xss)] reflect.Run(client, Input{...})
  │     ├─ Phase SURFACE REFLECTION → harvest: -u seed → -urls/-gau/JS URLs → links/forms/
  │     │   robots/sitemap → bounded crawl (-crawl-pages) → param discovery (× paths)
  │     ├─ per endpoint: canary GET → classify (Location/text/attr/script) → redirect check /
  │     │   inert `<b>` proof → optional payload ladder (-payloads) → ui.Hit; WAF-masked discarded
  │     └─ Stats{Endpoints,Discovered,Probes,Skipped,Map} → report note + surface.json
  ├─ [if -authorized && -domxss] domxss.Run(client, Input{Seed,Routes,RootBody,MaxPages,UI})
  │     ├─ Phase DOM SURFACE → inline + same-host JS source→sink (vendor/minified skipped,
  │     │   flow gate) → Medium "potential" finding + browser repro; no payload sent
  │     └─ Stats{Pages,Scripts} → report note
  ├─ [if nuclei present] nuclei.Run(base, tech, opts, ui)
  │     └─ Phase NUCLEI → stream JSONL (ui.Hit) + stats JSON (ui.Bar)
  ├─ dedupeFindings (URL+title) · WAF caveat + throttle notes
  ├─ Phase REPORT → report.Write(outdir, Report) ► report.md + report.json + evidence/*.txt
  │                                              (+ surface.json, jssurface.json, js-src/)
  └─ ui.Finish → ui.Summary (or JSON on stdout / silent)
```

**Finding always carries a `Repro` (curl).** `Source` = `arah` | `nuclei`.
UI is presentation only: every module still returns the same values; passing a disabled `*ui.UI`
(`-silent`, or non‑TTY plain mode) makes all rendering a no‑op.

---

## 4. Where to add X (recipes)

**A new tech signature**
1. `internal/tech/tech.go` → append to `Signatures` (`Headers`/`Cookies`/`Body` lowercase substrings, `"*"` = present).
2. (optional) `internal/wordlists/wordlists.go` → add `ByTech["<keyword>"] = []string{...}`.
3. (optional) `internal/nuclei/nuclei.go` → add tech→tag in `tagsFor`.

**A new path check**
1. `internal/wordlists` → add the path to `Generic` or `ByTech[...]` (it must be probed).
2. `internal/checks/checks.go` → add a `case` in `validatorFor` by suffix, and implement a `valFn`.
   *No validator needed* if you only want it listed under "reachable" in Notes.
3. Keep it GET‑only and add a precise `curl` repro (the caller builds it).

**Ad-hoc paths (no rebuild)** — `-wordlist file.txt` (repeatable) adds paths to the probe list;
`content` still comes from `validatorFor`, so existing validators apply to custom paths too
(e.g. `/hidden/.env` → `envVal`).

**A new CLI flag**
1. `main.go` flag block → add `flag.*`.
2. Wire into `httpx.Options` (transport/UA/proxy) or `nuclei.Options`, or use in checks.
3. Update README flags table + this STATE.

**A new report field**
1. `internal/model/model.go` → add to `Report` (and populate in `main.main`).
2. `internal/report/report.go` → render in `buildMD`.

**A new severity / category** — `model.Severity` consts + `Rank()` (sorting depends on it).

---

## 5. Debug recipes

```bash
# build + static check
cd /mnt/e/tools/arah
export GOCACHE=/home/rb/.cache/go-build
go vet ./... && go build -o arah .

# passive (few GETs): recon + tech only
./arah -u https://example.com -nuclei=false

# active but no nuclei
./arah -u https://example.com --authorized -nuclei=false

# full JSON to stdout (pipe to jq/python)
./arah -u https://example.com --authorized -json -o /tmp/a | python3 -m json.tool

# inspect requests through your proxy (Burp/Caido)
./arah -u https://target --authorized -proxy http://127.0.0.1:8080 -rate 1
```

**Local throwaway server (no external target needed):**
```bash
rm -rf /tmp/webroot && mkdir -p /tmp/webroot/.git
printf '<title>Lab</title>'            > /tmp/webroot/index.html
printf 'DB_PASSWORD=x\nAPI_KEY=y\n'    > /tmp/webroot/.env
printf '{"name":"lab","require":{"php":">=8"}}' > /tmp/webroot/composer.json
printf '[core]\n\trepositoryformatversion = 0\n' > /tmp/webroot/.git/config
python3 -m http.server 8099 --directory /tmp/webroot >/tmp/srv.log 2>&1 &
./arah -u http://127.0.0.1:8099 --authorized -nuclei=false
kill %1
```

**Symbol finder:**
```bash
grep -rn 'func Run(' internal
grep -n  'Signatures ='  internal/tech/tech.go
grep -n  'ByTech ='      internal/wordlists/wordlists.go
grep -n  'validatorFor'  internal/checks/checks.go
grep -rn 'type .*struct' internal
```

---

## 6. Gotchas / invariants

- **Only add a validator if the path is in wordlists** — `checks.Run` iterates the merged probe list
  (built-ins + `-wordlist` + robots), not `validatorFor`. Path must be probed to be validated.
- **Probe budget is capped**: built-ins ≤90 → robots/sitemap ≤30 → `-wordlist` fills the rest;
  total = `-max-probes` (default 120, clamped 10–1000). Robots paths are merged before custom lists
  so site-advertised paths are never starved. De-dup is case-insensitive.
- **Input files are bounded**: 2 MiB each, 5000 paths / 128 UAs max. Invalid lines are skipped;
  an unreadable/empty file warns and falls back to defaults (UA: built-in default; paths: built-ins).
- **UA precedence**: `-ua` > `-ua-file` > `-ua-random` > default. `-ua-file` picks one UA per run for a
  consistent fingerprint (no per-request rotation).
- **Scope lock**: any request whose host ≠ `-u` host is refused; off‑host redirects are not followed (`http.ErrUseLastResponse`). If you see `out of scope:`, check for a redirect host mismatch.
- **GET only.** No POST/method fuzzing. Keep it that way for safety unless a check explicitly needs otherwise.
- **Body cap 5 MB** (`io.LimitReader`) — large responses truncated (fine for detection).
- **Rate limiter is global & sequential** for checks; `-threads` only affects nuclei (`-c`). Raising `-rate` is what increases check throughput.
- **Soft‑404 risk**: SPA catch‑alls can return 200 for everything → validators (content‑based) avoid false positives, but "reachable" notes may be noisy.
- **Proxy applies to nuclei too** — `-proxy` is forwarded as nuclei `-proxy`.
- **nuclei is optional**: if not on PATH, hybrid is skipped (noted in report); ARAH still works.
- **WAF/bot**: aggressive `-rate` can trip CDNs (Akamai/Cloudflare). Lower the rate; do **not** evade.
- **Nuclei stats are JSON on stdout** when `-jsonl -stats` are combined. `parseFinding` rejects empty
  `template-id`; keep that guard or stats lines become phantom findings (`nuclei-`, empty severity).
  `parseStats` consumes them for the bar instead.
- **Never `fmt.Print*` to stdout while the UI is animated** — it corrupts the live status line. Use
  `u.Info/OK/Warn/Err/Hit/Bar` (all mutex‑guarded and safe from any goroutine). The report error path
  is the one place that writes to stderr directly.
- **UI truncation is ANSI‑aware** (`render` / `clip`): the status line is clipped to `width-1` so it
  never wraps (wrapping breaks the `\r` repaint). Order matters — trailing segments (ETA, current path)
  are the first to be dropped on narrow terminals.
- **`-json` moves the UI to stderr** so stdout stays valid JSON; `-silent` disables the UI entirely.
- **Width detection** uses `TIOCGWINSZ` (linux/darwin/BSD) with `COLUMNS` fallback; non‑TTY output
  means `Animated=false` and coarse plain‑text progress lines only.

---

## 7. Current flags (v0.11.0)

`-u` `-authorized` `-rate` `-severity` `-nuclei` `-o` `-ua` `-ua-file` `-ua-random` `-wordlist`
`-max-probes` `-soft404` `-surface` `-xss` `-gf` `-domxss` `-domxss-deep` `-domxss-scripts`
`-js` `-js-scripts` `-js-maps` `-js-max-mb` `-js-extract` `-urls`
`-param-words` `-gau` `-crawl-pages` `-max-params` `-payloads` `-payload-file` `-max-payloads`
`-proxy` `-timeout` `-retries` `-header` `-cookie` `-insecure` `-threads` `-silent` `-json`
`-min-severity` `-fail-on` `-sarif` `-submissions` `-submissions-min` `-program`
`-journal` `-journal-max` `-no-color` `-version` `-update`

---

## 8. Roadmap → target files

| Item | Files |
|------|-------|
| Per‑request UA rotation | `internal/httpx/useragents.go`, `Do()` |
| `-proxy-file` rotation + `-check-proxy` | `main.go`, `internal/httpx/httpx.go` |
| Soft‑404 baseline (compare root vs random path) | `internal/checks/checks.go` |
| Skill tag per finding (`skill: offensive-api-security`) | `internal/model/model.go`, `checks.go` |
| YAML check definitions (nuclei‑lite) | new `internal/checks/yaml.go` |
| OpenAPI → auto request crafting (feed spec params into `reflect`) | new `internal/spec/`, `checks.go`, `reflect.go` |
| Authenticated pass — **`-auth <file>`** (session/account file, never in argv/history; applies to checks + reflect + domxss, forwards Cookie/Authorization to nuclei). **Deferred 2026-12-01 — notes only, do not build until asked.** Today: `-cookie`/`-header`; SSO walls surface as `context: auth-required` | `main.go`, `internal/httpx/httpx.go`, `reflect.go`, `nuclei.go` |
| Bounded concurrency for checks | `internal/checks/checks.go` (respect `httpx.wait()`) |
| SARIF / Burp export | `internal/report/report.go` |

---

## 9. State log

| Date | Ver | Change |
|------|-----|--------|
| 2026-12-02 | — | `docs/CHEATSHEET.md`: goal→command map, JS/XSS/DOM/CI flags, lab recipes, troubleshooting; linked from README + landing page + file map. |
| 2026-12-02 | 0.13.0 | Bug-bounty reporting: `report.Enrich` (CWE/CVSS/status/impact/remediation/expected/technique/refs), tech text + `TechniquesFor`, full report sections, `submissions/` drafts (`-submissions`, `-submissions-min`, `-program`); `model.RunInfo`/`Technique`; nuclei CWE/CVSS/refs; SARIF properties; `internal/journal` (journal.json/.md, `-journal`, `-journal-max`); tests/docs. |
| 2026-12-02 | 0.12.1 | Grouped `-h` help: `usage()`/`usageGroups`/`printFlag`/`defaultSuffix`, named sections, examples, doc links, “Other” fallback. |
| 2026-12-02 | 0.12.0 | XSS depth: `internal/csp` policy analysis (weak vs mitigating, object-src/base-uri gaps), `severityFor` follows policy quality; reflect `attribute-url` context + `javascript:`/`data:` ladder + extra HTML5 payloads; domxss `analyzeMessages` (postMessage without origin); tests/docs. |
| 2026-12-02 | 0.11.0 | Compact release: soft-404 baseline (`-soft404`, `checks.Stats`, `soft404.matches`); JS→checks/reflection handoff (`jsmap.ProbePaths/ProbeURLs`, `JSSurface.Params`, phase reorder); CI output (`-min-severity`, `-fail-on` exit 2, `-sarif` → `internal/report/sarif.go`); tests + docs. |
| 2026-12-02 | 0.10.0 | JS surface (`internal/jsmap`, `-js`, `-js-scripts`, `-js-maps`, `-js-max-mb`, `-js-extract`): bundle enumeration → source-map detection/parse → first-party `sourcesContent` extraction (`js-src/`) → endpoints/routes/flags → redacted credential candidates (`jssurface.json`); Low CWE-538 + Medium CWE-798. `httpx.DoLimit/GetLimit` + `Response.Truncated` (32 MiB map cap, default 5 MiB elsewhere); tests; README/docs/STATE. |
| 2026-12-01 | 0.9.0 | GF patterns (`internal/gf`, `-gf`, `-gf list`, `SurfaceEntry.GF`, harvest filter); deep DOM mining (`-domxss-deep`, `-domxss-scripts`, expanded sources/sinks, `analyzeHandlers`, `stripNavLiterals`); lab-derived ladder (comment/RCDATA inert breakout, entity/double-encode/case/space bypass families, `runLadder`/`survives`/`fingerprint`); tests; README/docs. |
| 2026-12-01 | 0.8.6 | `updateAction` (replace/current/older): no same-version replace, no downgrade; README proxy-lag note; tests. |
| 2026-12-01 | 0.8.5 | `-update` output polish (clean `new: vX.Y.Z`) + README bootstrap note for pre-v0.8.4 builds. |
| 2026-12-01 | 0.8.4 | `-update` self-update (go install @latest, sanity check, backup, atomic replace); helpers `copyFile`/`withEnv`/`tailText`; tests; README/STATE docs. |
| 2026-12-01 | 0.8.3 | `-version` flag; README "Updating ARAH" section (clone+install.sh, make update, go install); `make update [BIN_DIR=…]` target. |
| 2026-12-01 | 0.8.2 | Installer: Go minimum parsed from `go.mod`; `--with-gau`/`--with-dalfox` optional installs; summary/next hints updated; README requirements aligned. |
| 2026-12-01 | 0.8.1 | Header forwarding: `-header` values now reach nuclei via `-H` (`nuclei.Options.Headers`, `buildArgs`); `-header User-Agent` becomes the effective UA; newlines rejected; tests. |
| 2026-12-01 | 0.8.0 | Static DOM-XSS pass (`internal/domxss`): URL sources → HTML/JS sinks in inline + same-host scripts; flow gate, vendor/minified filtering, browser repro; `-domxss` flag; tests. Detects VulnBank `/blog?q=` + `/careers?q=` DOM XSS. |
| 2026-12-01 | 0.7.0 | Seed endpoints from `-u` path/query; `surface.json` map (model.SurfaceEntry); opt-in context payload ladder (`-payloads off/basic/advanced`, `-payload-file`, `-max-payloads`) gated on inert-proof confirmation; report surface section; tests. |
| 2026-12-01 | 0.6.0 | Surface discovery: `-urls` (gau/wayback/katana, stdin), `-gau`, parameter discovery on every path (`DefaultParamWords`, word-outer), `-xss` mode, `-param-words`, `-crawl-pages`; `wordlists.LoadLines`; tests. |
| 2026-12-01 | 0.5.0 | Surface Reflection Method (`internal/reflect`): param harvest, per-run inert canary, context classification, proof-gated open redirect (CWE-601) + reflected XSS (CWE-79); `-surface`/`-max-params`; methodology doc; tests. |
| 2026-11-30 | 0.1.0 | Initial Go skeleton: recon, tech‑detect, checks, nuclei hybrid, report. |
| 2026-11-30 | 0.2.0 | Added `-ua/-ua-random/-proxy/-timeout/-retries/-header/-cookie/-insecure/-threads/-silent/-json`; SOCKS5 dialer; branding (ARAH, nullchalant). |
| 2026-11-30 | 0.2.0 | Added this STATE.md dev map. |
| 2026-11-30 | 0.3.0 | Live UI (`internal/ui`): banner, phase tracker, spinner, gradient bar + ETA/RPS/hits, streamed findings, summary; nuclei results/stats streamed line-by-line; `-no-color`; UI + nuclei-parser tests. |
| 2026-11-30 | 0.4.0 | Robots/sitemap-driven probes, dir-listing validator, cookie/header signals, WAF-aware detection + polite backoff (`internal/waf`), finding dedupe, UA sanity check, repeatable `-wordlist`, `-ua-file`; new tests (WAF, robots, loaders, throttle, dedupe). |
| 2026-11-30 | 0.4.2 | Branding/identity: module path `github.com/nullchalant/arah`, SPDX+© headers in all sources, author+repo URL in banner/report, README/CONTRIBUTING attribution guidance. |
| 2026-11-30 | 0.4.1 | Added `install.sh` (fresh-clone setup: Go ≥1.21 check/optional bootstrap, nuclei install + template update, optional httpx, build, `--bin-dir`, `--dry-run`) and `make setup`. |
| 2026-11-30 | 0.4.1 | Maintenance: framework wordlists expanded (23 keys / 22 frameworks incl. Symfony/Flask/FastAPI/Magento/Jenkins) + 5 new signatures; validators for `.htpasswd`/`.npmrc`/`.idea`/`.hg`; `-wordlist` accepts bare names (SecLists) + `-max-probes`; robots merged before custom lists. |
