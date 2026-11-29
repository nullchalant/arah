# ARAH — Developer STATE & Function Map

**Adaptive Recon & Assessment Harness** · created by **nullchalant**
Version: **v0.2.0** · Last updated: **2026-11-30**

> Purpose of this file: a living **map** of the codebase so we can debug fast and know
> exactly *where* to add a function. **Update this file whenever you add/move a function.**
> Path root: `/mnt/e/tools/arah/`.

---

## 0. TL;DR status

- Pure Go stdlib (no deps). Single binary. `go build` → `arah`.
- Pipeline: `main → httpx → recon → tech → checks → nuclei(optional) → report`.
- Guardrails: scope‑locked single host, global rate limit, GET‑only, retries, optional proxy, UA randomizer.
- Verified: passive (example.com) + active vs local throwaway server (env HIGH / .git/config MED / composer LOW / headers INFO).

---

## 1. File → responsibility

| File | Responsibility | Change here when… |
|------|----------------|-------------------|
| `main.go` | CLI flags, orchestration, summary/JSON output | adding a flag, wiring new modules |
| `internal/model/model.go` | Shared types (`Report`, `Finding`, `TechResult`, `TLSInfo`, `Severity`) | adding a field to the report/finding |
| `internal/httpx/httpx.go` | Scope‑locked, rate‑limited HTTP engine (`Options`, `Client`, `Do`) | request behavior, retries, proxy wiring |
| `internal/httpx/socks5.go` | Minimal SOCKS5 dialer (RFC 1928/1929) | socks auth/edge cases |
| `internal/httpx/useragents.go` | Browser UA pool + `RandomUA()` | adding UAs |
| `internal/recon/recon.go` | Root fetch, title, routes, robots/sitemap, TLS | new passive recon signal |
| `internal/tech/tech.go` | Signature DB + `Detect()` | new tech signature |
| `internal/wordlists/wordlists.go` | Generic + per‑tech path lists | new probe paths |
| `internal/checks/checks.go` | Own detection checks → Findings + repro | new vulnerability check |
| `internal/nuclei/nuclei.go` | Hybrid: run real nuclei, parse JSONL | nuclei flags / tag mapping |
| `internal/report/report.go` | `report.md`, `report.json`, `evidence/` | output format |

---

## 2. Symbol map (grep‑friendly)

### `main.go`
- `main()` — flags → UA resolve → `httpx.New` → `recon.Run` → (`checks.Run` if `-authorized`) → (`nuclei.Run` if available) → `report.Write` → print.
- `normalize(t string) (base, host string, err error)` — scheme default, strip to `scheme://host`.
- `wafFromTech(techs []model.TechResult) []string` — cdn/waf/lb names.
- `maskProxy(p string) string`, `printBanner(...)`, `printSummary(...)`, `sanitizeHost(h string) string`.
- consts: `version, name, expanded, author, defaultUA`.

### `internal/model`
- `type Severity string` + `Sev{Info,Low,Medium,High,Critical}` + `(Severity) Rank() int`.
- `Finding{ID,Title,Severity,Category,Target,URL,Evidence,Repro,Description,Tech,Source}`.
- `TechResult{Name,Category,Evidence,Confidence}`.
- `TLSInfo{Subject,Issuer,NotBefore,NotAfter,DNSNames}`.
- `Report{Tool,Target,Host,StartedAt,FinishedAt,Status,Title,Server,PoweredBy,TLS,Tech,WAF,Routes,Robots,Sitemap,Findings,Notes}`.

### `internal/httpx`
- `Options{PerSec,UA,ScopeHost,Timeout,Retries,Proxy,Insecure,Cookie,Headers}`.
- `New(o Options) (*Client, error)` — builds transport, applies proxy (http/https native, socks5 via dialer), sets `CheckRedirect` (stops off‑host), rate gap.
- `Client` fields: `hc,ua,minGap,mu,next,scopeHost,retries,cookie,headers,Proxy`.
- `(c) InScope(rawurl) bool` · `(c) wait()` (rate limiter) · `(c) Get(rawurl)` · `(c) Do(method, rawurl, headers) (*Response,error)` (retries + backoff).
- `socks5Dialer{addr,user,pass}` · `DialContext(ctx,network,addr)` · `handshake(conn,target)`.
- `UserAgents []string` · `RandomUA() string`.

### `internal/recon`
- `Info{Status,Title,Server,PoweredBy,Headers,Body,Tech,Routes,Robots,Sitemap,TLS,Notes}`.
- `Run(c *httpx.Client, base string) *Info`.
- helpers: `extractRoutes(base, body) []string`, `tlsInfo(base) *model.TLSInfo`.
- regexes: `titleRe, linkRe, locRe, spaceRe`.

### `internal/tech`
- `Sig{Name,Category,Headers,Cookies,Body,Confidence}` · `(Sig) match(h,lb,cb)`.
- `Signatures []Sig` — the DB (`grep -n 'Signatures =' internal/tech/tech.go`).
- `Detect(h http.Header, body []byte, setCookies []string) []model.TechResult`.

### `internal/wordlists`
- `Generic []string` · `ByTech map[string][]string` (keys = lowercase tech keyword).
- `ForTech(techs []model.TechResult) []string`.

### `internal/checks`
- `type valFn func(status int, body []byte, ct string) (bool, string, model.Severity)`.
- `Run(c *httpx.Client, base, ua string, hdr http.Header, techs []model.TechResult) ([]model.Finding, []string)`.
- generic: `headerAudit`, `corsCheck`, `optionsCheck`.
- dispatch: `validatorFor(path string) valFn`  ← **switch that maps path → validator**.
- validators: `envVal, gitCfgVal, gitHeadVal, jsonManifestVal, jsonPackagesVal, dsStoreVal, zipVal,
  phpinfoVal, serverStatusVal, swaggerVal, secTxtVal, wpUsersVal, actuatorEnvVal, actuatorVal,
  webConfigVal, appSettingsVal, traceVal, dockerfileVal, composeVal, procfileVal, tomcatVal, telescopeVal`.
- helpers: `snippet`, `curlRepro`, `slug`.

### `internal/nuclei`
- `Options{Rate,Threads,Severity,Proxy,RandomAgent,UA,Cookie}`.
- `Available() bool` · `tagsFor(techs) []string` · `Run(target, techs, o Options) ([]model.Finding,error)`.
- JSONL struct: `njson`.

### `internal/report`
- `Write(outdir string, rep model.Report) (mdPath, jsonPath string, err error)`.
- `buildMD(rep) string` · `sanitize(s) string`.

---

## 3. Data flow

```
main.main
  ├─ normalize(-u) ────────────────► base, host
  ├─ httpx.New(Options{...proxy,UA,rate...}) ► *Client  (scope=host, rate gap, retries)
  ├─ recon.Run(client, base) ► Info{headers,body,tech,routes,robots,sitemap,tls}
  │     └─ tech.Detect(headers, body, Set-Cookie) ► []TechResult
  ├─ [if -authorized] checks.Run(client, base, ua, headers, tech)
  │     ├─ headerAudit / corsCheck / optionsCheck
  │     └─ for path in wordlists.ForTech(tech): GET path → validatorFor(path) → Finding
  ├─ [if nuclei present] nuclei.Run(base, tech, opts) ► []Finding   (tags from tech)
  └─ report.Write(outdir, Report) ► report.md + report.json + evidence/*.txt
```

**Finding always carries a `Repro` (curl).** `Source` = `arah` | `nuclei`.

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

- **Only add a validator if the path is in wordlists** — `checks.Run` iterates `wordlists.ForTech`, not `validatorFor`. Path must be probed to be validated.
- **Scope lock**: any request whose host ≠ `-u` host is refused; off‑host redirects are not followed (`http.ErrUseLastResponse`). If you see `out of scope:`, check for a redirect host mismatch.
- **GET only.** No POST/method fuzzing. Keep it that way for safety unless a check explicitly needs otherwise.
- **Body cap 5 MB** (`io.LimitReader`) — large responses truncated (fine for detection).
- **Rate limiter is global & sequential** for checks; `-threads` only affects nuclei (`-c`). Raising `-rate` is what increases check throughput.
- **Soft‑404 risk**: SPA catch‑alls can return 200 for everything → validators (content‑based) avoid false positives, but "reachable" notes may be noisy.
- **Proxy applies to nuclei too** — `-proxy` is forwarded as nuclei `-proxy`.
- **nuclei is optional**: if not on PATH, hybrid is skipped (noted in report); ARAH still works.
- **WAF/bot**: aggressive `-rate` can trip CDNs (Akamai/Cloudflare). Lower the rate; do **not** evade.

---

## 7. Current flags (v0.2.0)

`-u` `-authorized` `-rate` `-severity` `-nuclei` `-o` `-ua` `-ua-random` `-proxy` `-timeout`
`-retries` `-header` `-cookie` `-insecure` `-threads` `-silent` `-json`

---

## 8. Roadmap → target files

| Item | Files |
|------|-------|
| Per‑request UA rotation | `internal/httpx/useragents.go`, `Do()` |
| `-proxy-file` rotation + `-check-proxy` | `main.go`, `internal/httpx/httpx.go` |
| Soft‑404 baseline (compare root vs random path) | `internal/checks/checks.go` |
| Skill tag per finding (`skill: offensive-api-security`) | `internal/model/model.go`, `checks.go` |
| YAML check definitions (nuclei‑lite) | new `internal/checks/yaml.go` |
| OpenAPI → auto request crafting | new `internal/spec/` |
| Bounded concurrency for checks | `internal/checks/checks.go` (respect `httpx.wait()`) |
| SARIF / Burp export | `internal/report/report.go` |

---

## 9. State log

| Date | Ver | Change |
|------|-----|--------|
| 2026-11-30 | 0.1.0 | Initial Go skeleton: recon, tech‑detect, checks, nuclei hybrid, report. |
| 2026-11-30 | 0.2.0 | Added `-ua/-ua-random/-proxy/-timeout/-retries/-header/-cookie/-insecure/-threads/-silent/-json`; SOCKS5 dialer; branding (ARAH, nullchalant). |
| 2026-11-30 | 0.2.0 | Added this STATE.md dev map. |
