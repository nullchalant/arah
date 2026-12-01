# ARAH Surface Reflection Method (SRM) — v1

**Scope:** two quick-win vulnerability classes that live on the public surface and
share one mechanic — the application reflects attacker-controlled input back:

| Class | CWE | Where the reflection lands | Auth needed |
|---|---|---|---|
| Open redirect | CWE-601 | `Location` header, meta-refresh, JS location sink | No |
| Reflected XSS | CWE-79 | HTML text, attribute value, `<script>` body | No |

Both are GET-only, unauthenticated, and confirmable server-side. That makes them the
right first active layer for ARAH: no OOB canary infrastructure, no login state, no
javascript execution required to *detect*.

The method is deliberately **reflection-first**: map where input goes, then prove only
the exploit that the observed reflection permits. Blind payload blasting is noisy and
inflates false positives; a reflection map tells you exactly what to send next.

---

## 0. Preconditions

- Written authorization, single pinned host, GET only, rate limit set by the operator.
- A per-run random canary token (`arah` + 8 hex chars). The same token is used for the
  whole run so every hit is attributable to this session.
- Never validate a WAF challenge/block page — back off instead and let the operator
  replay through Burp/Caido.
- State-changing parameters (`logout`, `delete`, `checkout`, `pay`, …) are skipped even
  on GET. A scanner must not mutate state to prove a reflection.

---

## 1. HARVEST — build the parameterized surface

Inputs, in priority order:

1. **Imported URL lists** — `-urls` files (or `-gau` running the local binary) in
   GAU / waybackurls / katana format. Historical URLs are the best source of endpoints
   that are no longer linked from the current UI.
2. **Same-host links** from the root page, `robots.txt`, `sitemap.xml`, and a bounded
   crawl of discovered pages (default 5, `-crawl-pages`).
3. **GET form fields** (POST forms are skipped — GET-only tool).
4. **Parameter discovery (stage 1b)** — for every discovered path, append a small list
   of reflection-prone names (`q`, `s`, `search`, `query`, `comment`, …) and keep the
   ones that fit the budget. This finds `/blog?q=` even when nothing links to it and no
   historical URL exists.

Collect only URLs that carry a query string; normalize to absolute same-host URLs,
unescape HTML entities (`&amp;` → `&`), drop asset paths (`.css`, `.js`, images, fonts,
archives) and non-HTTP schemes.

Output: a de-duplicated list of `(endpoint URL, parameter name)` pairs, capped
(default 40) to keep the request budget predictable. Discovery is **word-outer,
path-inner**: `q` is tried on every path before the cap is spent on lower-value names.

**Why bounded:** the surface is effectively infinite on large apps. A capped,
deterministic sample keeps the run safe, repeatable, and fast enough to follow with
manual testing on the interesting endpoints.

---

## 2. CANARY — one inert token per parameter

For each pair, send **one** request where only that parameter's value is replaced;
every other parameter keeps its original value (session, locale, routing keys).

- Non-redirect parameter → value = `arah<hex>` (alphanumeric, inert).
- Redirect-shaped parameter → value = `https://arah.invalid/arah<hex>`
  (`.invalid` is RFC 2606 reserved and never resolves; nothing can be phished or hit).

The response is searched for the token. No token → no finding, move on. This is the
core gate that kills most false positives before a payload is ever sent.

For redirect-shaped parameters, two variants are tried: absolute (`https://…`) and
protocol-relative (`//…`). Both stay on the reserved canary host.

---

## 3. CLASSIFY — where did the value land?

A reflection is not a vulnerability until you know its context. For the token's offset
in the response body, classify backwards:

| Context | Meaning | Executable? |
|---|---|---|
| `text` | Between tags | Yes, if raw markup survives |
| `attribute` | Inside a quoted tag attribute | Yes, if a quote can be broken |
| `unquoted` | Inside an unquoted attribute value | Yes, if `>` survives |
| `script` / `style` | Inside a raw-text element | Maybe — needs string breakout, manual |
| `rcdata` | `<title>`, `<textarea>` | No tag execution |
| `comment` | Inside `<!-- -->` | No execution |
| JSON / non-HTML | Content-Type not HTML | Out of scope for XSS proof |

Redirect classification is separate and binary:

- `Location` header contains the token **and** its host is the canary host → server-side
  open redirect.
- Token appears inside a `<meta http-equiv="refresh">` URL or near a
  `location.href / location.replace / location.assign / window.location` sink →
  client-side redirect, manual verification required.
- `Location` stays on the target host → normal behavior, not a finding.
- `Location` leaves the target host (e.g. an SSO/Keycloak IdP) → the parameter is
  behind an auth wall. ARAH will not follow it (scope) and records context
  `auth-required` with the IdP host in `surface.json`; re-run with an authenticated
  session via `-cookie 'name=value; …'` (or `-header 'Cookie: …'`).

---

## 3b. DOM SURFACE — client-side sources and sinks

Server-side classification is blind to DOM XSS: the server returns the same page for
every value of `?q=`, and the injection happens in the browser
(`el.innerHTML = new URLSearchParams(location.search).get('q')`). The DOM pass covers
this class statically:

1. Collect inline `<script>` blocks from the root, the `-u` seed and a bounded crawl,
   plus same-host external scripts (URLs are resolved, duplicates removed). With
   `-domxss-deep`, minified application bundles are mined too (≤ `-domxss-scripts`).
2. Look for URL-controlled **sources**: `location.search/hash/href/toString`,
   `document.URL/documentURI/baseURI/referrer/location`, `URLSearchParams`,
   `window.name/window.location`, and `message` event listeners.
3. Look for **sinks**: `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
   `document.write`, `eval`, `new Function`, string `setTimeout/setInterval`,
   `srcdoc`, jQuery `.html/.append/.prepend/.before/.after/.replaceWith`,
   `setAttribute('on…|srcdoc|href|src')`, `location.assign/replace`, `window.open`,
   `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`, `bypassSecurityTrust*`.
4. Mine **inline event-handler attributes** for a source→sink flow contained inside
   the attribute (`onerror="document.body.innerHTML=location.hash"`).
5. Require a plausible flow, not mere co-occurrence: a source-derived variable appears
   on a sink line, or source and sink are within 3 KB (600 bytes for minified
   bundles, with a mandatory parameter extraction).
6. Emit a **potential** finding (Medium) with the source/sink excerpts, the suspected
   parameter, and a browser repro URL. No payload is sent.

Noise controls: vendor bundles (swagger-ui, jQuery, React, …) and scripts >300 KB are
skipped; fixed navigation (`location.href = '/dashboard'`) is stripped before source
matching; `location.href = location.hash` remains a dynamic sink. Findings remain
static — execution needs a browser or a headless/DOM scanner (the repro includes a
`dalfox --deep-domxss` suggestion).

## 4. PROVE — one inert confirmation request

Only for parameters that reflected the canary in HTML.

Payload: `arah<hex>"'><b id=arah<hex>>arah</b>`

It is **inert** — no event handler, no script, no navigation. It only proves that:

1. the quote characters were not encoded,
2. the `>` was not encoded, and
3. the `<b …>` tag survived into the page verbatim.

If the exact payload appears in the response, the reflection is unescaped. Combined
with the context from step 3:

- `text` / `attribute` / `unquoted` + raw payload → HTML injection confirmed.
- `script` / `style` + raw payload → **not proven**; report as low-severity manual
  review (a reflected `<b>` inside a script block does not execute by itself).
- `comment` / `rcdata` → the proof can "survive" while remaining inert inside the
  container. ARAH then sends one **inert breakout** (`--><b id=…>` for comments,
  `</title>`/`</textarea>` for RCDATA). If the marker lands in normal HTML the
  context is upgraded and reported; otherwise it stays a low manual-review note.
- Encoded payload (`&lt;b`, `%3Cb`, `<b`) → not reported by default (reflection
  without injection is not a vulnerability). The surface map records a filter
  fingerprint instead: `html-encoded`, `url-encoded`, `uppercase transform`,
  `'>' stripped`, `'<' stripped`, or `filtered`.

CSP is captured from the proof response and used only to **downgrade severity**, never
to suppress the finding — a policy can be bypassed or absent on other endpoints.

The tool never sends an executing payload. The report includes a manual PoC payload
for the operator to verify in a browser under the engagement's ROE.

---

## 4b. CONTROL TESTING — opt-in payload ladder (phase 2)

The inert proof answers "is the context injectable?". The payload ladder answers the
next question — "does a real, context-appropriate payload survive the filter?" — and
runs **only** when explicitly enabled (`-payloads basic|advanced`, `-payload-file`).

Rules:

1. Run on a confirmed context, or on a filtered context where a decoder-aware bypass
   is the only way to prove injection (entity decode, double URL decode, case
   transform). A payload only counts when the **full token-bearing payload** reaches
   the body in executable form, so escaping-only filters stay negative.
2. One payload at a time, context-matched (text / attribute / unquoted / comment /
   rcdata / script / style).
3. `-max-payloads` caps attempts per endpoint (default 6); stop at the first surviving
   payload.
4. The canary is embedded in the JavaScript string (`alert('arah<hex>')`) so the
   exact payload can be matched server-side. Entity and raw payloads are matched
   after the server's decoding step (`&lt;img…` → `<img…`, `%253C…` → `<…`).
5. Confirmation is **server-side reflection**, not browser execution. The report says
   so explicitly; execution verification belongs to a headless browser / DOM tool.
6. `off` by default. In the default pass, only the inert proof and the inert
   comment/RCDATA breakout are sent — never an executing payload.

| Context | Basic ladder |
|---|---|
| `text` | `<svg onload=…>`, `<img src=x onerror=…>`, `<details open ontoggle=…>`, iframe `srcdoc` |
| `attribute` | `" autofocus onfocus=… x="`, `' …`, `"><svg …>`, `'><svg …>` |
| `unquoted` | `onmouseover=… autofocus` |
| `comment` | `--><svg onload=…>`, `--><img src=x onerror=…>` |
| `rcdata` | `</title><svg …>`, `</textarea><img …>` |
| `script` / `style` | `';alert(…);//`, `</script><svg …>`, `</style><svg …>` |

`advanced` adds the PortSwigger XSS cheat-sheet and HackXpert RXSS families: case
variation (`<sCript>`), entity parentheses (`&lpar;`, `&#40;`), entity-encoded
`<`/`>`, double URL-encoding, space→`/`, `<body onscroll>` + `autofocus`, and
template-literal `${…}` breakouts. Custom payloads may use `{{TOKEN}}`. If no ladder
payload survives, the detection finding is kept and annotated ("N payload(s)
filtered").

## 5. REPORT — finding with proof and repro

Every finding carries:

- the exact request URL (percent-encoded, shell-safe),
- the observed context/status/content-type,
- a short evidence window around the reflection (or the `Location` value),
- a copy-paste `curl` repro,
- a description with manual next steps (bypass variants, payload crafting, chaining).

---

## Confirmation gates (false-positive controls)

A finding is emitted only if **all** of these hold:

1. The random canary from this run is present in the response or redirect target.
2. The response is not a WAF challenge/block or 429/503.
3. The parameter is not state-changing.
4. Open redirect: the redirect target is the reserved canary host, not the target host.
5. XSS: the exact inert proof payload survives verbatim **and** the context is
   executable (text/attribute/unquoted).
6. Same URL + same title is de-duplicated across ARAH and nuclei.

## Severity decisions

| Observation | Severity |
|---|---|
| Server-side open redirect to the canary host | Medium |
| Client-side redirect sink containing the canary | Medium (manual verify) |
| Raw HTML injection, executable context, no CSP | High |
| Raw HTML injection, executable context, CSP present | Medium |
| Reflection inside `<script>`/`<style>`, no proof | Low (manual review) |
| Encoded reflection only | Not reported |
| Same-host redirect / normal reflection | Not reported |

Severities are ARAH's default calibration; adjust per program policy.

---

## ARAH implementation map

**Artifact:** every tested parameter is exported to `surface.json` (`url`, `param`,
`source` = seed/imported/harvested/guessed, `context`, `encoding`, status, CSP,
proof text, redirect target, finding ID/severity). It is the contract between the
mapping pass and any separate control-testing tool.

| Stage | Code |
|---|---|
| Seed | `main.normalize` → `Input.Seed`; full `-u` URL keeps path/query |
| URL import | `wordlists.LoadLines`; `main.go` — `-urls`, `-gau`, `gauURLs` |
| Harvest | `internal/reflect/reflect.go` — `harvest`, `harvestHTML`, `crawlCandidates`, `withParam` |
| Param discovery | `DefaultParamWords`, discovery loop in `harvest`, `-param-words` |
| Canary | `newToken`, `probe` |
| Classify | `classify`, `confirmedRedirect`, `clientRedirect` |
| Prove | `probe` (inert payload), `windowAround` |
| GF shaping | `internal/gf` — `Match`, `MatchAny`, `Names`; `harvest` filter; `SurfaceEntry.GF` |
| DOM surface | `internal/domxss` — `Run`, `analyzePage`, `analyzeScript`, `analyzeHandlers`, `proximityOK`, `stripNavLiterals`, `vendorScript`, `minified` |
| Control testing | `payloadLadder`, `contextPayloads`, `runLadder`, `survives`, `breakoutProof`, `fingerprint` |
| Map export | `model.SurfaceEntry`; `report.Write` → `surface.json` |
| Report | `redirectFinding`, `xssFinding`, `manualFinding`, `payloadFinding` |
| Wiring | `main.go` — `-surface`, `-xss`, `-gf`, `-domxss`, `-domxss-deep`, `-domxss-scripts`, `-urls`, `-param-words`, `-gau`, `-crawl-pages`, `-max-params`, `-payloads`, `-payload-file`, `-max-payloads` |

**Modes:**

- default (`-surface`) — redirect + XSS probes on linked/imported parameters.
- `-xss` — XSS-only probes, plus parameter discovery on every discovered path.
- `-gf xss,redirect` — restrict probing to endpoints whose shape matches a GF rule
  (tagging itself runs always and is written to `surface.json`).
- `-payloads basic|advanced` — opt-in control testing on confirmed contexts, plus
  decoder-aware bypass confirmation on filtered contexts.
- `-domxss-deep` — mine minified bundles and inline handlers, not just clean scripts.

Request budget per run: harvest pages ≤ `-crawl-pages` (5) + up to `-max-params`
resolved pairs × 1–4 requests (XSS-only: 2), all through the same scope-locked,
rate-limited, WAF-aware client. `-gau` is the only third-party call and is opt-in;
its output is capped at 5000 URLs.

## Limits / explicit non-goals

- No POST bodies, no authenticated POST flows, no blind/stored XSS.
- DOM analysis is **static**: it finds source→sink flows but cannot prove execution
  (needs a browser or JS engine).
- The advanced ladder carries WAF/filter bypass families, but it only reports the
  server-side reflection; it does not claim a WAF was defeated or that the JS ran.
- No open-redirect bypass catalogue beyond the two canary variants; bypass crafting is
  manual follow-up (that is where human testing earns its keep).
- OpenAPI/Swagger-driven parameter discovery is a future layer: feed the spec's
  parameters into the same canary/classify/prove pipeline.
- Discovery is dictionary-based, not exhaustive: a parameter name outside
  `-param-words` and absent from links/history will be missed. Feed `-urls`/`-gau`
  for the widest coverage.
- The payload ladder confirms **server-side reflection**, not execution. A reflected
  `<svg onload=…>` still needs a browser (or a DOM sink analyzer) to prove the JS ran.
  That verification is intentionally a separate tool/stage.
- The DOM pass is static: it can miss flows split across files/functions or built
  through framework helpers, and its proximity/flow heuristic trades recall for
  precision. Treat DOM findings as leads and confirm in a browser.
