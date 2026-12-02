# ARAH cheat sheet

One-page command map for **one host**. Full flag reference: [`../README.md`](../README.md).
Every active mode is `-authorized` + GET-only + scope-locked; keep the program's
rate limit and identification headers.

---

## Install / update

```bash
./install.sh                       # clone + build + nuclei/templates
go install github.com/nullchalant/arah@latest
arah -update                       # self-update (backup + atomic replace)
GOPROXY=direct arah -update        # bypass a stale module proxy
arah -version
arah -h                            # grouped help: target, recon, XSS, DOM, JS, nuclei, CI
```

---

## Modes

```bash
arah -u https://target.example                  # passive: recon + fingerprint (a few GETs)
arah -u https://target.example --authorized     # active: checks + reflection + JS + DOM
```

| Mode | What runs |
|---|---|
| passive | RECON → FINGERPRINT → REPORT |
| `--authorized` | + JS SURFACE → ACTIVE CHECKS → SURFACE REFLECTION → DOM SURFACE → (nuclei) |

---

## The 80% run

```bash
arah -u https://target.example --authorized -o out/ -sarif
```

Produces `out/report.md`, `report.json`, `evidence/`, `jssurface.json`, `js-src/`,
`report.sarif`, and `surface.json` (when parameters were tested).

---

## Goal → command

| Goal | Command |
|---|---|
| Passive look | `arah -u https://t` |
| Full safe assessment | `arah -u https://t --authorized` |
| XSS-focused | `arah -u 'https://t/path?q=' --authorized -xss` |
| Seed one endpoint | `arah -u 'https://t/blog?q=' --authorized -xss` |
| JS/source-map audit only | `arah -u https://t --authorized -js -surface=false -domxss=false -nuclei=false` |
| Path checks only | `arah -u https://t --authorized -surface=false -domxss=false -js=false` |
| DOM/postic only | `arah -u https://t --authorized -domxss -surface=false -js=false` |
| CI gate | `arah -u https://t --authorized -min-severity medium -fail-on high -sarif` |
| Bug-bounty report + drafts | `arah -u https://t --authorized -program 'Program' -o out/` |
| Review unknowns | open `<out>/journal.md` and promote items manually |
| Machine JSON | `arah -u https://t --authorized -json` |
| Silent/scripted | `arah -u https://t --authorized -silent -o out/` |

---

## JS surface

```bash
arah -u https://t --authorized -js
arah -u https://t --authorized -js -js-scripts 30 -js-maps 3
arah -u https://t --authorized -js -js-extract=false -js-max-mb 16
```

| Flag | Default | Meaning |
|---|---|---|
| `-js` | `true` | bundle → source-map → extract → endpoints/flags/params/secrets |
| `-js-scripts` | `20` | max same-host bundles |
| `-js-maps` | `5` | max maps downloaded |
| `-js-max-mb` | `32` | per-map cap |
| `-js-extract` | `true` | write first-party sources to `<out>/js-src/` |

Findings: Low CWE-538 (public source map), Medium CWE-798 (strong secret candidate,
redacted). Endpoints/params feed ACTIVE CHECKS and SURFACE REFLECTION.

---

## Active checks / soft-404

```bash
arah -u https://t --authorized -max-probes 300 -wordlist seclists.txt
arah -u https://t --authorized -soft404=false      # disable wildcard suppression
```

- Probe priority: built-ins ≤90 → robots/sitemap ≤30 → `-wordlist`, capped by `-max-probes`.
- Soft-404: one random-path GET; matching probes are never validated.

---

## Reflection / XSS

```bash
# XSS-only + parameter discovery
arah -u 'https://t/blog?q=' --authorized -xss

# feed historical URLs
gau target.example | arah -u https://t --authorized -xss -urls -
arah -u https://t --authorized -xss -gau -nuclei=false

# GF shaping
arah -u https://t --authorized -xss                      # tags land in surface.json
arah -u https://t --authorized -xss -gf xss,redirect
arah -gf list

# opt-in payload ladder (context-matched, confirmed contexts only)
arah -u 'https://t/blog?q=' --authorized -xss -payloads basic
arah -u https://t --authorized -payloads advanced -payload-file my-payloads.txt
```

Contexts: text · attribute · **URL attribute** (`href/src/action/…`) · unquoted ·
script · style · rcdata · comment. URL attributes get `javascript:` / `data:` /
encoded-scheme payloads; advanced adds HTML5 auto-firing vectors.

CSP: a host-allowlist policy (`'self'`, nonce/hash) downgrades XSS to Medium; a weak
policy (`unsafe-inline` without nonce, `unsafe-eval`, wildcard/`data:`) stays High.

---

## DOM / postMessage

```bash
arah -u https://t --authorized -domxss
arah -u https://t --authorized -domxss -domxss-deep -domxss-scripts 25
arah -u https://t --authorized -domxss=false      # disable
```

- Static source→sink; potential findings with a browser repro. No payload sent.
- `postMessage` listener + sink within 2 KB without `.origin` → Medium potential.
- Verify execution in a browser / headless DOM tool.

---

## Nuclei hybrid

```bash
arah -u https://t --authorized -nuclei=false              # ARAH checks only
arah -u https://t --authorized -severity medium,high -threads 10
```

Nuclei is optional; templates are matched to detected tech; non-intrusive tags only.

---

## Identity, scope, transport

```bash
# required bug-bounty headers (sent to ARAH checks AND nuclei)
arah -u https://t --authorized -header 'X-Intigriti: program' -header 'User-Agent: you@example.com'

# authenticated (cookie)
arah -u https://t --authorized -cookie 'session=...'
# or a bearer header
arah -u https://t --authorized -header 'Authorization: Bearer ...'

# rate / proxy / UA
arah -u https://t --authorized -rate 2
arah -u https://t --authorized -proxy http://127.0.0.1:8080
arah -u https://t --authorized -ua-random
arah -u https://t --authorized -ua-file uas.txt
```

- Scope is pinned to the `-u` host; off-host redirects are not followed.
- `-header User-Agent` becomes the effective UA.

---

## Bug-bounty report & submissions

```bash
arah -u https://t --authorized -program 'Example VDP' -o out/
arah -u https://t --authorized -submissions-min info    # include informational drafts
arah -u https://t --authorized -submissions=false       # report only
arah -u https://t --authorized -journal off             # disable the unknowns journal
arah -u https://t --authorized -journal ~/notes/journal.json
```

Outputs:

```
out/report.md          scope, exec summary, overview, per-finding BB sections
out/report.json        enriched findings (cwe/cvss/status/impact/remediation/refs)
out/submissions/       one draft per finding + README index
out/journal.json/.md   unmatched tech, unclassified findings, unusual headers
out/report.sarif       with -sarif
```

## Output & CI

```bash
arah -u https://t --authorized -o out/                 # custom output dir
arah -u https://t --authorized -json                   # report JSON on stdout
arah -u https://t --authorized -sarif                  # out/report.sarif (2.1.0)
arah -u https://t --authorized -min-severity medium    # trim report/SARIF
arah -u https://t --authorized -fail-on high           # exit 2 on high+
arah -u https://t --authorized -silent                 # no console output
```

`-fail-on` checks the full deduped set; `-min-severity` only trims the report.
Exit codes: `0` normal, `2` threshold hit, `1` report write failure.

---

## Lab recipe (PortSwigger Web Security Academy)

Use the lab instance host as `-u`; the query is the seed endpoint.

```bash
# reflected XSS / CSP lab
arah -u 'https://<lab-id>.web-security-academy.net/?search=' \
  --authorized -xss -payloads basic -nuclei=false -js=false -domxss=false

# CSP labs often reflect a second parameter into the CSP header
arah -u 'https://<lab-id>.web-security-academy.net/?search=&token=' \
  --authorized -xss -payloads advanced -nuclei=false -js=false -domxss=false

# ARAH does not validate reflections in arbitrary headers — check manually:
curl -sI 'https://<lab-id>.web-security-academy.net/?search=x&token=arah-test' \
  | grep -i '^content-security-policy'
```

If the lab requires a session: add `-cookie 'session=...'`.

---

## Safety

- Test only authorized assets/labs and respect the program's rate limit.
- GET-only by default; the only payload-sending mode is the opt-in `-payloads` ladder.
- Never replay a credential found by `-js` against an out-of-scope service.
- WAF challenge/block pages are skipped and trigger polite backoff; no evasion.

---

## Troubleshooting

| Symptom | Try |
|---|---|
| `-update` says up to date but a newer commit exists | `GOPROXY=direct arah -update` (proxy lag) |
| Everything returns the same 200 page | soft-404 is on; check the report note for `suppressed N/M` |
| SSO redirect on every path | supply `-cookie`; the surface map marks `auth-required` |
| No XSS despite a reflected parameter | check context in `surface.json`; encoded reflections are not findings |
| Too many requests | lower `-rate`, raise `-max-probes` only when needed |
| `nuclei not found` | `-nuclei=false` or `./install.sh` |

See also: [`CAPABILITIES-AND-PHASES.md`](CAPABILITIES-AND-PHASES.md),
[`HEADERS-AND-IDENTIFICATION.md`](HEADERS-AND-IDENTIFICATION.md),
[`METHODOLOGY-SURFACE-REFLECTION.md`](METHODOLOGY-SURFACE-REFLECTION.md).
