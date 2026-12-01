# Headers & Researcher Identification — ARAH v0.8.1

Bug-bounty programs often require an **identification header** (and sometimes a
specific User-Agent format) on *every* request. ARAH supports this with the
repeatable `-header` flag, applied to its own traffic **and forwarded to nuclei**.

This doc covers the flag, the propagation matrix, common platform headers, and the
operational rules that keep automated traffic attributable and within the ROE.

---

## 1. Why it matters

- **Attribution:** the program can tell your scanner from an attacker.
- **ROE compliance:** missing headers can make otherwise in-scope testing a rules
  violation, even when the traffic itself is harmless.
- **Fewer blocks:** some WAF/CDN rules allow known researcher headers or UAs.
- **Cleaner triage:** the SOC can correlate your traffic with your report.

Always read the program brief: the header **name**, **value format**, required
**User-Agent**, and **rate cap** are program-specific.

---

## 2. `-header` basics

```bash
./arah -u https://target.example --authorized \
  -header 'X-Bug-Bounty: your-handle' \
  -header 'User-Agent: Intigriti-yourhandle- Mozilla/5.0 (Windows NT 10.0; Win64; x64) ...' \
  -rate 2
```

Rules:

- Repeatable; each value must be `Key: Value`.
- Applied to **every ARAH request** (recon, checks, reflection, DOM, crawl, scripts).
- Forwarded to **nuclei** as `-H` arguments.
- Newlines (`\r`, `\n`) are rejected — no header injection.
- Duplicate `User-Agent` / `Cookie` values are not forwarded twice to nuclei.
- `-header 'User-Agent: …'` becomes the **effective UA** for the banner, checks,
  and nuclei (see precedence below).

### User-Agent precedence

```
-header 'User-Agent: …'   (highest)
  > -ua
  > -ua-file
  > -ua-random
  > built-in default
```

With `-ua-random`, nuclei is started with `-random-agent`; ARAH's own traffic uses
one randomly picked UA for the whole run.

---

## 3. Common platform / program headers

> **Verify in the program brief.** Header names and formats change; the table is a
> starting point, not a guarantee.

| Platform / program | Header | Notes |
|---|---|---|
| HackerOne | `X-HackerOne-Research: <handle>` | Recommended for automated research; some older briefs still use `X-Bug-Bounty`. |
| Bugcrowd | `X-Bugcrowd: <handle>` | Confirm the exact name/format in the brief. |
| Intigriti (program-specific) | e.g. `X-Bug-Bounty: <handle>` | Intigriti programs usually specify in the brief; there is no universal header. |
| Generic / self-hosted | `X-Bug-Bounty: <handle>` | Widely recognized; still confirm. |
| Any program | `User-Agent: <program>-<handle>- <browser UA>` | Some programs require the handle/prefix inside the UA. |

Example: the Axel Springer VDP (Intigriti) brief requires both

```
User-Agent: Intigriti-pwndesal- Mozilla/5.0 (...) Chrome/90.0.4430.212 Safari/537.36
X-Bug-Bounty: pwndesal
```

That maps directly to:

```bash
./arah -u https://target.axelspringer.com --authorized \
  -header 'User-Agent: Intigriti-pwndesal- Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/90.0.4430.212 Safari/537.36' \
  -header 'X-Bug-Bounty: pwndesal' \
  -rate 2
```

---

## 4. Propagation matrix

| Traffic | Gets `-header` values? | How |
|---|---|---|
| Recon (root, robots, sitemap) | yes | `httpx.Options.Headers` |
| Active checks / path probes | yes | same client |
| Surface reflection (harvest, canaries, proofs, ladder) | yes | same client |
| DOM surface (pages, scripts) | yes | same client |
| Nuclei | yes | `-H` in `buildArgs` |
| `-gau` collection | n/a | gau queries third-party APIs, not the target |

---

## 5. Secrets and shell history

Do not paste cookies/tokens literally into a shell command that gets saved.

```bash
# session cookie from an env var (kept out of the command line)
export VB_SESSION='...'
./arah -u https://target.example --authorized \
  -header 'X-Bug-Bounty: your-handle' \
  -header "Cookie: session=$VB_SESSION" \
  -rate 2
```

- Prefer `-cookie` for session cookies (it is masked in notes/proxy output paths where
  applicable) or `-header` with env expansion.
- Never commit engagement values into `-wordlist`, `-urls`, or payload files.

---

## 6. Verification

Local check that every request carries the header:

```bash
python3 - <<'PY' &
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        print("X-Bug-Bounty:", self.headers.get("X-Bug-Bounty"),
              "| UA:", self.headers.get("User-Agent"), flush=True)
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
HTTPServer(("127.0.0.1",8099), H).serve_forever()
PY
./arah -u http://127.0.0.1:8099 --authorized -surface=false -domxss=false \
  -nuclei=false -silent -max-probes 5 -rate 100 \
  -header 'X-Bug-Bounty: testhandle'
```

Expected: every logged request shows `X-Bug-Bounty: testhandle`.

Unit coverage: `internal/httpx` (custom headers on requests) and
`internal/nuclei` (`buildArgs` forwards headers, dedupes UA/Cookie, skips newlines).

---

## 7. Repro caveat (known limitation)

Generated `curl` repros include the effective **User-Agent** (`-A '…'`) but **not**
the custom `-header` values. When replaying a finding manually, add the program
header(s) yourself:

```bash
curl -sS -A '<UA>' -H 'X-Bug-Bounty: your-handle' '<finding URL>' | head -c 2000
```

A future version can thread `-header` values into the repro builder for every
finding type; until then, this is a manual step for ROE compliance.

---

## 8. Program-brief checklist

Before running automated traffic, record:

- [ ] Scope include/exclude list (wildcards, exclusions, third-party platforms)
- [ ] Required header name + exact value format
- [ ] Required User-Agent format
- [ ] Rate limit (requests/sec) and any time windows
- [ ] Authentication/test-account rules
- [ ] Destructive-test prohibitions (POST/state changes, brute force, DoS)
- [ ] Reporting channel and disclosure rules

Keep this in the engagement's `STATE.md`/`scope/` folder so every run uses the same
headers and rate cap.
