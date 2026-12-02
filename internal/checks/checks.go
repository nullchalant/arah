// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package checks runs ARAH's own safe, GET-only detection checks and
// produces findings that each carry a copy-paste reproduction command.
package checks

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/nullchalant/arah/internal/csp"
	"github.com/nullchalant/arah/internal/httpx"
	"github.com/nullchalant/arah/internal/model"
	"github.com/nullchalant/arah/internal/ui"
	"github.com/nullchalant/arah/internal/waf"
	"github.com/nullchalant/arah/internal/wordlists"
)

// valFn validates a response; returns (hit, title, severity). Evidence is added by the caller.
type valFn func(status int, body []byte, ct string) (bool, string, model.Severity)

var (
	envLine    = regexp.MustCompile(`(?m)^[A-Za-z_][A-Za-z0-9_]*\s*=`)
	htpasswdRe = regexp.MustCompile(`(?m)^[^:\s#]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[A-Za-z0-9./]{13}\s*$)`)
)

// Input is everything the active checks need from the recon pass.
type Input struct {
	Base      string
	UA        string
	Headers   http.Header
	Tech      []model.TechResult
	Extra     []string // user-supplied probe paths (-wordlist)
	Robots    string
	Sitemap   []string
	MaxProbes int  // 0 = 120
	Soft404   bool // compare probes against a random-path baseline
	UI        *ui.UI
}

// Stats summarises one active-checks pass.
type Stats struct {
	BaselineOK     bool
	BaselineStatus int
	BaselineBytes  int
	Probed         int
	Suppressed     int
}

// Run executes the authorized active checks and returns findings + interesting reachable paths.
func Run(c *httpx.Client, in Input) ([]model.Finding, []string, Stats) {
	base, ua, u := in.Base, in.UA, in.UI
	var stats Stats

	u.Phase("ACTIVE CHECKS", "headers · cookies · CORS · methods · words + robots")

	var findings []model.Finding
	emit := func(fs []model.Finding) {
		findings = append(findings, fs...)
		for _, f := range fs {
			u.Hit(f.Severity, f.Title, f.URL)
		}
	}

	if h := headerAudit(in.Headers, base, ua); len(h) == 0 {
		u.OK("security headers: nothing missing")
	} else {
		emit(h)
	}
	if sigs := headerSignals(in.Headers, base, ua); len(sigs) > 0 {
		emit(sigs)
	}
	// CSP: present-but-bypassable is informational (relevant when an XSS exists).
	if raw := strings.TrimSpace(in.Headers.Get("Content-Security-Policy")); raw != "" {
		an := csp.Analyze(raw)
		if an.ScriptWeak {
			var ev strings.Builder
			fmt.Fprintf(&ev, "Policy: %s\n\n", truncate(raw, 600))
			for _, is := range an.Issues {
				fmt.Fprintf(&ev, "- %s: %s", is.Directive, is.Problem)
				if is.Bypass != "" {
					ev.WriteString(" — " + is.Bypass)
				}
				ev.WriteString("\n")
			}
			emit([]model.Finding{{
				ID:       "csp-weak",
				Title:    "Weak Content-Security-Policy (script execution not mitigated)",
				Severity: model.SevInfo,
				Category: "misconfig",
				Target:   base,
				URL:      base,
				Evidence: ev.String(),
				Repro:    fmt.Sprintf("curl -sSI -A '%s' '%s' | grep -i '^content-security-policy'", ua, base),
				Description: "Informational: the CSP is present but its script policy still permits a class of " +
					"bypass (inline, eval, wildcard or data:). It is a finding only together with an injection/XSS.",
				Source: "arah",
			}})
		} else if len(an.Issues) > 0 {
			u.Info("CSP: script policy restricts inline/eval; hardening gaps: %s", issueNames(an.Issues))
		} else {
			u.OK("CSP: present and strong")
		}
	} else {
		u.Info("CSP: not set")
	}
	if ck := cookieAudit(in.Headers, base, ua); len(ck) > 0 {
		emit(ck)
	} else if len(in.Headers.Values("Set-Cookie")) > 0 {
		u.OK("cookies: session flags present")
	} else {
		u.Info("cookies: none set on root")
	}
	if cfs := corsCheck(c, base, ua); len(cfs) == 0 {
		u.Info("CORS: no permissive policy observed")
	} else {
		emit(cfs)
	}
	if ofs := optionsCheck(c, base, ua); len(ofs) == 0 {
		u.Info("OPTIONS: no Allow header advertised")
	} else {
		emit(ofs)
	}

	var reachable []string
	seenR := map[string]bool{}
	addR := func(s string) {
		if !seenR[s] {
			seenR[s] = true
			reachable = append(reachable, s)
		}
	}

	rp := robotsPaths(in.Robots, in.Sitemap)
	paths := buildProbes(in.Tech, in.Extra, rp, in.MaxProbes)
	if len(rp) > 0 {
		u.Info("robots/sitemap: %d path(s) merged → %d probes total", len(rp), len(paths))
	}
	u.Info("probing %d path(s) selected for the detected stack", len(paths))

	// Soft-404 baseline: one random path. When the app answers a catch-all page
	// for anything (wildcard 200/403/404), probes that look identical are not
	// validated — this is the main false-positive killer for path checks.
	var baseline soft404
	if in.Soft404 {
		baseline = fetchSoft404(c, base)
		if baseline.ok {
			stats.BaselineOK = true
			stats.BaselineStatus = baseline.status
			stats.BaselineBytes = len(baseline.body)
			u.Info("soft-404 baseline: HTTP %d · %d B (random path)", baseline.status, len(baseline.body))
		} else {
			u.Info("soft-404 baseline: unavailable (random path request failed)")
		}
	}
	stats.Probed = len(paths)

	blocked := 0
	warned := map[string]bool{}
	for i, p := range paths {
		u.Bar(i, len(paths), p)
		url := base + p
		resp, err := c.Get(url)
		if err != nil {
			continue
		}
		// WAF-awareness: never validate masked responses, back off instead.
		sig := waf.Detect(resp.Status, resp.Header, resp.Body)
		if sig.Masked() || resp.Status == 429 || resp.Status == 503 {
			blocked++
			c.SlowDown()
			key := sig.Vendor
			if key == "" {
				key = fmt.Sprintf("status %d", resp.Status)
			}
			if !warned[key] {
				warned[key] = true
				who := sig.Vendor
				if who == "" {
					who = "waf/rate-limit"
				}
				u.Warn("%s challenge/block on %s — backing off, results may be masked", who, p)
			}
			continue
		}
		ct := resp.Header.Get("Content-Type")
		if baseline.matches(resp.Status, resp.Body, ct) {
			stats.Suppressed++
			continue
		}
		if v := validatorFor(p); v != nil {
			if ok, title, sev := v(resp.Status, resp.Body, ct); ok {
				f := model.Finding{
					ID:       slug(p),
					Title:    title,
					Severity: sev,
					Category: "exposure",
					Target:   base,
					URL:      url,
					Evidence: snippet(resp.Body),
					Repro:    curlRepro(ua, url),
					Source:   "arah",
				}
				findings = append(findings, f)
				u.Hit(f.Severity, f.Title, f.URL)
			}
		} else if resp.Status == 401 || resp.Status == 403 || resp.Status == 405 {
			addR(fmt.Sprintf("%d %s", resp.Status, p))
		} else if resp.Status == 200 && !strings.Contains(strings.ToLower(ct), "text/html") {
			addR(fmt.Sprintf("200 %s (%s)", p, ct))
		}
	}
	u.Bar(len(paths), len(paths), "complete")
	if blocked > 0 {
		u.Warn("%d response(s) blocked/challenged — verify exposures manually via proxy", blocked)
	}
	if stats.Suppressed > 0 {
		u.Info("soft-404: suppressed %d wildcard response(s)", stats.Suppressed)
	}
	u.OK("probes complete · %d hit(s) · %d reachable path(s)", len(findings), len(reachable))
	return findings, reachable, stats
}

// robotsPaths turns robots.txt Allow/Disallow entries + sitemap URLs into
// same-host probe paths. Wildcards are truncated; result is capped.
func robotsPaths(robots string, sitemap []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t") {
			return
		}
		if i := strings.IndexAny(p, "*$"); i >= 0 {
			p = p[:i]
		}
		p = strings.TrimRight(p, "$")
		if p == "" || p == "/" || len(p) > 120 {
			return
		}
		key := strings.ToLower(p)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, p)
	}
	for _, line := range strings.Split(robots, "\n") {
		line = strings.TrimSpace(line)
		i := strings.Index(line, ":")
		if i <= 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(line[:i])) {
		case "disallow", "allow":
			add(strings.TrimSpace(line[i+1:]))
		}
	}
	for _, s := range sitemap {
		if u, err := url.Parse(strings.TrimSpace(s)); err == nil && u.Path != "" {
			add(u.Path)
		}
	}
	if len(out) > 30 {
		out = out[:30]
	}
	return out
}

// buildProbes merges built-in tech paths, robots paths and user wordlists.
// Priority: built-ins (≤90) → robots/sitemap → user list; total capped at max
// (default 120) so site-advertised paths are never starved by a big wordlist.
func buildProbes(techs []model.TechResult, extra, robots []string, max int) []string {
	if max <= 0 {
		max = 120
	}
	builtinCap := 90
	if builtinCap > max {
		builtinCap = max
	}
	paths := wordlists.ForTech(techs)
	if len(paths) > builtinCap {
		paths = paths[:builtinCap]
	}
	if len(robots) > 0 {
		paths = mergePaths(paths, robots, max)
	}
	if len(extra) > 0 {
		paths = mergePaths(paths, extra, max)
	}
	return paths
}

// mergePaths appends extra paths to base, de-duplicating and capping the total.
func mergePaths(base, extra []string, max int) []string {
	out := make([]string, 0, len(base)+len(extra))
	seen := map[string]bool{}
	add := func(p string) {
		key := strings.ToLower(p)
		if seen[key] || len(out) >= max {
			return
		}
		seen[key] = true
		out = append(out, p)
	}
	for _, p := range base {
		add(p)
	}
	for _, p := range extra {
		add(p)
	}
	return out
}

// ---- generic checks ----

func headerAudit(h http.Header, base, ua string) []model.Finding {
	var missing []string
	for _, name := range []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"} {
		if h.Get(name) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return []model.Finding{{
		ID: "security-headers", Title: "Security headers review", Severity: model.SevInfo,
		Category: "misconfig", Target: base, URL: base,
		Evidence:    "Missing: " + strings.Join(missing, ", "),
		Repro:       fmt.Sprintf("curl -sSI -A '%s' '%s'", ua, base),
		Description: "Informational. Missing security headers are usually out of scope (best-practice only).",
		Source:      "arah",
	}}
}

func corsCheck(c *httpx.Client, base, ua string) []model.Finding {
	origin := "https://arah.example"
	resp, err := c.Do("GET", base, map[string]string{"Origin": origin})
	if err != nil {
		return nil
	}
	acao := resp.Header.Get("Access-Control-Allow-Origin")
	creds := resp.Header.Get("Access-Control-Allow-Credentials")
	if acao != origin && acao != "*" {
		return nil
	}
	title, sev := "CORS wildcard (*)", model.SevLow
	if acao == origin {
		title = "Permissive CORS (reflects Origin)"
	}
	if creds == "true" && acao == origin {
		title, sev = "CORS reflects Origin with credentials", model.SevMedium
	}
	return []model.Finding{{
		ID: "cors", Title: title, Severity: sev, Category: "misconfig", Target: base, URL: base,
		Evidence:    "Access-Control-Allow-Origin: " + acao + "\nAccess-Control-Allow-Credentials: " + creds,
		Repro:       fmt.Sprintf("curl -sSI -A '%s' -H 'Origin: %s' '%s'", ua, origin, base),
		Description: "CORS on non-sensitive endpoints is OOS for many programs; escalate only with sensitive data exposure.",
		Source:      "arah",
	}}
}

// headerSignals flags uncommon headers that often leak backend, debug or auth state.
func headerSignals(h http.Header, base, ua string) []model.Finding {
	var hits []string
	for name, vals := range h {
		l := strings.ToLower(name)
		if !interestingHeader(l) {
			continue
		}
		v := ""
		if len(vals) > 0 {
			v = vals[0]
		}
		if len(v) > 120 {
			v = v[:120] + "…"
		}
		hits = append(hits, name+": "+v)
	}
	if len(hits) == 0 {
		return nil
	}
	sort.Strings(hits)
	return []model.Finding{{
		ID: "header-signals", Title: "Uncommon headers observed", Severity: model.SevInfo,
		Category: "fingerprint", Target: base, URL: base,
		Evidence:    strings.Join(hits, "\n"),
		Repro:       fmt.Sprintf("curl -sSI -A '%s' '%s'", ua, base),
		Description: "Rare headers can leak backend, debug or auth state; review manually.",
		Source:      "arah",
	}}
}

func interestingHeader(l string) bool {
	switch l {
	case "logged-in-user", "x-debug-token", "x-debug-token-link", "x-backend-server",
		"x-application-context", "x-instance-id", "x-server-name", "x-forwarded-server",
		"server-timing", "x-real-ip", "x-original-url", "x-rewrite-url":
		return true
	}
	return strings.HasPrefix(l, "x-debug-") ||
		strings.HasPrefix(l, "x-envoy-") ||
		strings.HasPrefix(l, "x-backend-")
}

// cookieAudit reviews session cookie flags (Secure/HttpOnly/SameSite).
func cookieAudit(h http.Header, base, ua string) []model.Finding {
	scs := h.Values("Set-Cookie")
	if len(scs) == 0 {
		return nil
	}
	https := strings.HasPrefix(strings.ToLower(base), "https://")
	var issues []string
	sev := model.SevInfo
	for _, sc := range scs {
		parts := strings.Split(sc, ";")
		pair := strings.TrimSpace(parts[0])
		eq := strings.Index(pair, "=")
		if eq <= 0 {
			continue
		}
		name := strings.TrimSpace(pair[:eq])
		if !sessionish(name) {
			continue
		}
		attrs := map[string]bool{}
		for _, p := range parts[1:] {
			tok := strings.ToLower(strings.TrimSpace(p))
			if i := strings.Index(tok, "="); i >= 0 {
				tok = tok[:i]
			}
			if tok != "" {
				attrs[tok] = true
			}
		}
		var miss []string
		if https && !attrs["secure"] {
			miss = append(miss, "Secure")
		}
		if !attrs["httponly"] {
			miss = append(miss, "HttpOnly")
		}
		if !attrs["samesite"] {
			miss = append(miss, "SameSite")
		}
		if len(miss) == 0 {
			continue
		}
		issues = append(issues, name+": missing "+strings.Join(miss, ", "))
		for _, m := range miss {
			if m == "Secure" || m == "HttpOnly" {
				sev = model.SevLow
			}
		}
	}
	if len(issues) == 0 {
		return nil
	}
	return []model.Finding{{
		ID: "cookie-flags", Title: "Session cookie flags review", Severity: sev,
		Category: "misconfig", Target: base, URL: base,
		Evidence:    strings.Join(issues, "\n"),
		Repro:       fmt.Sprintf("curl -sSI -A '%s' '%s'", ua, base),
		Description: "Session cookies should be Secure (HTTPS), HttpOnly and SameSite.",
		Source:      "arah",
	}}
}

func sessionish(name string) bool {
	l := strings.ToLower(name)
	for _, k := range []string{"sess", "sid", "token", "auth", "jwt", "remember", "login"} {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}

func optionsCheck(c *httpx.Client, base, ua string) []model.Finding {
	resp, err := c.Do("OPTIONS", base, nil)
	if err != nil {
		return nil
	}
	allow := resp.Header.Get("Allow")
	if allow == "" {
		return nil
	}
	return []model.Finding{{
		ID: "http-methods", Title: "HTTP methods advertised (OPTIONS)", Severity: model.SevInfo,
		Category: "misconfig", Target: base, URL: base,
		Evidence: "Allow: " + allow,
		Repro:    fmt.Sprintf("curl -sS -X OPTIONS -A '%s' '%s' -D -", ua, base),
		Source:   "arah",
	}}
}

// ---- exposure validators ----

func validatorFor(path string) valFn {
	l := strings.ToLower(path)
	switch {
	case strings.HasSuffix(l, ".env") || strings.HasSuffix(l, ".env.local"):
		return envVal
	case strings.Contains(l, ".git/config"):
		return gitCfgVal
	case strings.Contains(l, ".git/head"):
		return gitHeadVal
	case strings.HasSuffix(l, "composer.lock"):
		return jsonPackagesVal
	case strings.HasSuffix(l, "composer.json") || strings.HasSuffix(l, "package.json"):
		return jsonManifestVal
	case strings.HasSuffix(l, ".ds_store"):
		return dsStoreVal
	case strings.HasSuffix(l, ".htpasswd"):
		return htpasswdVal
	case strings.HasSuffix(l, ".npmrc"):
		return npmrcVal
	case strings.HasSuffix(l, ".idea/workspace.xml"):
		return ideaVal
	case strings.HasSuffix(l, ".hg/requires"):
		return hgRequiresVal
	case strings.HasSuffix(l, ".zip"):
		return zipVal
	case strings.Contains(l, "phpinfo") || strings.HasSuffix(l, "info.php"):
		return phpinfoVal
	case strings.HasSuffix(l, "server-status"):
		return serverStatusVal
	case strings.Contains(l, "swagger") || strings.Contains(l, "openapi") || strings.HasSuffix(l, "api-docs"):
		return swaggerVal
	case strings.HasSuffix(l, "security.txt"):
		return secTxtVal
	case strings.HasSuffix(l, "wp-json/wp/v2/users"):
		return wpUsersVal
	case strings.Contains(l, "actuator/env"):
		return actuatorEnvVal
	case strings.Contains(l, "actuator"):
		return actuatorVal
	case strings.HasSuffix(l, "web.config"):
		return webConfigVal
	case strings.HasSuffix(l, "appsettings.json"):
		return appSettingsVal
	case strings.HasSuffix(l, "trace.axd"):
		return traceVal
	case strings.HasSuffix(l, "dockerfile"):
		return dockerfileVal
	case strings.HasSuffix(l, "docker-compose.yml"):
		return composeVal
	case strings.HasSuffix(l, "procfile"):
		return procfileVal
	case strings.HasSuffix(l, "manager/html"):
		return tomcatVal
	case strings.Contains(l, "telescope") || strings.Contains(l, "horizon"):
		return telescopeVal
	}
	if !hasExtension(path) {
		return dirListVal
	}
	return nil
}

// hasExtension reports whether the final path segment looks like a file.
func hasExtension(p string) bool {
	base := p
	if i := strings.LastIndexAny(base, "/?#"); i >= 0 {
		base = base[i+1:]
	}
	return strings.Contains(base, ".")
}

// dirListVal detects enabled directory listing / autoindex pages (CWE-548).
func dirListVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status != 200 || len(body) == 0 {
		return false, "", ""
	}
	lb := strings.ToLower(string(body))
	for _, m := range []string{
		"<title>index of /", "<h1>index of", "directory listing for",
		"[parentdir]", "browsing directory", "<title>directory listing",
	} {
		if strings.Contains(lb, m) {
			return true, "Directory listing enabled (CWE-548)", model.SevMedium
		}
	}
	return false, "", ""
}

func htpasswdVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status != 200 || len(body) == 0 {
		return false, "", ""
	}
	if strings.Contains(strings.ToLower(string(body)), "<html") {
		return false, "", ""
	}
	if htpasswdRe.Match(body) {
		return true, "Exposed .htpasswd (credentials)", model.SevHigh
	}
	return false, "", ""
}

func npmrcVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status != 200 || len(body) == 0 {
		return false, "", ""
	}
	lb := strings.ToLower(string(body))
	if strings.Contains(lb, "<html") {
		return false, "", ""
	}
	if strings.Contains(lb, "_authtoken") || strings.Contains(lb, "//registry") {
		return true, "Exposed .npmrc (registry credentials)", model.SevHigh
	}
	if strings.Contains(lb, "registry=") {
		return true, "Exposed .npmrc", model.SevLow
	}
	return false, "", ""
}

func ideaVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(strings.ToLower(string(body)), "<project version") {
		return true, "Exposed JetBrains .idea/workspace.xml", model.SevMedium
	}
	return false, "", ""
}

func hgRequiresVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status != 200 {
		return false, "", ""
	}
	lb := strings.ToLower(string(body))
	if strings.Contains(lb, "revlogv1") || strings.Contains(lb, "dotencode") || strings.Contains(lb, "fncache") {
		return true, "Exposed Mercurial .hg/requires", model.SevMedium
	}
	return false, "", ""
}

func envVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status != 200 || len(body) == 0 {
		return false, "", ""
	}
	lb := strings.ToLower(string(body))
	if strings.Contains(lb, "<html") || strings.Contains(lb, "<!doctype") {
		return false, "", ""
	}
	if envLine.Match(body) {
		return true, "Exposed .env (config/secrets)", model.SevHigh
	}
	return false, "", ""
}

func gitCfgVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "[core]") && strings.Contains(strings.ToLower(string(body)), "repositoryformatversion") {
		return true, "Exposed .git/config", model.SevMedium
	}
	return false, "", ""
}

func gitHeadVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.HasPrefix(strings.TrimSpace(string(body)), "ref:") {
		return true, "Exposed .git/HEAD", model.SevMedium
	}
	return false, "", ""
}

func jsonManifestVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status != 200 {
		return false, "", ""
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return false, "", ""
	}
	if _, ok := m["name"]; ok || m["require"] != nil || m["dependencies"] != nil {
		return true, "Exposed package manifest (versions disclosure)", model.SevLow
	}
	return false, "", ""
}

func jsonPackagesVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status != 200 {
		return false, "", ""
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return false, "", ""
	}
	if m["packages"] != nil {
		return true, "Exposed dependency lockfile", model.SevLow
	}
	return false, "", ""
}

func dsStoreVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && len(body) > 8 && strings.HasPrefix(string(body), "\x00\x00\x00\x01Bud1") {
		return true, "Exposed .DS_Store", model.SevLow
	}
	return false, "", ""
}

func zipVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && len(body) > 4 && strings.HasPrefix(string(body), "PK\x03\x04") {
		return true, "Backup archive exposed", model.SevMedium
	}
	return false, "", ""
}

func phpinfoVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "phpinfo()") {
		return true, "phpinfo() exposed", model.SevMedium
	}
	return false, "", ""
}

func serverStatusVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "Apache Server Status") {
		return true, "Apache mod_status exposed", model.SevMedium
	}
	return false, "", ""
}

func swaggerVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status != 200 {
		return false, "", ""
	}
	var m map[string]any
	if json.Unmarshal(body, &m) == nil {
		if _, ok := m["paths"]; ok {
			return true, "Swagger/OpenAPI spec exposed", model.SevLow
		}
	}
	return false, "", ""
}

func secTxtVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && (strings.Contains(string(body), "Contact:") || strings.Contains(string(body), "Policy:")) {
		return true, "security.txt present", model.SevInfo
	}
	return false, "", ""
}

func wpUsersVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "\"slug\"") {
		return true, "WordPress REST users enumerated", model.SevMedium
	}
	return false, "", ""
}

func actuatorEnvVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "propertySources") {
		return true, "Spring Actuator /env exposed", model.SevHigh
	}
	return false, "", ""
}

func actuatorVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && !strings.Contains(strings.ToLower(ct), "html") {
		return true, "Spring Actuator endpoint reachable", model.SevLow
	}
	return false, "", ""
}

func webConfigVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "<configuration") {
		return true, "web.config exposed", model.SevMedium
	}
	return false, "", ""
}

func appSettingsVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "ConnectionStrings") {
		return true, "appsettings.json exposed (connection strings)", model.SevHigh
	}
	return false, "", ""
}

func traceVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && (strings.Contains(string(body), "Application Trace") || strings.Contains(string(body), "Request Details")) {
		return true, "ASP.NET trace.axd exposed", model.SevMedium
	}
	return false, "", ""
}

func dockerfileVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(string(body))), "FROM") {
		return true, "Dockerfile exposed", model.SevLow
	}
	return false, "", ""
}

func composeVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "services:") {
		return true, "docker-compose.yml exposed", model.SevLow
	}
	return false, "", ""
}

func procfileVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "web:") {
		return true, "Procfile exposed", model.SevLow
	}
	return false, "", ""
}

func tomcatVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	s := string(body)
	if status == 200 && strings.Contains(s, "Tomcat") && strings.Contains(s, "Manager") {
		return true, "Tomcat manager accessible", model.SevHigh
	}
	return false, "", ""
}

func telescopeVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	lb := strings.ToLower(string(body))
	if status == 200 && (strings.Contains(lb, "telescope") || strings.Contains(lb, "horizon")) {
		return true, "Laravel Telescope/Horizon exposed", model.SevMedium
	}
	return false, "", ""
}

// ---- soft-404 baseline ----

// soft404 is the random-path reference response. A probe that matches it is a
// wildcard/catch-all answer, not the file we asked for.
type soft404 struct {
	ok     bool
	status int
	body   []byte
	norm   string
	ct     string
}

// fetchSoft404 requests a random path that cannot exist. One request per run.
func fetchSoft404(c *httpx.Client, base string) soft404 {
	resp, err := c.Get(base + "/arah-soft404-" + randomHex(8))
	if err != nil || resp == nil {
		return soft404{}
	}
	return soft404{
		ok:     true,
		status: resp.Status,
		body:   resp.Body,
		norm:   normalizeBody(resp.Body),
		ct:     resp.Header.Get("Content-Type"),
	}
}

// matches reports whether a probe response is indistinguishable from the
// catch-all baseline: same status, and either an identical normalized body or
// (for 200s) a near-identical length with the same content-type class.
func (b soft404) matches(status int, body []byte, ct string) bool {
	if !b.ok || status != b.status {
		return false
	}
	if normalizeBody(body) == b.norm {
		return true
	}
	if b.status != 200 || !sameCTClass(ct, b.ct) {
		return false
	}
	d := len(body) - len(b.body)
	if d < 0 {
		d = -d
	}
	tol := len(b.body) / 50 // 2%
	if tol < 32 {
		tol = 32
	}
	return d <= tol
}

// normalizeBody collapses whitespace and lowercases so templated catch-all
// pages compare equal despite formatting differences.
func normalizeBody(b []byte) string {
	return strings.ToLower(strings.Join(strings.Fields(string(b)), " "))
}

func sameCTClass(a, b string) bool {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if a == "" || b == "" {
		return a == b
	}
	ma, _, _ := strings.Cut(a, ";")
	mb, _, _ := strings.Cut(b, ";")
	return strings.TrimSpace(ma) == strings.TrimSpace(mb)
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "probe"
	}
	return hex.EncodeToString(b)
}

// ---- helpers ----

func snippet(b []byte) string {
	return truncate(string(b), 800)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// issueNames summarises CSP issues for one log line.
func issueNames(issues []csp.Issue) string {
	seen := map[string]bool{}
	var out []string
	for _, i := range issues {
		key := i.Directive + ": " + i.Problem
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, i.Directive+": "+i.Problem)
		if len(out) == 3 {
			break
		}
	}
	return strings.Join(out, "; ")
}

func curlRepro(ua, url string) string {
	return fmt.Sprintf("curl -sS -A '%s' '%s' | head -c 2000", ua, url)
}

func slug(p string) string {
	var b strings.Builder
	for _, r := range strings.Trim(p, "/") {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := b.String()
	if s == "" {
		s = "root"
	}
	return s
}
