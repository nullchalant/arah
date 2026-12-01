// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package domxss runs ARAH's static DOM-XSS check: it looks for URL-controlled
// sources flowing into HTML/JS sinks in inline and same-host scripts. It cannot
// prove execution (that needs a browser), so findings are marked "potential"
// and carry a manual-repro URL. No payload is sent to the target.
package domxss

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/nullchalant/arah/internal/httpx"
	"github.com/nullchalant/arah/internal/model"
	"github.com/nullchalant/arah/internal/ui"
	"github.com/nullchalant/arah/internal/waf"
)

var (
	scriptTagRe = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	scriptSrcRe = regexp.MustCompile(`(?i)\bsrc\s*=\s*["']([^"']+)["']`)
	paramRe     = regexp.MustCompile(`\.get\s*\(\s*["']([A-Za-z0-9_\-\[\]]{1,40})["']\s*\)`)
)

type marker struct {
	name string
	re   *regexp.Regexp
}

// URL-controlled sources.
var sources = []marker{
	{"location.search", regexp.MustCompile(`(?i)location\s*\.\s*search`)},
	{"location.hash", regexp.MustCompile(`(?i)location\s*\.\s*hash`)},
	{"location.href", regexp.MustCompile(`(?i)location\s*\.\s*href`)},
	{"document.URL", regexp.MustCompile(`(?i)document\s*\.\s*URL`)},
	{"document.referrer", regexp.MustCompile(`(?i)document\s*\.\s*referrer`)},
	{"URLSearchParams", regexp.MustCompile(`(?i)\bURLSearchParams\b`)},
	{"window.name", regexp.MustCompile(`(?i)window\s*\.\s*name`)},
}

// HTML/JS sinks.
var sinks = []marker{
	{"innerHTML", regexp.MustCompile(`(?i)\.innerHTML\s*=`)},
	{"outerHTML", regexp.MustCompile(`(?i)\.outerHTML\s*=`)},
	{"insertAdjacentHTML", regexp.MustCompile(`(?i)insertAdjacentHTML\s*\(`)},
	{"document.write", regexp.MustCompile(`(?i)document\s*\.\s*write(?:ln)?\s*\(`)},
	{"eval", regexp.MustCompile(`(?i)\beval\s*\(`)},
	{"srcdoc", regexp.MustCompile(`(?i)\.srcdoc\s*=`)},
	{"jQuery.html", regexp.MustCompile(`(?i)\.html\s*\(`)},
	{"dangerouslySetInnerHTML", regexp.MustCompile(`(?i)dangerouslySetInnerHTML`)},
}

// Input is everything the DOM pass needs from recon.
type Input struct {
	Base       string
	UA         string
	Seed       string
	Routes     []string
	RootBody   []byte
	MaxPages   int // 0 = 10
	MaxScripts int // 0 = 10
	UI         *ui.UI
}

// Stats summarises one DOM pass.
type Stats struct {
	Pages   int
	Scripts int
}

// Run analyses the root page, the seed (if any) and a bounded set of discovered
// pages, plus same-host external scripts. GET-only; no payload is sent.
func Run(c *httpx.Client, in Input) ([]model.Finding, Stats) {
	u := in.UI
	u.Phase("DOM SURFACE", "static source→sink analysis · inline + same-host JS")

	if in.MaxPages <= 0 {
		in.MaxPages = 10
	}
	if in.MaxScripts <= 0 {
		in.MaxScripts = 10
	}

	var (
		findings []model.Finding
		stats    Stats
	)
	seenPage := map[string]bool{}
	seenFinding := map[string]bool{}
	scriptURLs := map[string]bool{}
	var scriptQueue []scriptRef

	addFindings := func(fs []model.Finding) {
		for _, f := range fs {
			key := f.URL + "|" + f.ID
			if seenFinding[key] {
				continue
			}
			seenFinding[key] = true
			findings = append(findings, f)
			u.Hit(f.Severity, f.Title, f.URL)
		}
	}

	analyze := func(pageURL string, body []byte) {
		if seenPage[pageURL] {
			return
		}
		seenPage[pageURL] = true
		stats.Pages++
		addFindings(analyzePage(pageURL, body, &scriptQueue, scriptURLs))
	}

	analyze(in.Base+"/", in.RootBody)

	if in.Seed != "" && !seenPage[in.Seed] {
		if resp, err := c.Get(in.Seed); err == nil && !masked(c, resp) && isHTML(resp.Header.Get("Content-Type")) {
			analyze(in.Seed, resp.Body)
		}
	}

	pages := pageCandidates(in.Routes, in.MaxPages)
	for i, p := range pages {
		if len(seenPage) >= in.MaxPages {
			break
		}
		u.Bar(i, len(pages), "dom "+p)
		resp, err := c.Get(in.Base + p)
		if err != nil || masked(c, resp) || !isHTML(resp.Header.Get("Content-Type")) {
			continue
		}
		analyze(in.Base+p, resp.Body)
	}

	for _, ref := range scriptQueue {
		if stats.Scripts >= in.MaxScripts {
			break
		}
		if !c.InScope(ref.url) || vendorScript(ref.url) {
			continue
		}
		resp, err := c.Get(ref.url)
		if err != nil || masked(c, resp) {
			continue
		}
		text := string(resp.Body)
		if minified(text) {
			continue
		}
		stats.Scripts++
		addFindings(analyzeScript("external script "+ref.url, ref.page, text))
	}

	u.OK("dom: %d page(s) · %d external script(s) · %d potential finding(s)",
		stats.Pages, stats.Scripts, len(findings))
	return findings, stats
}

type scriptRef struct {
	url  string
	page string
}

// analyzePage analyses inline scripts and queues same-host external scripts.
func analyzePage(pageURL string, body []byte, queue *[]scriptRef, seenScripts map[string]bool) []model.Finding {
	var out []model.Finding
	for _, m := range scriptTagRe.FindAllStringSubmatch(string(body), -1) {
		attrs, inner := m[1], m[2]
		if src := attrValue(scriptSrcRe, attrs); src != "" {
			abs := resolve(pageURL, src)
			if abs != "" && !seenScripts[abs] {
				seenScripts[abs] = true
				*queue = append(*queue, scriptRef{url: abs, page: pageURL})
			}
			continue
		}
		if strings.TrimSpace(inner) == "" || minified(inner) {
			continue
		}
		out = append(out, analyzeScript("inline script on "+pageURL, pageURL, inner)...)
	}
	return out
}

// analyzeScript flags a script where a URL source and an HTML/JS sink co-occur.
func analyzeScript(origin, pageURL, text string) []model.Finding {
	var srcHits, sinkHits []marker
	for _, s := range sources {
		if s.name == "location.href" && !readUse(text, s.re) {
			continue // `location.href = …` is navigation, not a source
		}
		if s.re.MatchString(text) {
			srcHits = append(srcHits, s)
		}
	}
	for _, s := range sinks {
		if s.re.MatchString(text) {
			sinkHits = append(sinkHits, s)
		}
	}
	if len(srcHits) == 0 || len(sinkHits) == 0 {
		return nil
	}
	if !proximityOK(text, srcHits, sinkHits, sourceVars(text)) {
		return nil
	}

	param := "q"
	if m := paramRe.FindStringSubmatch(text); len(m) > 1 {
		param = m[1]
	}
	hash := false
	for _, s := range srcHits {
		if s.name == "location.hash" {
			hash = true
		}
	}

	repro := reproURL(pageURL, param, hash)
	var ev strings.Builder
	fmt.Fprintf(&ev, "Origin: %s\nPage: %s\nSuspected parameter: %s\n", origin, pageURL, param)
	fmt.Fprintf(&ev, "Server-side reflection: not required — this is client-side code.\n\n")
	ev.WriteString("Sources:\n")
	for _, s := range srcHits {
		for _, line := range excerpts(text, s.re, 2) {
			fmt.Fprintf(&ev, "- %s: %s\n", s.name, line)
		}
	}
	ev.WriteString("\nSinks:\n")
	for _, s := range sinkHits {
		for _, line := range excerpts(text, s.re, 2) {
			fmt.Fprintf(&ev, "- %s: %s\n", s.name, line)
		}
	}

	id := "dom-xss-" + slug(param)
	if len(sinkHits) > 0 {
		id = "dom-xss-" + slug(sinkHits[0].name) + "-" + slug(param)
	}
	return []model.Finding{{
		ID:       id,
		Title:    "Potential DOM XSS — URL source reaches HTML sink (CWE-79)",
		Severity: model.SevMedium,
		Category: "xss",
		Target:   pageURL,
		URL:      repro,
		Evidence: ev.String(),
		Repro: fmt.Sprintf("# open in an authorized browser and confirm alert(document.domain):\n# %s\ndalfox url '%s' --deep-domxss",
			repro, repro),
		Description: "Client-side JavaScript reads a URL-controlled source and writes it into an HTML/JS sink. " +
			"The server does not need to reflect the parameter, so server-side canary checks cannot see this. " +
			"Static analysis marks it as potential; confirm execution in a browser or with a headless/DOM scanner.",
		Source: "arah",
	}}
}

// ---- helpers ----

var (
	// Variables assigned directly from a URL-controlled source.
	sourceAssignRe = regexp.MustCompile(`(?i)(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*(?:URLSearchParams|location\s*\.\s*(?:search|hash|href)|document\s*\.\s*(?:URL|referrer)|window\s*\.\s*name)`)
	// Variables derived via a params.get('x') call.
	getAssignRe = regexp.MustCompile(`(?i)(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[A-Za-z_$][\w$]*\s*\.\s*get\s*\(`)
)

// proximityOK requires a plausible flow, not just co-occurrence in one file:
// a source-derived variable appears on a sink line, or source and sink are
// within 3000 bytes of each other.
func proximityOK(text string, srcHits, sinkHits []marker, vars []string) bool {
	for _, s := range sinkHits {
		for _, loc := range s.re.FindAllStringIndex(text, -1) {
			line := lineAt(text, loc[0])
			for _, v := range vars {
				if wordIn(line, v) {
					return true
				}
			}
		}
	}
	for _, s := range srcHits {
		for _, sl := range s.re.FindAllStringIndex(text, -1) {
			for _, k := range sinkHits {
				for _, kl := range k.re.FindAllStringIndex(text, -1) {
					d := sl[0] - kl[0]
					if d < 0 {
						d = -d
					}
					if d <= 3000 {
						return true
					}
				}
			}
		}
	}
	return false
}

// sourceVars returns local variables derived from URL-controlled values.
func sourceVars(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, re := range []*regexp.Regexp{sourceAssignRe, getAssignRe} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			if v := m[1]; !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

func lineAt(text string, idx int) string {
	start := strings.LastIndex(text[:idx], "\n") + 1
	end := strings.Index(text[idx:], "\n")
	if end < 0 {
		return text[start:]
	}
	return text[start : idx+end]
}

func wordIn(line, v string) bool {
	re := regexp.MustCompile(`\b` + regexp.QuoteMeta(v) + `\b`)
	return re.MatchString(line)
}

// readUse reports whether any match of re is read as a value (not assigned to).
// This keeps `window.location.href = '/dashboard'` from counting as a source.
func readUse(text string, re *regexp.Regexp) bool {
	for _, loc := range re.FindAllStringIndex(text, -1) {
		rest := strings.TrimLeft(text[loc[1]:], " \t\r\n")
		if strings.HasPrefix(rest, "==") {
			return true
		}
		if !strings.HasPrefix(rest, "=") {
			return true
		}
	}
	return false
}

// vendorScript skips third-party bundles where sources and sinks co-occur by chance.
func vendorScript(raw string) bool {
	l := strings.ToLower(raw)
	for _, k := range []string{
		"swagger-ui", "redoc", "jquery", "bootstrap", "lodash", "underscore",
		"moment", "react", "vue", "angular", "d3", "chart", "highlight",
		"prism", "polyfill", "vendor", "runtime", "chunk", ".min.js", "bundle.min",
	} {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}

// minified reports a bundle-like script (a huge single line or very large body).
func minified(text string) bool {
	if len(text) > 300<<10 {
		return true
	}
	for _, line := range strings.Split(text, "\n") {
		if len(line) > 2000 {
			return true
		}
	}
	return false
}

func pageCandidates(routes []string, max int) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range routes {
		if len(out) >= max {
			break
		}
		if r == "" || r == "/" || !strings.HasPrefix(r, "/") {
			continue
		}
		if strings.ContainsAny(r, "?#") || assetPath(r) {
			continue
		}
		key := strings.ToLower(r)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func reproURL(pageURL, param string, hash bool) string {
	const payload = `<img src=x onerror=alert(document.domain)>`
	if hash {
		return pageURL + "#" + url.QueryEscape(payload)
	}
	u, err := url.Parse(pageURL)
	if err != nil {
		return pageURL
	}
	q := u.Query()
	q.Set(param, payload)
	u.RawQuery = q.Encode()
	return u.String()
}

func excerpts(text string, re *regexp.Regexp, max int) []string {
	var out []string
	seen := map[string]bool{}
	for _, loc := range re.FindAllStringIndex(text, -1) {
		if len(out) >= max {
			break
		}
		start := loc[0] - 80
		if start < 0 {
			start = 0
		}
		end := loc[1] + 80
		if end > len(text) {
			end = len(text)
		}
		s := strings.Join(strings.Fields(text[start:end]), " ")
		if len(s) > 220 {
			s = s[:220] + "…"
		}
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func resolve(page, ref string) string {
	pu, err := url.Parse(page)
	if err != nil {
		return ""
	}
	ru, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return pu.ResolveReference(ru).String()
}

func attrValue(re *regexp.Regexp, attrs string) string {
	if m := re.FindStringSubmatch(attrs); len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func isHTML(ct string) bool {
	l := strings.ToLower(ct)
	return strings.Contains(l, "text/html") || strings.Contains(l, "application/xhtml")
}

func masked(c *httpx.Client, resp *httpx.Response) bool {
	sig := waf.Detect(resp.Status, resp.Header, resp.Body)
	if sig.Masked() || resp.Status == 429 || resp.Status == 503 {
		c.SlowDown()
		return true
	}
	return false
}

func assetPath(p string) bool {
	l := strings.ToLower(p)
	if i := strings.LastIndexAny(l, "/?#"); i >= 0 {
		l = l[i+1:]
	}
	i := strings.LastIndex(l, ".")
	if i < 0 {
		return false
	}
	switch l[i:] {
	case ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
		".ico", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".mp3", ".pdf", ".zip":
		return true
	}
	return false
}

func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "param"
	}
	return out
}
