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
	scriptTagRe   = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	scriptSrcRe   = regexp.MustCompile(`(?i)\bsrc\s*=\s*["']([^"']+)["']`)
	handlerRe     = regexp.MustCompile(`(?is)\bon[a-z]{3,}\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))`)
	messageRe     = regexp.MustCompile(`(?i)(?:addEventListener\s*\(\s*['"]message['"]|\.onmessage\s*=)`)
	originCheckRe = regexp.MustCompile(`(?i)\.origin\b`)
)

// paramRes extracts the query parameter name a script reads, newest patterns
// first. The generic `?name=` form is a last resort for obfuscated code.
var paramRes = []*regexp.Regexp{
	regexp.MustCompile(`\.get\s*\(\s*["']([A-Za-z0-9_\-\[\]]{1,40})["']\s*\)`),
	regexp.MustCompile(`(?i)(?:getParameter|getQueryParam|getParam|queryParam|urlParam)\s*\(\s*["']([A-Za-z0-9_\-]{1,40})["']`),
	regexp.MustCompile(`[?&]([A-Za-z0-9_\-]{1,40})=`),
}

type marker struct {
	name string
	re   *regexp.Regexp
}

// URL-controlled sources.
var sources = []marker{
	{"location.search", regexp.MustCompile(`(?i)location\s*\.\s*search`)},
	{"location.hash", regexp.MustCompile(`(?i)location\s*\.\s*hash`)},
	{"location.href", regexp.MustCompile(`(?i)location\s*\.\s*href`)},
	{"location.toString", regexp.MustCompile(`(?i)location\s*\.\s*toString\s*\(`)},
	{"document.URL", regexp.MustCompile(`(?i)document\s*\.\s*URL`)},
	{"document.documentURI", regexp.MustCompile(`(?i)document\s*\.\s*documentURI`)},
	{"document.baseURI", regexp.MustCompile(`(?i)document\s*\.\s*baseURI`)},
	{"document.referrer", regexp.MustCompile(`(?i)document\s*\.\s*referrer`)},
	{"URLSearchParams", regexp.MustCompile(`(?i)\bURLSearchParams\b`)},
	{"window.name", regexp.MustCompile(`(?i)window\s*\.\s*name`)},
	{"document.location", regexp.MustCompile(`(?i)document\s*\.\s*location\b`)},
	{"window.location", regexp.MustCompile(`(?i)window\s*\.\s*location\b`)},
	{"postMessage.data", regexp.MustCompile(`(?i)addEventListener\s*\(\s*['"]message['"]`)},
}

// HTML/JS sinks. Covers assignment, insertion, code-evaluation, navigation, and
// framework bindings that bypass normal escaping.
var sinks = []marker{
	{"innerHTML", regexp.MustCompile(`(?i)\.innerHTML\s*=`)},
	{"outerHTML", regexp.MustCompile(`(?i)\.outerHTML\s*=`)},
	{"insertAdjacentHTML", regexp.MustCompile(`(?i)insertAdjacentHTML\s*\(`)},
	{"document.write", regexp.MustCompile(`(?i)document\s*\.\s*write(?:ln)?\s*\(`)},
	{"eval", regexp.MustCompile(`(?i)\beval\s*\(`)},
	{"Function", regexp.MustCompile(`(?i)\bnew\s+Function\s*\(`)},
	{"setTimeout(string)", regexp.MustCompile("(?i)\\bset(?:Timeout|Interval)\\s*\\(\\s*['\"\x60]")},
	{"srcdoc", regexp.MustCompile(`(?i)\.srcdoc\s*=`)},
	{"jQuery.html", regexp.MustCompile(`(?i)\.html\s*\(`)},
	{"jQuery.dom", regexp.MustCompile(`(?i)\.(?:append|prepend|before|after|replaceWith|wrap|wrapInner)\s*\(`)},
	{"setAttribute", regexp.MustCompile(`(?i)\.setAttribute\s*\(\s*['"](?:on[a-z]+|srcdoc|href|src|xlink:href)['"]`)},
	{"location.assign", regexp.MustCompile(`(?i)location\s*\.\s*(?:assign|replace)\s*\(`)},
	{"location.href=", regexp.MustCompile(`(?i)location\s*\.\s*href\s*=`)},
	{"window.open", regexp.MustCompile(`(?i)window\s*\.\s*open\s*\(`)},
	{"dangerouslySetInnerHTML", regexp.MustCompile(`(?i)dangerouslySetInnerHTML`)},
	{"v-html", regexp.MustCompile(`(?i)\bv-html\s*=`)},
	{"angular-innerHTML", regexp.MustCompile(`(?i)\[innerHTML\]`)},
	{"bypassSecurityTrust", regexp.MustCompile(`(?i)bypassSecurityTrust(?:Html|Script|Url|ResourceUrl)`)},
}

// Input is everything the DOM pass needs from recon.
type Input struct {
	Base       string
	UA         string
	Seed       string
	Routes     []string
	RootBody   []byte
	MaxPages   int  // 0 = 10
	MaxScripts int  // 0 = 10
	Deep       bool // mine minified app bundles + inline event handlers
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
		addFindings(analyzePage(pageURL, body, in.Deep, &scriptQueue, scriptURLs))
		// DOM mining: event-handler attributes that already tie a URL source to
		// an HTML/JS sink are client-side flows the script scan would miss.
		addFindings(analyzeHandlers(pageURL, body))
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
		tight := minified(text)
		if tight && !in.Deep {
			continue
		}
		stats.Scripts++
		addFindings(analyzeScript("external script "+ref.url, ref.page, text, tight))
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
func analyzePage(pageURL string, body []byte, deep bool, queue *[]scriptRef, seenScripts map[string]bool) []model.Finding {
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
		if strings.TrimSpace(inner) == "" {
			continue
		}
		tight := minified(inner)
		if tight && !deep {
			continue
		}
		out = append(out, analyzeScript("inline script on "+pageURL, pageURL, inner, tight)...)
	}
	return out
}

// analyzeScript runs the URL-source→sink flow analysis plus the postMessage
// origin-check heuristic.
func analyzeScript(origin, pageURL, text string, tight bool) []model.Finding {
	out := analyzeFlow(origin, pageURL, text, tight)
	out = append(out, analyzeMessages(pageURL, text)...)
	return out
}

// analyzeFlow flags a script where a URL source and an HTML/JS sink co-occur.
// tight enables minified-bundle mode: a stricter proximity window and a
// mandatory parameter extraction keep vendor-noise out.
func analyzeFlow(origin, pageURL, text string, tight bool) []model.Finding {
	scan := stripNavLiterals(text)
	var srcHits, sinkHits []marker
	for _, s := range sources {
		if needsReadUse(s.name) && !readUse(scan, s.re) {
			continue // `location.href = …` is navigation, not a source
		}
		if s.re.MatchString(scan) {
			srcHits = append(srcHits, s)
		}
	}
	for _, s := range sinks {
		if s.re.MatchString(scan) {
			sinkHits = append(sinkHits, s)
		}
	}
	if len(srcHits) == 0 || len(sinkHits) == 0 {
		return nil
	}
	limit := 3000
	if tight {
		if guessParam(scan) == "" {
			return nil
		}
		limit = 600
	}
	if !proximityOK(scan, srcHits, sinkHits, sourceVars(scan), limit) {
		return nil
	}

	param := guessParam(scan)
	if param == "" {
		param = "q"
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

// analyzeMessages flags a message-event listener that reaches an HTML/JS sink
// within a 2 KB window without an apparent event.origin check. A cross-origin
// window can deliver the payload when the listener trusts any sender.
func analyzeMessages(pageURL, text string) []model.Finding {
	if len(text) > 4<<20 {
		text = text[:4<<20]
	}
	for _, loc := range messageRe.FindAllStringIndex(text, -1) {
		end := loc[0] + 2000
		if end > len(text) {
			end = len(text)
		}
		window := text[loc[0]:end]
		if originCheckRe.MatchString(window) {
			continue
		}
		sinkName := ""
		for _, s := range sinks {
			if s.re.MatchString(window) {
				sinkName = s.name
				break
			}
		}
		if sinkName == "" {
			continue
		}
		snippet := strings.Join(strings.Fields(window), " ")
		if len(snippet) > 220 {
			snippet = snippet[:220] + "…"
		}
		return []model.Finding{{
			ID:       "dom-postmessage-" + slug(sinkName),
			Title:    "postMessage listener without origin validation reaches " + sinkName + " (CWE-346/CWE-79)",
			Severity: model.SevMedium,
			Category: "xss",
			Target:   pageURL,
			URL:      pageURL,
			Evidence: fmt.Sprintf("Page: %s\nListener: message event, no .origin check within 2 KB\nSink: %s\n\n%s",
				pageURL, sinkName, snippet),
			Repro: fmt.Sprintf("# in an authorized browser, open the page and postMessage from another window:\n"+
				"# window.open('%s').postMessage('<img src=x onerror=alert(document.domain)>','*')", pageURL),
			Description: "A message-event listener reaches an HTML/JS sink without an apparent event.origin check. " +
				"If the page accepts messages from any origin, a cross-origin window can deliver the payload. " +
				"Static analysis marks it potential; confirm in a browser.",
			Source: "arah",
		}}
	}
	return nil
}

// analyzeHandlers mines inline event-handler attributes for a source→sink flow
// that lives entirely inside the attribute, e.g.
// onload="document.body.innerHTML = location.hash".
func analyzeHandlers(pageURL string, body []byte) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}
	for _, m := range handlerRe.FindAllStringSubmatch(string(body), -1) {
		attr, value := m[0], m[2]
		if value == "" {
			value = m[3]
		}
		if value == "" {
			value = m[4]
		}
		scan := stripNavLiterals(value)
		var srcHits, sinkHits []marker
		for _, s := range sources {
			if needsReadUse(s.name) && !readUse(scan, s.re) {
				continue
			}
			if s.re.MatchString(scan) {
				srcHits = append(srcHits, s)
			}
		}
		for _, s := range sinks {
			if s.re.MatchString(scan) {
				sinkHits = append(sinkHits, s)
			}
		}
		if len(srcHits) == 0 || len(sinkHits) == 0 {
			continue
		}
		snippet := strings.Join(strings.Fields(attr), " ")
		if seen[snippet] {
			continue
		}
		seen[snippet] = true
		param := guessParam(scan)
		if param == "" {
			param = "q"
		}
		out = append(out, model.Finding{
			ID:       "dom-xss-handler-" + slug(sinkHits[0].name) + "-" + slug(param),
			Title:    "Potential DOM XSS — inline handler wires URL source to HTML sink (CWE-79)",
			Severity: model.SevMedium,
			Category: "xss",
			Target:   pageURL,
			URL:      reproURL(pageURL, param, containsName(srcHits, "location.hash")),
			Evidence: fmt.Sprintf("Page: %s\nHandler: %s\nSources: %s\nSinks: %s\n",
				pageURL, snippet, markerNames(srcHits), markerNames(sinkHits)),
			Repro: fmt.Sprintf("# open in an authorized browser and inspect the handler:\n# %s", pageURL),
			Description: "An inline event-handler attribute reads a URL-controlled source and writes it " +
				"into an HTML/JS sink. These flows never reach the server, so only DOM mining can see them. " +
				"Confirm execution in a browser.",
			Source: "arah",
		})
	}
	return out
}

// ---- helpers ----

var (
	// Variables assigned directly from a URL-controlled source.
	sourceAssignRe = regexp.MustCompile(`(?i)(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*(?:URLSearchParams|location\s*\.\s*(?:search|hash|href|toString)|document\s*\.\s*(?:URL|documentURI|baseURI|referrer|location)|window\s*\.\s*(?:name|location))`)
	// Variables derived via a params.get('x') call.
	getAssignRe = regexp.MustCompile(`(?i)(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*[A-Za-z_$][\w$]*\s*\.\s*get\s*\(`)
)

func markerNames(ms []marker) string {
	names := make([]string, 0, len(ms))
	for _, m := range ms {
		names = append(names, m.name)
	}
	return strings.Join(names, ", ")
}

func containsName(ms []marker, name string) bool {
	for _, m := range ms {
		if m.name == name {
			return true
		}
	}
	return false
}

// proximityOK requires a plausible flow, not just co-occurrence in one file:
// a source-derived variable appears on a sink line, or source and sink are
// within limit bytes of each other.
func proximityOK(text string, srcHits, sinkHits []marker, vars []string, limit int) bool {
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
					if d <= limit {
						return true
					}
				}
			}
		}
	}
	return false
}

// needsReadUse marks property sources whose regex also matches a navigation
// assignment (`location.href = …`), which is a sink, not a source.
func needsReadUse(name string) bool {
	switch name {
	case "location.href", "document.location", "window.location":
		return true
	}
	return false
}

// guessParam returns the first plausible query parameter name read by text, or
// "" when none is found.
func guessParam(text string) string {
	for _, re := range paramRes {
		if m := re.FindStringSubmatch(text); len(m) > 1 {
			return m[1]
		}
	}
	return ""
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

var (
	navHrefLiteralRe   = regexp.MustCompile(`(?i)location\s*(?:\.\s*href)?\s*=\s*['"][^'"]*['"]`)
	navMethodLiteralRe = regexp.MustCompile(`(?i)location\s*\.\s*(?:assign|replace)\s*\(\s*['"][^'"]*['"]\s*\)`)
)

// stripNavLiterals blanks fixed navigation (`location.href = '/dashboard'`,
// `location.assign('/x')`) so it cannot masquerade as a URL source. Dynamic
// assignments (`location.href = location.hash`) are left intact.
func stripNavLiterals(text string) string {
	text = navHrefLiteralRe.ReplaceAllString(text, " ")
	return navMethodLiteralRe.ReplaceAllString(text, " ")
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
