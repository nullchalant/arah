// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package jsmap runs ARAH's JS surface pass: it enumerates same-host bundles,
// detects publicly served source maps, extracts sourcesContent into the run
// directory, and maps endpoints, client routes, feature flags and redacted
// credential candidates. It is GET-only, scope-locked, and never executes the
// downloaded JavaScript.
package jsmap

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nullchalant/arah/internal/httpx"
	"github.com/nullchalant/arah/internal/model"
	"github.com/nullchalant/arah/internal/ui"
	"github.com/nullchalant/arah/internal/waf"
)

// Input is everything the JS pass needs from recon.
type Input struct {
	Base        string
	RootBody    []byte
	Seed        string
	MaxScripts  int   // 0 = 20
	MaxMaps     int   // 0 = 5
	MaxMapBytes int64 // 0 = 32 MiB
	OutDir      string
	Extract     bool
	UI          *ui.UI
}

// Stats summarises one JS pass.
type Stats struct {
	Bundles    int
	Maps       int
	Sources    int
	FirstParty int
	Endpoints  int
	Routes     int
	Flags      int
	Secrets    int
	Skipped    int
}

var (
	scriptTagRe  = regexp.MustCompile(`(?is)<script\b([^>]*)>`)
	scriptSrcRe  = regexp.MustCompile(`(?i)\bsrc\s*=\s*["']([^"']+)["']`)
	mapCommentRe = regexp.MustCompile(`(?i)sourceMappingURL\s*=\s*([^\s"']+)`)
	endpointRe   = regexp.MustCompile("[\"'\x60](/(?:api|v[0-9]+|graphql|rest|internal)/[A-Za-z0-9_./{}$:-]{2,120})")
	routeRe      = regexp.MustCompile("(?i)\\bpath\\s*:\\s*[\"'\x60]([^\"'\x60]{1,120})[\"'\x60]")
	flagRe       = regexp.MustCompile(`(?i)(?:features|flags)\s*(?:\?\.)?\s*\[\s*["']([a-z0-9][a-z0-9-]{2,40})["']\s*\]`)
	queryParamRe = regexp.MustCompile(`[?&]([A-Za-z0-9_\-\[\]]{1,40})=`)
	getParamRe   = regexp.MustCompile(`\.(?:get|append|set|delete|has)\(\s*["']([A-Za-z0-9_\-\[\]]{1,40})["']\s*\)`)
	paramsObjRe  = regexp.MustCompile(`(?i)\bparams\s*:\s*\{([^}]{0,500})\}`)
	objKeyRe     = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]{1,40})\s*:`)
	dollarSegRe  = regexp.MustCompile(`\$\{[^}]{1,40}\}`)
	braceSegRe   = regexp.MustCompile(`\{[^}]{1,40}\}`)
	colonSegRe   = regexp.MustCompile(`(^|/):[A-Za-z_][A-Za-z0-9_]*`)
)

// secretPatterns are deliberately narrow to keep the signal high. Hits are
// reported as redacted candidates, never as validated credentials.
type secretPattern struct {
	kind   string
	re     *regexp.Regexp
	strong bool
	group  int
}

var secretPatterns = []secretPattern{
	{"aws-access-key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`), true, 0},
	{"private-key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`), true, 0},
	{"github-token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}`), true, 0},
	{"slack-token", regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`), true, 0},
	{"stripe-live-key", regexp.MustCompile(`sk_live_[0-9A-Za-z]{20,}`), true, 0},
	{"google-api-key", regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`), false, 0},
	{"sas-token", regexp.MustCompile(`(?i)\bsig=[A-Za-z0-9%]{20,}`), false, 0},
	{"directline-secret", regexp.MustCompile(`(?i)botframework\.com/embed/[^"'\s]+[?&]s=([A-Za-z0-9._-]{20,})`), true, 1},
}

// Run performs the JS surface pass. GET-only; no payloads, no execution.
func Run(c *httpx.Client, in Input) ([]model.Finding, Stats, *model.JSSurface) {
	u := in.UI
	phase := func(name, desc string) {
		if u != nil {
			u.Phase(name, desc)
		}
	}
	hit := func(f model.Finding) {
		if u != nil {
			u.Hit(f.Severity, f.Title, f.URL)
		}
	}

	if in.MaxScripts <= 0 {
		in.MaxScripts = 20
	}
	if in.MaxScripts > 100 {
		in.MaxScripts = 100
	}
	if in.MaxMaps <= 0 {
		in.MaxMaps = 5
	}
	if in.MaxMaps > 20 {
		in.MaxMaps = 20
	}
	if in.MaxMapBytes <= 0 {
		in.MaxMapBytes = 32 << 20
	}

	phase("JS SURFACE", "bundles · source maps · endpoints · credential candidates")

	var (
		findings []model.Finding
		stats    Stats
		surface  = &model.JSSurface{}
	)

	host := hostOf(in.Base)
	scripts, skipped := collectScripts(in.Base, host, string(in.RootBody), in.Seed, c)
	stats.Skipped = skipped
	surface.SkippedHosts = skipped
	if len(scripts) == 0 {
		if u != nil {
			u.Info("js: no same-host script tags found")
		}
		return nil, stats, surface
	}
	if len(scripts) > in.MaxScripts {
		scripts = scripts[:in.MaxScripts]
	}

	endpoints := map[string]bool{}
	routes := map[string]bool{}
	flags := map[string]bool{}
	params := map[string]bool{}
	var hints []model.JSSecretHint
	seenHints := map[string]bool{}
	seenMap := map[string]bool{}

	for i, jsURL := range scripts {
		if u != nil {
			u.Bar(i, len(scripts), "js "+shortURL(jsURL))
		}
		resp, err := c.Get(jsURL)
		if err != nil || resp == nil || resp.Status != 200 || masked(c, resp) {
			continue
		}
		stats.Bundles++
		b := model.JSBundle{URL: jsURL, Status: resp.Status, Size: len(resp.Body)}
		text := string(resp.Body)

		// Always mine the bundle text; it is available even without a map.
		analyzeText(text, endpoints, routes, flags, params)

		mapURL := detectMapURL(jsURL, text, resp.Header.Get("SourceMap"))
		if mapURL == "" && stats.Maps < in.MaxMaps && strings.HasSuffix(strings.ToLower(pathOf(jsURL)), ".js") {
			mapURL = jsURL + ".map"
		}
		if mapURL != "" {
			if !c.InScope(mapURL) {
				b.Note = "source map is out of scope"
				surface.SkippedHosts++
			} else if seenMap[mapURL] {
				b.Note = "duplicate source map"
			} else {
				b.MapURL = mapURL
				if mr, merr := c.GetLimit(mapURL, in.MaxMapBytes); merr == nil && mr != nil {
					b.MapStatus = mr.Status
					b.MapSize = int64(len(mr.Body))
					if mr.Status == 200 {
						if mr.Truncated {
							b.Note = fmt.Sprintf("map exceeds %d MiB cap", in.MaxMapBytes>>20)
						} else if srcs, contents, perr := parseMap(mr.Body); perr != nil {
							b.Note = "map is not valid JSON: " + perr.Error()
						} else {
							seenMap[mapURL] = true
							stats.Maps++
							b.Sources = len(srcs)
							for _, s := range srcs {
								if firstParty(s) {
									b.FirstParty++
								}
							}
							stats.Sources += len(srcs)
							stats.FirstParty += b.FirstParty

							if in.Extract && in.OutDir != "" {
								dir := filepath.Join(in.OutDir, "js-src", slug(baseName(jsURL)))
								if written, err := extractSources(dir, srcs, contents); err == nil && written > 0 {
									b.ExtractedDir = dir
									surface.SourcesDir = filepath.Join(in.OutDir, "js-src")
								}
							}

							for idx := range srcs {
								if idx < len(contents) && contents[idx] != "" {
									analyzeText(contents[idx], endpoints, routes, flags, params)
								}
							}
							hints = appendHints(hints, seenHints, scanSecrets(srcs, contents)...)

							f := mapFinding(b, srcs)
							findings = append(findings, f)
							hit(f)
						}
					}
				} else if merr != nil {
					b.Note = merr.Error()
				}
			}
		}
		// Source files (from the map) win the dedupe over the minified bundle:
		// they carry a useful path and line for the report.
		hints = appendHints(hints, seenHints, scanText(text, jsURL)...)
		surface.Bundles = append(surface.Bundles, b)
	}

	if len(hints) > 0 {
		f := secretFinding(hints, surface.SourcesDir)
		findings = append(findings, f)
		hit(f)
		stats.Secrets = len(hints)
	}

	surface.Endpoints = sortedKeys(endpoints, 200)
	surface.Routes = sortedKeys(routes, 100)
	surface.Flags = sortedKeys(flags, 50)
	surface.Params = sortedKeys(params, 50)
	surface.SecretHints = hints
	stats.Endpoints = len(surface.Endpoints)
	stats.Routes = len(surface.Routes)
	stats.Flags = len(surface.Flags)

	if in.OutDir != "" && len(surface.Bundles) > 0 {
		if jb, err := json.MarshalIndent(surface, "", "  "); err == nil {
			_ = os.MkdirAll(in.OutDir, 0o755)
			_ = os.WriteFile(filepath.Join(in.OutDir, "jssurface.json"), jb, 0o644)
		}
	}

	if u != nil {
		u.OK("js: %d bundle(s) · %d map(s) · %d source(s) (%d first-party) · %d endpoint(s) · %d flag(s)",
			stats.Bundles, stats.Maps, stats.Sources, stats.FirstParty, stats.Endpoints, stats.Flags)
		if len(hints) > 0 {
			u.Warn("js: %d credential candidate(s) — review extracted sources; do not replay out of scope", len(hints))
		}
	}
	return findings, stats, surface
}

// collectScripts resolves same-host <script src> values from the root and seed
// pages. Third-party scripts are counted and skipped.
func collectScripts(base, host, rootBody, seed string, c *httpx.Client) ([]string, int) {
	seen := map[string]bool{}
	var out []string
	skipped := 0
	add := func(page, body string) {
		for _, m := range scriptTagRe.FindAllStringSubmatch(body, -1) {
			src := attrValue(scriptSrcRe, m[1])
			if src == "" {
				continue
			}
			abs := resolve(page, src)
			if abs == "" {
				continue
			}
			pu, err := url.Parse(abs)
			if err != nil {
				continue
			}
			if strings.ToLower(pu.Hostname()) != host {
				skipped++
				continue
			}
			if seen[abs] {
				continue
			}
			seen[abs] = true
			out = append(out, abs)
		}
	}
	add(base+"/", rootBody)
	if seed != "" && seed != base && seed != base+"/" {
		if resp, err := c.Get(seed); err == nil && resp.Status == 200 {
			add(seed, string(resp.Body))
		}
	}
	return out, skipped
}

// detectMapURL finds a sourceMappingURL comment (last one wins) or the
// SourceMap response header, and resolves it against the bundle URL.
func detectMapURL(bundleURL, body, header string) string {
	if header != "" {
		return resolve(bundleURL, header)
	}
	tail := body
	if len(tail) > 2000 {
		tail = tail[len(tail)-2000:]
	}
	all := mapCommentRe.FindAllStringSubmatch(tail, -1)
	if len(all) == 0 {
		return ""
	}
	return resolve(bundleURL, all[len(all)-1][1])
}

// parseMap decodes a v3 source map and returns its sources and contents.
func parseMap(data []byte) ([]string, []string, error) {
	var m struct {
		Version        int      `json:"version"`
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, nil, err
	}
	if m.Version != 3 {
		return nil, nil, fmt.Errorf("unsupported source map version %d", m.Version)
	}
	return m.Sources, m.SourcesContent, nil
}

// analyzeText collects API paths, client routes, feature-flag names and
// parameter names from a bundle or one reconstructed source file.
func analyzeText(text string, endpoints, routes, flags, params map[string]bool) {
	for _, m := range endpointRe.FindAllStringSubmatch(text, -1) {
		ep := strings.TrimRight(m[1], ".,;)]}")
		if i := strings.IndexAny(ep, "?#"); i >= 0 {
			ep = ep[:i]
		}
		if len(ep) >= 4 {
			endpoints[ep] = true
		}
	}
	for _, m := range routeRe.FindAllStringSubmatch(text, -1) {
		r := strings.TrimSpace(m[1])
		if r == "" || strings.Contains(r, "://") || strings.HasPrefix(r, "//") ||
			strings.HasPrefix(strings.ToLower(r), "javascript:") {
			continue
		}
		routes[r] = true
	}
	for _, m := range flagRe.FindAllStringSubmatch(text, -1) {
		flags[m[1]] = true
	}
	if params == nil {
		return
	}
	for _, m := range queryParamRe.FindAllStringSubmatch(text, -1) {
		params[m[1]] = true
	}
	for _, m := range getParamRe.FindAllStringSubmatch(text, -1) {
		params[m[1]] = true
	}
	for _, m := range paramsObjRe.FindAllStringSubmatch(text, -1) {
		for _, k := range objKeyRe.FindAllStringSubmatch(m[1], -1) {
			if !reservedKey(k[1]) {
				params[k[1]] = true
			}
		}
	}
}

// reservedKey filters object keys that are JS/library noise rather than API
// parameter names.
func reservedKey(k string) bool {
	switch strings.ToLower(k) {
	case "headers", "method", "body", "data", "params", "url", "type", "id",
		"name", "value", "key", "length", "toString", "constructor":
		return true
	}
	return false
}

// ProbePaths converts JS-discovered endpoints into same-host probe paths for
// the active checks. Template segments ({id}, ${id}, :id) become "1"; assets,
// wildcards and over-long paths are dropped. Bounded by max.
func ProbePaths(endpoints []string, max int) []string {
	if max <= 0 {
		max = 100
	}
	seen := map[string]bool{}
	var out []string
	for _, ep := range endpoints {
		p, ok := normalizeProbePath(ep)
		if !ok {
			continue
		}
		key := strings.ToLower(p)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
		if len(out) >= max {
			break
		}
	}
	return out
}

// ProbeURLs is ProbePaths joined to base (same-host URLs for the reflection
// harvest).
func ProbeURLs(base string, endpoints []string, max int) []string {
	paths := ProbePaths(endpoints, max)
	out := make([]string, 0, len(paths))
	b := strings.TrimRight(base, "/")
	for _, p := range paths {
		out = append(out, b+p)
	}
	return out
}

func normalizeProbePath(ep string) (string, bool) {
	ep = strings.TrimSpace(ep)
	if i := strings.IndexAny(ep, "?#"); i >= 0 {
		ep = ep[:i]
	}
	if ep == "" || !strings.HasPrefix(ep, "/") || strings.ContainsAny(ep, "* \t") || len(ep) > 150 {
		return "", false
	}
	ep = dollarSegRe.ReplaceAllString(ep, "1")
	ep = braceSegRe.ReplaceAllString(ep, "1")
	ep = colonSegRe.ReplaceAllString(ep, "${1}1")
	if ep == "/" || ep == "" || assetProbe(ep) {
		return "", false
	}
	return ep, true
}

// assetProbe drops static assets so the checker does not spend probes on them.
func assetProbe(p string) bool {
	l := strings.ToLower(p)
	if i := strings.LastIndex(l, "/"); i >= 0 {
		l = l[i+1:]
	}
	if i := strings.LastIndex(l, "."); i >= 0 {
		switch l[i:] {
		case ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
			".webp", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm",
			".mp3", ".pdf", ".zip":
			return true
		}
	}
	return false
}

// scanSecrets reports narrow credential candidates with file/line context.
func scanSecrets(sources, contents []string) []model.JSSecretHint {
	var out []model.JSSecretHint
	for i, src := range sources {
		if i >= len(contents) || contents[i] == "" {
			continue
		}
		out = append(out, scanText(contents[i], src)...)
	}
	return out
}

func scanText(text, file string) []model.JSSecretHint {
	var out []model.JSSecretHint
	for _, p := range secretPatterns {
		for _, m := range p.re.FindAllStringSubmatchIndex(text, -1) {
			val := ""
			if p.group > 0 && 2*p.group+1 < len(m) {
				val = text[m[2*p.group]:m[2*p.group+1]]
			} else {
				val = text[m[0]:m[1]]
			}
			out = append(out, model.JSSecretHint{
				Kind:     p.kind,
				File:     file,
				Line:     lineOf(text, m[0]),
				Redacted: redact(val),
			})
		}
	}
	return out
}

func appendHints(dst []model.JSSecretHint, seen map[string]bool, hints ...model.JSSecretHint) []model.JSSecretHint {
	for _, h := range hints {
		key := h.Kind + "|" + h.Redacted
		if seen[key] {
			continue
		}
		seen[key] = true
		dst = append(dst, h)
		if len(dst) >= 25 {
			break
		}
	}
	return dst
}

// mapFinding builds the source-map exposure finding.
func mapFinding(b model.JSBundle, sources []string) model.Finding {
	sample := make([]string, 0, 5)
	for _, s := range sources {
		if firstParty(s) {
			sample = append(sample, s)
			if len(sample) == 5 {
				break
			}
		}
	}
	ev := fmt.Sprintf("Map: %s\nStatus: %d · %d bytes\nSources: %d total · %d first-party\n",
		b.MapURL, b.MapStatus, b.MapSize, b.Sources, b.FirstParty)
	if b.ExtractedDir != "" {
		ev += "Extracted: " + b.ExtractedDir + "\n"
	}
	if len(sample) > 0 {
		ev += "Sample: " + strings.Join(sample, ", ") + "\n"
	}
	ev += "\nCWE-538: sensitive information (full application source, configuration and " +
		"internal endpoints) is stored in an externally accessible file and served without authentication."

	return model.Finding{
		ID:       "js-sourcemap-" + slug(baseName(b.URL)),
		Title:    "Public source map exposes application source (CWE-538)",
		Severity: model.SevLow,
		Category: "disclosure",
		Target:   b.URL,
		URL:      b.MapURL,
		Evidence: ev,
		Repro: fmt.Sprintf("# map is served to unauthenticated clients:\n"+
			"curl -sI '%s' | head -10\n"+
			"curl -s '%s' -o map.json\n"+
			"python3 -c 'import json;d=json.load(open(\"map.json\"));print(len(d[\"sources\"]), bool(d.get(\"sourcesContent\")))'",
			safeQuote(b.MapURL), safeQuote(b.MapURL)),
		Description: "The production bundle references a source map that is publicly downloadable. Its " +
			"sourcesContent yields the original TypeScript/JavaScript, environment configuration and API " +
			"inventory. Severity is low on its own; it becomes an impact multiplier when the source exposes " +
			"credentials, internal hosts, or client-side trust boundaries that are not enforced server-side.",
		Source: "arah",
	}
}

// secretFinding aggregates redacted credential candidates into one finding.
func secretFinding(hints []model.JSSecretHint, sourcesDir string) model.Finding {
	sev := model.SevLow
	var ev strings.Builder
	for i, h := range hints {
		if i >= 12 {
			break
		}
		strong := false
		for _, p := range secretPatterns {
			if p.kind == h.Kind && p.strong {
				strong = true
				break
			}
		}
		if strong {
			sev = model.SevMedium
		}
		fmt.Fprintf(&ev, "- %s at %s:%d — %s\n", h.Kind, h.File, h.Line, h.Redacted)
	}
	ev.WriteString("\nCandidates only: validity was not checked and no credential was replayed. ")
	ev.WriteString("Values are redacted; verify impact only within the program scope.")
	if sourcesDir != "" {
		ev.WriteString("\nExtracted sources: " + sourcesDir)
	}
	return model.Finding{
		ID:       "js-credential-candidate",
		Title:    "Hardcoded credential candidate in client-side JavaScript (CWE-798)",
		Severity: sev,
		Category: "secret",
		Target:   hints[0].File,
		URL:      hints[0].File,
		Evidence: ev.String(),
		Repro: "# review the extracted source and the public bundle; do not replay an out-of-scope credential\n" +
			"grep -rn 'AKIA\\|BEGIN .*PRIVATE KEY\\|gh[pousr]_\\|xox\\|sk_live_\\|botframework.com/embed' js-src/",
		Description: "Client-side code contains pattern-matching credential material. Public identifiers " +
			"(OAuth client IDs, tenant IDs) are excluded. A strong pattern (cloud key, private key, bot " +
			"channel secret) is reported at medium because it may grant access to a service when the map " +
			"and bundle are publicly served.",
		Source: "arah",
	}
}

// extractSources writes sourcesContent under dir, skipping dependencies and
// unsupported paths. It returns the number of files written.
func extractSources(dir string, sources, contents []string) (int, error) {
	const (
		maxFiles = 500
		maxBytes = 64 << 20
	)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return 0, err
	}
	written := 0
	var total int64
	for i, src := range sources {
		if written >= maxFiles || total >= maxBytes {
			break
		}
		if i >= len(contents) || contents[i] == "" || !firstParty(src) {
			continue
		}
		name := safeName(src)
		if name == "" {
			continue
		}
		dest := filepath.Join(dir, name)
		if !strings.HasPrefix(filepath.Clean(dest), filepath.Clean(dir)+string(os.PathSeparator)) {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			continue
		}
		if err := os.WriteFile(dest, []byte(contents[i]), 0o644); err != nil {
			continue
		}
		written++
		total += int64(len(contents[i]))
	}
	return written, nil
}

// ---- helpers ----

func firstParty(src string) bool {
	return !strings.Contains(src, "node_modules") &&
		!strings.HasPrefix(src, "../webpack") &&
		!strings.HasPrefix(src, "webpack/runtime")
}

// safeName mirrors the extraction script: strip the webpack prefix, drop dot
// segments and unsafe characters, and never return a traversal path.
func safeName(src string) string {
	s := strings.ReplaceAll(src, "webpack://", "")
	s = regexp.MustCompile(`^[^/]+/\./`).ReplaceAllString(s, "")
	s = strings.TrimLeft(s, "/")
	parts := strings.Split(s, "/")
	kept := parts[:0]
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			continue
		}
		kept = append(kept, p)
	}
	s = strings.Join(kept, "/")
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '_', r == '.', r == '/', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return strings.TrimLeft(b.String(), "/")
}

func redact(s string) string {
	if len(s) <= 12 {
		return "***"
	}
	return s[:6] + "…" + s[len(s)-4:]
}

func sortedKeys(m map[string]bool, max int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) > max {
		out = out[:max]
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

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func pathOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Path
}

func baseName(raw string) string {
	p := pathOf(raw)
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[i+1:]
	}
	if p == "" {
		return "bundle"
	}
	return p
}

func shortURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	p := u.Path
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[i+1:]
	}
	if len(p) > 40 {
		p = p[:37] + "…"
	}
	return p
}

func safeQuote(raw string) string {
	return strings.ReplaceAll(raw, "'", "%27")
}

func lineOf(text string, idx int) int {
	if idx > len(text) {
		idx = len(text)
	}
	return strings.Count(text[:idx], "\n") + 1
}

func masked(c *httpx.Client, resp *httpx.Response) bool {
	if resp == nil {
		return true
	}
	sig := waf.Detect(resp.Status, resp.Header, resp.Body)
	if sig.Masked() || resp.Status == 429 || resp.Status == 503 {
		c.SlowDown()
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
		return "js"
	}
	return out
}
