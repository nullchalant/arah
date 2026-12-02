// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// ARAH — Adaptive Recon & Assessment Harness (created by nullchalant).
//
// Single-target recon, tech-detect, detection checks, PoC.
//
// Usage:
//
//	arah -u https://target.example --authorized
//
// Guardrails: scope-locked to one host, rate-limited, GET-only by default,
// every finding carries a copy-paste repro command. Optional nuclei hybrid.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/nullchalant/arah/internal/checks"
	"github.com/nullchalant/arah/internal/domxss"
	"github.com/nullchalant/arah/internal/gf"
	"github.com/nullchalant/arah/internal/httpx"
	"github.com/nullchalant/arah/internal/journal"
	"github.com/nullchalant/arah/internal/jsmap"
	"github.com/nullchalant/arah/internal/model"
	"github.com/nullchalant/arah/internal/nuclei"
	"github.com/nullchalant/arah/internal/recon"
	"github.com/nullchalant/arah/internal/reflect"
	"github.com/nullchalant/arah/internal/report"
	"github.com/nullchalant/arah/internal/ui"
	"github.com/nullchalant/arah/internal/wordlists"
)

const (
	version   = "0.13.0"
	name      = "ARAH"
	expanded  = "Adaptive Recon & Assessment Harness"
	author    = "nullchalant"
	repo      = "github.com/nullchalant/arah"
	defaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

func main() {
	var (
		target     = flag.String("u", "", "target URL or host (path/query is used as a seed endpoint)")
		rate       = flag.Int("rate", 3, "max requests/sec")
		sev        = flag.String("severity", "medium,high,critical", "nuclei severities to run")
		useNuclei  = flag.Bool("nuclei", true, "run nuclei if installed (hybrid mode)")
		authorized = flag.Bool("authorized", false, "confirm authorization; enables active GET checks")
		outdir     = flag.String("o", "", "output dir (default ./arah-out/<host>)")
		uaFlag     = flag.String("ua", "", "custom User-Agent")
		uaFile     = flag.String("ua-file", "", "file with User-Agent candidates (one per line); picks one per run")
		uaRandom   = flag.Bool("ua-random", false, "use a random browser User-Agent from the built-in pool")
		proxyFlag  = flag.String("proxy", "", "proxy for anonymity: http://host:port or socks5://user:pass@host:port")
		timeoutSec = flag.Int("timeout", 25, "per-request timeout in seconds")
		retries    = flag.Int("retries", 1, "retry count on network errors")
		cookieFlag = flag.String("cookie", "", "Cookie header value (e.g. for authenticated checks)")
		insecure   = flag.Bool("insecure", true, "skip TLS certificate verification")
		threads    = flag.Int("threads", 0, "nuclei concurrency (-c); 0 = nuclei default")
		silent     = flag.Bool("silent", false, "suppress banner + summary (still writes report)")
		jsonOut    = flag.Bool("json", false, "print the report JSON to stdout")
		minSev     = flag.String("min-severity", "info", "minimum severity written to the report (info|low|medium|high|critical)")
		failOn     = flag.String("fail-on", "", "exit code 2 when a finding at/above this severity exists (info|low|medium|high|critical)")
		sarifOut   = flag.Bool("sarif", false, "write report.sarif (SARIF 2.1.0)")
		subsFlag   = flag.Bool("submissions", true, "write per-finding bug-bounty submission drafts to <out>/submissions/")
		subsMin    = flag.String("submissions-min", "low", "minimum severity for submission drafts (info|low|medium|high|critical)")
		program    = flag.String("program", "", "program name shown in the report and submissions")
		journalArg = flag.String("journal", "", "unknowns journal path (default <out>/journal.json; 'off' disables)")
		journalMax = flag.Int("journal-max", 300, "max journal entries (10-2000)")
		noColor    = flag.Bool("no-color", false, "disable ANSI colours in the live UI")
		maxProbes  = flag.Int("max-probes", 120, "hard cap on probe paths per run (10-1000)")
		soft404    = flag.Bool("soft404", true, "suppress wildcard/catch-all probe responses using a random-path baseline")
		surface    = flag.Bool("surface", true, "run the reflection pass (open redirect + reflected XSS) with -authorized")
		xssMode    = flag.Bool("xss", false, "XSS-focused pass: discover params on paths (common names + GAU URLs), XSS proofs only")
		gauFlag    = flag.Bool("gau", false, "collect historical URLs with the local gau binary (if installed)")
		crawlPages = flag.Int("crawl-pages", 5, "pages to crawl for links/forms in the reflection pass (1-50)")
		maxParams  = flag.Int("max-params", 40, "max parameterized endpoints probed by the reflection pass (5-200)")
		payloads   = flag.String("payloads", "off", "opt-in XSS payload ladder: off|basic|advanced (needs -authorized)")
		maxPayload = flag.Int("max-payloads", 6, "max payloads per confirmed reflection context (1-50)")
		domxssFlag = flag.Bool("domxss", true, "static DOM-XSS check: URL sources → HTML sinks in JS (needs -authorized)")
		domDeep    = flag.Bool("domxss-deep", false, "deep DOM mining: minified app bundles + inline event handlers (needs -authorized)")
		domScripts = flag.Int("domxss-scripts", 10, "max external scripts analysed by the DOM pass (1-100)")
		jsFlag     = flag.Bool("js", true, "JS surface pass: bundles, public source maps, endpoints, credential candidates (needs -authorized)")
		jsScripts  = flag.Int("js-scripts", 20, "max same-host JS bundles analysed by the JS pass (1-100)")
		jsMaps     = flag.Int("js-maps", 5, "max source maps downloaded by the JS pass (1-20)")
		jsMaxMB    = flag.Int("js-max-mb", 32, "per-map download cap in MiB (1-128)")
		jsExtract  = flag.Bool("js-extract", true, "extract source-map sourcesContent to <out>/js-src/")
		gfFlag     = flag.String("gf", "", "GF-style pattern filter for reflection endpoints: comma list or 'list'")
		showVer    = flag.Bool("version", false, "print version and exit")
		doUpdate   = flag.Bool("update", false, "self-update via go install github.com/nullchalant/arah@latest")
	)
	var urlFiles, paramFiles, payloadFiles []string
	flag.Func("urls", "GAU/waybackurls/katana URL list file, one URL per line ('-' = stdin, repeatable)", func(v string) error {
		urlFiles = append(urlFiles, v)
		return nil
	})
	flag.Func("param-words", "parameter-name file for discovery, one per line (repeatable)", func(v string) error {
		paramFiles = append(paramFiles, v)
		return nil
	})
	flag.Func("payload-file", "custom XSS payloads, one per line ({{TOKEN}} substituted; repeatable)", func(v string) error {
		payloadFiles = append(payloadFiles, v)
		return nil
	})
	var wordFiles []string
	flag.Func("wordlist", "extra probe paths file, one per line, '#' comments (repeatable)", func(v string) error {
		wordFiles = append(wordFiles, v)
		return nil
	})
	hdrs := map[string]string{}
	flag.Func("header", "extra header 'Key: Value' (repeatable; sent to checks AND nuclei)", func(v string) error {
		if strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("header must not contain newlines")
		}
		i := strings.Index(v, ":")
		if i <= 0 {
			return fmt.Errorf("header must be 'Key: Value'")
		}
		hdrs[strings.TrimSpace(v[:i])] = strings.TrimSpace(v[i+1:])
		return nil
	})
	flag.Usage = usage
	flag.Parse()

	if *showVer {
		fmt.Printf("%s v%s — %s (%s)\n", name, version, expanded, repo)
		return
	}

	if *doUpdate {
		if err := selfUpdate(); err != nil {
			fmt.Fprintln(os.Stderr, "update failed:", err)
			os.Exit(1)
		}
		return
	}

	if strings.EqualFold(strings.TrimSpace(*gfFlag), "list") {
		for _, r := range gf.Describe() {
			fmt.Printf("%-18s %s\n", r.Name, r.Desc)
		}
		return
	}

	if *target == "" {
		flag.Usage()
		os.Exit(2)
	}
	base, host, seed, err := normalize(*target)
	if err != nil {
		fmt.Println("bad target:", err)
		os.Exit(2)
	}
	if *outdir == "" {
		*outdir = "arah-out/" + sanitizeHost(host)
	}

	// Live UI: keep stdout pure JSON by rendering progress on stderr.
	out := os.Stdout
	if *jsonOut {
		out = os.Stderr
	}
	tty := ui.IsTTY(out)
	prog := ui.New(ui.Config{
		Enabled:  !*silent,
		Color:    tty && !*noColor && os.Getenv("NO_COLOR") == "",
		Animated: tty,
		Out:      out,
	})
	defer prog.Finish()

	// CI reporting controls: severity filter, failure threshold, SARIF output.
	minRank := severityRank(*minSev)
	if minRank == 0 {
		prog.Warn("min-severity: unknown %q (use info|low|medium|high|critical) — defaulting to info", *minSev)
		minRank = 1
		*minSev = "info"
	}
	failRank := 0
	if strings.TrimSpace(*failOn) != "" {
		failRank = severityRank(*failOn)
		if failRank == 0 {
			prog.Warn("fail-on: unknown %q (use info|low|medium|high|critical) — disabled", *failOn)
		}
	}
	subsRank := severityRank(*subsMin)
	if subsRank == 0 {
		prog.Warn("submissions-min: unknown %q (use info|low|medium|high|critical) — defaulting to low", *subsMin)
		subsRank = model.SevLow.Rank()
		*subsMin = "low"
	}
	subsSeverity := model.Severity(strings.ToLower(*subsMin))
	if *journalMax < 10 {
		*journalMax = 10
	}
	if *journalMax > 2000 {
		*journalMax = 2000
	}
	journalOn := !strings.EqualFold(strings.TrimSpace(*journalArg), "off")
	journalPath := strings.TrimSpace(*journalArg)
	if journalPath == "" {
		journalPath = filepath.Join(*outdir, "journal.json")
	}
	var jr *journal.Store
	if journalOn {
		var jerr error
		jr, jerr = journal.Load(journalPath, *journalMax)
		if jerr != nil {
			prog.Warn("journal: %v — starting a new journal", jerr)
			jr = journal.New(journalPath, *journalMax)
		}
	}

	// Resolve User-Agent: -ua > -ua-file > -ua-random > built-in default.
	ua := *uaFlag
	if ua == "" && *uaFile != "" {
		list, uerr := httpx.LoadUAFile(*uaFile)
		if uerr != nil {
			prog.Warn("ua-file: %v — using default UA", uerr)
		} else if len(list) == 0 {
			prog.Warn("ua-file: %q has no usable entries — using default UA", *uaFile)
		}
		ua = httpx.RandomFrom(list)
	}
	if ua == "" && *uaRandom {
		ua = httpx.RandomUA()
	}
	if ua == "" {
		ua = defaultUA
	}
	// A User-Agent supplied via -header is what httpx actually sends; make it
	// the effective UA so nuclei and the banner stay consistent.
	if v := headerValue(hdrs, "User-Agent"); v != "" {
		ua = v
		if uaLooksMalformed(v) {
			prog.Warn("header User-Agent looks malformed — use a full browser/identifier UA")
		}
	}
	badUA := *uaFlag != "" && uaLooksMalformed(*uaFlag)

	// Custom probe paths (repeatable -wordlist); built-ins stay the default.
	var extraPaths []string
	for _, f := range wordFiles {
		ps, lerr := wordlists.LoadFile(f)
		if lerr != nil {
			prog.Warn("wordlist %q: %v", f, lerr)
			continue
		}
		if len(ps) == 0 {
			prog.Warn("wordlist %q: no valid paths (lines must start with '/')", f)
			continue
		}
		extraPaths = append(extraPaths, ps...)
	}

	// GAU-style URL feed: -urls files (+ optional local gau binary).
	var feedURLs []string
	for _, f := range urlFiles {
		if f == "-" {
			prog.Info("urls: reading from stdin (pipe gau output; Ctrl-D to finish)")
		}
		lines, lerr := wordlists.LoadLines(f, 20000)
		if lerr != nil {
			prog.Warn("urls %q: %v", f, lerr)
			continue
		}
		feedURLs = append(feedURLs, lines...)
	}
	if *gauFlag {
		prog.Info("gau: collecting historical URLs for %s …", host)
		gu, gerr := gauURLs(host)
		if gerr != nil {
			prog.Warn("gau: %v — continuing without it", gerr)
		} else {
			prog.Info("gau: %d historical URL(s) collected", len(gu))
			feedURLs = append(feedURLs, gu...)
		}
	}
	if len(feedURLs) > 5000 {
		prog.Warn("urls: %d entries loaded — capped at 5000", len(feedURLs))
		feedURLs = feedURLs[:5000]
	}

	// Parameter names for discovery (XSS mode or an explicit -param-words file).
	xssOn := *authorized && *xssMode
	var paramWords []string
	if xssOn || len(paramFiles) > 0 {
		paramWords = append(paramWords, reflect.DefaultParamWords...)
		have := map[string]bool{}
		for _, w := range paramWords {
			have[strings.ToLower(w)] = true
		}
		for _, f := range paramFiles {
			lines, lerr := wordlists.LoadLines(f, 500)
			if lerr != nil {
				prog.Warn("param-words %q: %v", f, lerr)
				continue
			}
			for _, w := range lines {
				w = strings.TrimSpace(w)
				if !validParamName(w) || have[strings.ToLower(w)] {
					continue
				}
				have[strings.ToLower(w)] = true
				paramWords = append(paramWords, w)
			}
		}
		if len(paramWords) > 200 {
			prog.Warn("param-words: %d names loaded — capped at 200", len(paramWords))
			paramWords = paramWords[:200]
		}
	}

	// Opt-in payload ladder (phase 2 control testing; authorized only).
	payloadLevel := strings.ToLower(strings.TrimSpace(*payloads))
	switch payloadLevel {
	case "", "off":
		payloadLevel = "off"
	case "basic", "advanced":
	default:
		prog.Warn("payloads: unknown level %q (use off|basic|advanced) — disabled", *payloads)
		payloadLevel = "off"
	}
	if payloadLevel != "off" && !*authorized {
		prog.Warn("-payloads needs -authorized; payload ladder disabled")
		payloadLevel = "off"
	}
	var customPayloads []string
	for _, f := range payloadFiles {
		lines, lerr := wordlists.LoadLines(f, 500)
		if lerr != nil {
			prog.Warn("payload-file %q: %v", f, lerr)
			continue
		}
		for _, p := range lines {
			if p = strings.TrimSpace(p); p != "" {
				customPayloads = append(customPayloads, p)
			}
		}
	}
	if len(customPayloads) > 200 {
		prog.Warn("payload-file: %d payloads loaded — capped at 200", len(customPayloads))
		customPayloads = customPayloads[:200]
	}
	if len(customPayloads) > 0 && !*authorized {
		prog.Warn("-payload-file needs -authorized; custom payloads disabled")
		customPayloads = nil
	}
	if *maxPayload < 1 {
		*maxPayload = 1
	}
	if *maxPayload > 50 {
		*maxPayload = 50
	}

	// GF-style pattern filter: restrict the reflection pass to endpoints whose
	// shape matches a requested bug class (e.g. -gf xss,redirect).
	var gfNames []string
	for _, n := range gf.ParseNames(*gfFlag) {
		if !gf.Known(n) {
			prog.Warn("gf: unknown pattern %q (see -gf list)", n)
			continue
		}
		gfNames = append(gfNames, n)
	}
	if len(gfNames) > 0 && !*authorized {
		prog.Warn("-gf needs -authorized; filter ignored")
		gfNames = nil
	}

	if *domScripts < 1 {
		*domScripts = 1
	}
	if *domScripts > 100 {
		*domScripts = 100
	}
	if *jsScripts < 1 {
		*jsScripts = 1
	}
	if *jsScripts > 100 {
		*jsScripts = 100
	}
	if *jsMaps < 1 {
		*jsMaps = 1
	}
	if *jsMaps > 20 {
		*jsMaps = 20
	}
	if *jsMaxMB < 1 {
		*jsMaxMB = 1
	}
	if *jsMaxMB > 128 {
		*jsMaxMB = 128
	}

	// A path/query in -u is a seed endpoint for the reflection pass.
	if seed != "" {
		prog.Info("seed endpoint: %s", seed)
	}

	if *crawlPages < 1 {
		*crawlPages = 1
	}
	if *crawlPages > 50 {
		*crawlPages = 50
	}

	client, err := httpx.New(httpx.Options{
		PerSec:    *rate,
		UA:        ua,
		ScopeHost: host,
		Timeout:   time.Duration(*timeoutSec) * time.Second,
		Retries:   *retries,
		Proxy:     *proxyFlag,
		Insecure:  *insecure,
		Cookie:    *cookieFlag,
		Headers:   hdrs,
	})
	if err != nil {
		fmt.Println("client error:", err)
		os.Exit(2)
	}

	// Phase count: recon, fingerprint, report (+ active checks, + reflection,
	// + DOM surface, + nuclei).
	surfaceOn := *authorized && (*surface || *xssMode)
	domOn := *authorized && *domxssFlag
	jsOn := *authorized && *jsFlag
	phases := 3
	if *authorized {
		phases++
	}
	if surfaceOn {
		phases++
	}
	if domOn {
		phases++
	}
	if jsOn {
		phases++
	}
	nucleiOn := *useNuclei && nuclei.Available()
	if nucleiOn {
		phases++
	}
	prog.SetPhases(phases)

	if !*silent && !*jsonOut {
		prog.Banner(ui.Banner{
			Version:    version,
			Expanded:   expanded,
			Author:     author,
			Repo:       repo,
			Target:     base,
			Rate:       *rate,
			Authorized: *authorized,
			Proxy:      maskProxy(*proxyFlag),
			UA:         ua,
		})
	}
	if *authorized {
		prog.Info("authorized active mode — GET-only checks, scope-locked to one host")
	} else {
		prog.Info("passive mode — recon + fingerprint only (-authorized enables active checks)")
	}
	if *xssMode && !*authorized {
		prog.Warn("-xss needs -authorized; the reflection pass stays off")
	}
	if *jsFlag && !*authorized {
		prog.Warn("-js needs -authorized; the JS surface pass stays off")
	}
	if xssOn {
		prog.Info("xss mode: param discovery on discovered paths · %d imported URL(s)", len(feedURLs))
	}
	if badUA {
		prog.Warn("user-agent %q looks malformed — use -ua-random or a full browser UA", *uaFlag)
	}
	if *maxProbes < 10 {
		*maxProbes = 10
	}
	if *maxProbes > 1000 {
		*maxProbes = 1000
	}
	if *maxParams < 5 {
		*maxParams = 5
	}
	if *maxParams > 200 {
		*maxParams = 200
	}
	if len(extraPaths) > 0 {
		prog.Info("custom wordlist: %d path(s) from %d file(s)", len(extraPaths), len(wordFiles))
		if len(extraPaths) > *maxProbes {
			prog.Warn("wordlist: %d paths loaded — only %d probes fit (raise -max-probes)",
				len(extraPaths), *maxProbes)
		}
	}

	start := time.Now()
	info := recon.Run(client, base, prog)

	if w := wafFromTech(info.Tech); len(w) > 0 {
		prog.Info("waf/cdn: %s", strings.Join(w, ", "))
	}
	if jr != nil {
		if len(info.Tech) == 0 {
			if hints := techHints(info); hints != "" {
				jr.Add("tech-unmatched", hints, "root response did not match a tech signature", "fingerprint", host)
			}
		}
		for name := range info.Headers {
			l := strings.ToLower(name)
			if journalHeader(l) {
				jr.Add("interesting-header", l, "header observed on the root response", "recon", host)
			}
		}
	}

	var findings []model.Finding

	// JS surface runs before the probe/reflection passes so its endpoints and
	// parameter names can feed them (bounded, same-host, GET-only).
	jsStats := jsmap.Stats{}
	var jsSurface *model.JSSurface
	if jsOn {
		jf, js, surf := jsmap.Run(client, jsmap.Input{
			Base:        base,
			RootBody:    info.Body,
			Seed:        seed,
			MaxScripts:  *jsScripts,
			MaxMaps:     *jsMaps,
			MaxMapBytes: int64(*jsMaxMB) << 20,
			OutDir:      *outdir,
			Extract:     *jsExtract,
			UI:          prog,
		})
		findings = append(findings, jf...)
		jsStats = js
		jsSurface = surf
	}
	if jsOn && jsSurface != nil {
		if ps := jsmap.ProbePaths(jsSurface.Endpoints, 100); len(ps) > 0 {
			extraPaths = append(extraPaths, ps...)
			prog.Info("js handoff: %d endpoint path(s) queued for active checks", len(ps))
		}
		if us := jsmap.ProbeURLs(base, jsSurface.Endpoints, 100); len(us) > 0 {
			feedURLs = append(feedURLs, us...)
			if len(feedURLs) > 5000 {
				feedURLs = feedURLs[:5000]
			}
		}
		if len(jsSurface.Params) > 0 && len(paramWords) > 0 {
			have := map[string]bool{}
			for _, w := range paramWords {
				have[strings.ToLower(w)] = true
			}
			added := 0
			for _, p := range jsSurface.Params {
				if have[strings.ToLower(p)] {
					continue
				}
				have[strings.ToLower(p)] = true
				paramWords = append(paramWords, p)
				added++
				if len(paramWords) >= 200 {
					break
				}
			}
			if added > 0 {
				prog.Info("js handoff: %d parameter name(s) added to discovery", added)
			}
		}
	}

	var reachable []string
	checkStats := checks.Stats{}
	if *authorized {
		f, r, cs := checks.Run(client, checks.Input{
			Base:      base,
			UA:        ua,
			Headers:   info.Headers,
			Tech:      info.Tech,
			Extra:     extraPaths,
			Robots:    info.Robots,
			Sitemap:   info.Sitemap,
			MaxProbes: *maxProbes,
			Soft404:   *soft404,
			UI:        prog,
		})
		findings = append(findings, f...)
		reachable = append(reachable, r...)
		checkStats = cs
	}

	surfaceStats := reflect.Stats{}
	surfaceFindings := 0
	if surfaceOn {
		sf, st := reflect.Run(client, reflect.Input{
			Base:           base,
			UA:             ua,
			Routes:         info.Routes,
			Sitemap:        info.Sitemap,
			RootBody:       info.Body,
			Seed:           seed,
			URLs:           feedURLs,
			ParamWords:     paramWords,
			GF:             gfNames,
			XSSOnly:        xssOn,
			PayloadLevel:   payloadLevel,
			CustomPayloads: customPayloads,
			MaxPayloads:    *maxPayload,
			MaxParams:      *maxParams,
			MaxPages:       *crawlPages,
			UI:             prog,
		})
		findings = append(findings, sf...)
		surfaceStats = st
		surfaceFindings = len(sf)
	}

	domStats := domxss.Stats{}
	domFindings := 0
	if domOn {
		df, ds := domxss.Run(client, domxss.Input{
			Base:       base,
			UA:         ua,
			Seed:       seed,
			Routes:     info.Routes,
			RootBody:   info.Body,
			MaxPages:   *crawlPages,
			MaxScripts: *domScripts,
			Deep:       *domDeep,
			UI:         prog,
		})
		findings = append(findings, df...)
		domStats = ds
		domFindings = len(df)
	}

	var notes []string
	notes = append(notes, info.Notes...)
	if *authorized && checkStats.BaselineOK {
		notes = append(notes, fmt.Sprintf(
			"soft-404 baseline: HTTP %d · %d B · suppressed %d/%d wildcard probe response(s).",
			checkStats.BaselineStatus, checkStats.BaselineBytes, checkStats.Suppressed, checkStats.Probed))
	}
	if surfaceOn {
		note := fmt.Sprintf(
			"surface reflection: %d endpoint(s) (%d guessed), %d probe(s), %d skipped (state-changing params), %d finding(s).",
			surfaceStats.Endpoints, surfaceStats.Discovered, surfaceStats.Probes, surfaceStats.Skipped, surfaceFindings)
		if len(gfNames) > 0 {
			note += fmt.Sprintf(" GF filter %s: %d endpoint(s) matched.", strings.Join(gfNames, ","), surfaceStats.Tagged)
		} else if surfaceStats.Tagged > 0 {
			note += fmt.Sprintf(" GF tags: %d endpoint(s) matched a bug-class pattern.", surfaceStats.Tagged)
		}
		notes = append(notes, note)
	}
	if domOn {
		note := fmt.Sprintf(
			"dom surface: %d page(s), %d external script(s), %d potential DOM-XSS finding(s) — confirm execution in a browser.",
			domStats.Pages, domStats.Scripts, domFindings)
		if *domDeep {
			note += " Deep DOM mining was enabled (minified bundles + inline handlers)."
		}
		notes = append(notes, note)
	}
	if jsOn {
		jsParamCount := 0
		if jsSurface != nil {
			jsParamCount = len(jsSurface.Params)
		}
		note := fmt.Sprintf(
			"js surface: %d bundle(s), %d source map(s), %d source file(s) (%d first-party), %d endpoint(s), %d route(s), %d flag(s), %d param(s).",
			jsStats.Bundles, jsStats.Maps, jsStats.Sources, jsStats.FirstParty,
			jsStats.Endpoints, jsStats.Routes, jsStats.Flags, jsParamCount)
		if jsStats.Secrets > 0 {
			note += fmt.Sprintf(" %d redacted credential candidate(s) — not validated.", jsStats.Secrets)
		}
		if jsSurface != nil && jsSurface.SourcesDir != "" {
			note += " Extracted sources: " + jsSurface.SourcesDir + "."
		}
		if jsSurface != nil && jsSurface.SkippedHosts > 0 {
			note += fmt.Sprintf(" %d third-party/out-of-scope script(s) skipped.", jsSurface.SkippedHosts)
		}
		notes = append(notes, note)
	}
	if !*authorized {
		notes = append(notes, "Passive only (no -authorized): recon + tech-detect only. Nothing was fuzzed.")
	}
	if *proxyFlag != "" {
		notes = append(notes, "Traffic routed via proxy: "+maskProxy(*proxyFlag))
	}

	if *useNuclei {
		if nucleiOn {
			nf, err := nuclei.Run(base, info.Tech, nuclei.Options{
				Rate:        *rate,
				Threads:     *threads,
				Severity:    *sev,
				Proxy:       *proxyFlag,
				RandomAgent: *uaRandom,
				UA:          ua,
				Cookie:      *cookieFlag,
				Headers:     hdrs,
			}, prog)
			if err != nil {
				prog.Warn("nuclei: %v", err)
			}
			findings = append(findings, nf...)
			if len(nf) == 0 {
				prog.Info("nuclei: 0 findings for selected tags/severity")
				notes = append(notes, "nuclei: 0 findings for selected tags/severity.")
			}
		} else {
			prog.Warn("nuclei not found in PATH — skipping hybrid layer")
			notes = append(notes, "nuclei not found in PATH — skipped (hybrid mode).")
		}
	}

	// Unclassified findings are candidates for a new report class.
	if jr != nil {
		for i := range findings {
			report.Enrich(&findings[i], info.Tech)
		}
		for _, f := range findings {
			if f.Technique == "Manual review" {
				jr.Add("unclassified-finding", f.ID+" | "+f.Title, f.URL, "report", host)
			}
		}
	}

	for _, p := range reachable {
		notes = append(notes, "reachable: "+p)
	}

	wafNames := wafFromTech(info.Tech)
	if len(wafNames) > 0 {
		notes = append(notes, "WAF/CDN present ("+strings.Join(wafNames, ", ")+
			"): blocked or challenged probes may mask exposures — replay via proxy (Burp/mitmproxy) to verify.")
		if *proxyFlag == "" {
			prog.Warn("waf: %s detected — consider -proxy http://127.0.0.1:8080 (Burp/mitmproxy)", strings.Join(wafNames, ", "))
		}
	}
	if n := client.Throttles(); n > 0 {
		notes = append(notes, fmt.Sprintf("Rate auto-lowered after %d throttled/blocked response(s).", n))
		prog.Info("rate: auto-lowered after %d throttled/blocked response(s)", n)
	}

	if deduped, dupes := dedupeFindings(findings); dupes > 0 {
		findings = deduped
		prog.Info("dedupe: removed %d duplicate finding(s)", dupes)
	}

	// -fail-on is decided on the full (deduped) set, before the report filter.
	failExit := false
	if failRank > 0 {
		for _, f := range findings {
			if f.Severity.Rank() >= failRank {
				failExit = true
				break
			}
		}
	}
	// -min-severity trims the report (and SARIF) only.
	if minRank > 1 {
		hidden := 0
		kept := findings[:0]
		for _, f := range findings {
			if f.Severity.Rank() >= minRank {
				kept = append(kept, f)
			} else {
				hidden++
			}
		}
		findings = kept
		if hidden > 0 {
			notes = append(notes, fmt.Sprintf("min-severity: %d finding(s) below %s hidden from the report.",
				hidden, strings.ToLower(*minSev)))
			prog.Info("min-severity %s: hid %d finding(s)", strings.ToLower(*minSev), hidden)
		}
	}

	sort.SliceStable(findings, func(i, j int) bool {
		return findings[i].Severity.Rank() > findings[j].Severity.Rank()
	})

	subsCount := 0
	if *subsFlag {
		for _, f := range findings {
			if f.Severity.Rank() >= subsRank {
				subsCount++
			}
		}
		notes = append(notes, fmt.Sprintf("submission drafts: %d (minimum %s) under submissions/.",
			subsCount, strings.ToLower(*subsMin)))
	}
	if jr != nil && len(jr.Entries) > 0 {
		if md, jerr := jr.Save(); jerr != nil {
			prog.Warn("journal: %v", jerr)
			notes = append(notes, "journal save failed: "+jerr.Error())
		} else {
			notes = append(notes, fmt.Sprintf("journal: %d new unfamiliar observation(s) → %s", jr.New, md))
			if jr.New > 0 || jr.Overflow > 0 {
				prog.OK("journal: %d new observation(s) → %s", jr.New, md)
			}
		}
	}

	headerNames := make([]string, 0, len(hdrs))
	for k := range hdrs {
		headerNames = append(headerNames, k)
	}
	sort.Strings(headerNames)
	var phasesRun []string
	phasesRun = append(phasesRun, "recon", "fingerprint")
	if jsOn {
		phasesRun = append(phasesRun, "js")
	}
	if *authorized {
		phasesRun = append(phasesRun, "checks")
	}
	if surfaceOn {
		phasesRun = append(phasesRun, "reflection")
	}
	if domOn {
		phasesRun = append(phasesRun, "dom")
	}
	if nucleiOn {
		phasesRun = append(phasesRun, "nuclei")
	}
	phasesRun = append(phasesRun, "report")
	mode := "passive"
	if *authorized {
		mode = "authorized"
	}
	runInfo := &model.RunInfo{
		Version:  version,
		Mode:     mode,
		Rate:     *rate,
		UA:       ua,
		Proxy:    maskProxy(*proxyFlag),
		Headers:  headerNames,
		Cookie:   *cookieFlag != "",
		Phases:   phasesRun,
		Requests: int(httpx.Requests()),
		Program:  *program,
	}

	rep := model.Report{
		Tool:   name + " — " + expanded + " (v" + version + ", by " + author + " · " + repo + ")",
		Target: base, Host: host,
		StartedAt: start, FinishedAt: time.Now(),
		Status: info.Status, Title: info.Title, Server: info.Server, PoweredBy: info.PoweredBy,
		TLS: info.TLS, Tech: info.Tech,
		Routes: info.Routes, Robots: info.Robots, Sitemap: info.Sitemap,
		Findings: findings, Surface: surfaceStats.Map, JSSurface: jsSurface, Notes: notes,
		Run: runInfo,
		WAF: wafFromTech(info.Tech),
	}

	prog.Phase("REPORT", "markdown · json · evidence · submissions")
	mdPath, jsonPath, err := report.Write(*outdir, rep, report.Options{
		Submissions: *subsFlag,
		MinSeverity: subsSeverity,
		Program:     *program,
	})
	if err != nil {
		if prog.Enabled() {
			prog.Err("report write failed: %v", err)
		} else {
			fmt.Fprintln(os.Stderr, "report write error:", err)
		}
		os.Exit(1)
	}
	prog.OK("wrote %d finding(s) → %s", len(findings), *outdir)
	if len(surfaceStats.Map) > 0 {
		prog.OK("surface map: %d parameter(s) → %s/surface.json", len(surfaceStats.Map), *outdir)
	}
	if *subsFlag && subsCount > 0 {
		prog.OK("submission drafts: %d → %s/submissions/", subsCount, *outdir)
	}
	if *sarifOut {
		if sp, serr := report.WriteSARIF(*outdir, rep, version); serr != nil {
			prog.Warn("sarif: %v", serr)
		} else {
			prog.OK("wrote SARIF → %s", sp)
		}
	}

	prog.Finish()

	switch {
	case *jsonOut:
		jb, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(jb))
	case *silent:
		// no stdout
	default:
		prog.Summary(rep, mdPath, jsonPath)
	}
	if failExit {
		os.Exit(2)
	}
}

// usageGroup names one help section and the flags it contains. Flags not listed
// here still appear under "Other", so a new flag can never disappear from -h.
type usageGroup struct {
	name  string
	flags []string
}

var usageGroups = []usageGroup{
	{"Target & modes", []string{"u", "authorized", "rate"}},
	{"Recon & path checks", []string{"max-probes", "soft404", "wordlist"}},
	{"Reflection & XSS", []string{
		"surface", "xss", "gf", "urls", "param-words", "gau", "crawl-pages",
		"max-params", "payloads", "payload-file", "max-payloads",
	}},
	{"DOM surface", []string{"domxss", "domxss-deep", "domxss-scripts"}},
	{"JS surface", []string{"js", "js-scripts", "js-maps", "js-max-mb", "js-extract"}},
	{"Nuclei", []string{"nuclei", "severity", "threads"}},
	{"Identity, transport & stealth", []string{
		"ua", "ua-file", "ua-random", "proxy", "timeout", "retries", "header", "cookie", "insecure",
	}},
	{"Output & CI", []string{
		"o", "json", "min-severity", "fail-on", "sarif", "submissions",
		"submissions-min", "program", "journal", "journal-max", "silent", "no-color",
	}},
	{"Maintenance", []string{"version", "update"}},
}

// usage prints grouped help instead of the flat alphabetical flag list.
func usage() {
	out := flag.CommandLine.Output()
	prog := strings.ToLower(name)
	fmt.Fprintf(out, "%s v%s — %s\n", name, version, expanded)
	fmt.Fprintln(out, "One host, full surface: fingerprint → JS/source-map mapping → detection checks → reflection/DOM → replayable findings.")
	fmt.Fprintf(out, "\nUsage:\n  %s -u <https://target> [flags]\n\n", prog)

	seen := map[string]bool{}
	for _, g := range usageGroups {
		var group []*flag.Flag
		for _, n := range g.flags {
			if f := flag.Lookup(n); f != nil {
				group = append(group, f)
				seen[n] = true
			}
		}
		if len(group) == 0 {
			continue
		}
		fmt.Fprintf(out, "%s:\n", g.name)
		for _, f := range group {
			printFlag(out, f)
		}
		fmt.Fprintln(out)
	}

	var rest []*flag.Flag
	flag.VisitAll(func(f *flag.Flag) {
		if !seen[f.Name] {
			rest = append(rest, f)
		}
	})
	if len(rest) > 0 {
		fmt.Fprintln(out, "Other:")
		for _, f := range rest {
			printFlag(out, f)
		}
		fmt.Fprintln(out)
	}

	fmt.Fprintln(out, "Examples:")
	fmt.Fprintf(out, "  %s -u https://target.example\n", prog)
	fmt.Fprintf(out, "  %s -u https://target.example --authorized -o out/ -sarif\n", prog)
	fmt.Fprintf(out, "  %s -u 'https://target.example/path?q=' --authorized -xss -payloads basic\n", prog)
	fmt.Fprintf(out, "  %s -u https://target.example --authorized -js\n", prog)
	fmt.Fprintln(out, "\nDocs: README.md · docs/CHEATSHEET.md · docs/CAPABILITIES-AND-PHASES.md")
}

// printFlag renders one flag like flag.PrintDefaults, with the type and a
// non-zero default only.
func printFlag(w io.Writer, f *flag.Flag) {
	typeName, desc := flag.UnquoteUsage(f)
	head := "  -" + f.Name
	if typeName != "" {
		head += " " + typeName
	}
	fmt.Fprintf(w, "%s\n        %s", head, desc)
	if d := defaultSuffix(f); d != "" {
		fmt.Fprintf(w, " (default %s)", d)
	}
	fmt.Fprintln(w)
}

func defaultSuffix(f *flag.Flag) string {
	switch f.DefValue {
	case "", "false", "0":
		return ""
	}
	return f.DefValue
}

// normalize returns the scope base (scheme://host), the host, and an optional
// seed URL. A path/query in -u becomes a seed endpoint for the reflection pass
// (scope stays pinned to the host).
func normalize(t string) (base, host, seed string, err error) {
	t = strings.TrimSpace(t)
	if !strings.Contains(t, "://") {
		t = "https://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return "", "", "", err
	}
	if u.Hostname() == "" {
		return "", "", "", fmt.Errorf("no host in %q", t)
	}
	scheme := u.Scheme
	if scheme != "http" && scheme != "https" {
		scheme = "https"
	}
	host = u.Hostname()
	base = scheme + "://" + u.Host
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		su := *u
		su.Scheme = scheme
		su.Fragment = ""
		seed = su.String()
	}
	return base, host, seed, nil
}

func wafFromTech(techs []model.TechResult) []string {
	var out []string
	for _, t := range techs {
		switch t.Category {
		case "waf", "cdn", "lb":
			out = append(out, t.Name)
		}
	}
	return out
}

func maskProxy(p string) string {
	u, err := url.Parse(p)
	if err != nil || u.User == nil {
		return p
	}
	return u.Scheme + "://***@" + u.Host
}

// uaLooksMalformed catches obvious mistakes such as -ua=true.
func uaLooksMalformed(ua string) bool {
	ua = strings.TrimSpace(ua)
	if len(ua) < 10 {
		return true
	}
	return !strings.ContainsAny(ua, " /")
}

// dedupeFindings removes duplicate URL+title entries, keeping the more severe.
func dedupeFindings(fs []model.Finding) ([]model.Finding, int) {
	seen := map[string]int{}
	out := make([]model.Finding, 0, len(fs))
	removed := 0
	for _, f := range fs {
		key := strings.ToLower(strings.TrimSpace(f.URL) + "|" + strings.TrimSpace(f.Title))
		if i, ok := seen[key]; ok {
			removed++
			if f.Severity.Rank() > out[i].Severity.Rank() {
				out[i] = f
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, f)
	}
	return out, removed
}

const updateModule = "github.com/nullchalant/arah@latest"

// selfUpdate builds the latest module into a temp dir and atomically replaces
// the running binary, keeping a timestamped backup. Explicit opt-in only.
func selfUpdate() error {
	goBin, err := exec.LookPath("go")
	if err != nil {
		return fmt.Errorf("Go toolchain not found in PATH — update manually: go install %s", updateModule)
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("cannot locate current binary: %w", err)
	}
	if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
		exe = resolved
	}

	tmp, err := os.MkdirTemp("", "arah-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	fmt.Printf("update: building latest from %s …\n", updateModule)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, goBin, "install", updateModule)
	cmd.Env = withEnv(os.Environ(), "GOBIN="+tmp)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("go install timed out after 10m")
		}
		return fmt.Errorf("go install failed: %v\n%s", err, tailText(string(out), 800))
	}

	newBin := filepath.Join(tmp, "arah")
	if runtime.GOOS == "windows" {
		newBin += ".exe"
	}
	if _, err := os.Stat(newBin); err != nil {
		return fmt.Errorf("go install produced no binary at %s", newBin)
	}

	verOut, err := exec.CommandContext(ctx, newBin, "-version").Output()
	if err != nil {
		return fmt.Errorf("new binary failed to run: %w", err)
	}
	newVer := strings.TrimSpace(string(verOut))
	if !strings.HasPrefix(newVer, name+" v") {
		return fmt.Errorf("new binary did not identify itself as %s: %q", name, newVer)
	}
	latest := versionFromLine(newVer)
	switch updateAction(latest, version) {
	case "older":
		fmt.Printf("update: registry reports v%s, older than current v%s — nothing to do\n", latest, version)
		return nil
	case "current":
		fmt.Printf("update: already up to date (v%s)\n", version)
		return nil
	}
	newLabel := newVer
	if latest != "" {
		newLabel = "v" + latest
	}

	// Fail early on read-only/system-wide installs (e.g. /usr/local/bin).
	dir := filepath.Dir(exe)
	probe, perr := os.CreateTemp(dir, ".arah-write-*")
	if perr != nil {
		return fmt.Errorf("cannot write to %s (system-wide install? re-run with sudo or install to ~/.local/bin): %w", dir, perr)
	}
	probeName := probe.Name()
	probe.Close()
	os.Remove(probeName)

	backup := exe + ".bak-" + time.Now().Format("20060102-150405")
	if err := copyFile(exe, backup, 0o755); err != nil {
		return fmt.Errorf("backup failed: %w", err)
	}
	staged := filepath.Join(dir, "."+filepath.Base(exe)+".new")
	if err := copyFile(newBin, staged, 0o755); err != nil {
		os.Remove(staged)
		return fmt.Errorf("staging new binary failed: %w", err)
	}
	if err := os.Rename(staged, exe); err != nil {
		os.Remove(staged)
		return fmt.Errorf("replace failed (reinstall manually): %w", err)
	}
	fmt.Printf("update: replaced %s\n  old: v%s\n  new: %s\n  backup: %s\n", exe, version, newLabel, backup)
	return nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// withEnv replaces key=... in env (case-sensitive key) or appends it.
func withEnv(env []string, kv string) []string {
	key := kv
	if i := strings.IndexByte(kv, '='); i >= 0 {
		key = kv[:i]
	}
	out := make([]string, 0, len(env)+1)
	for _, e := range env {
		if strings.HasPrefix(e, key+"=") {
			continue
		}
		out = append(out, e)
	}
	return append(out, kv)
}

func tailText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// versionFromLine extracts "0.8.4" from "ARAH v0.8.4 — Adaptive …".
func versionFromLine(s string) string {
	s = strings.TrimSpace(s)
	i := strings.Index(s, " v")
	if i < 0 {
		return ""
	}
	rest := s[i+2:]
	if j := strings.IndexAny(rest, " \t("); j >= 0 {
		rest = rest[:j]
	}
	return strings.TrimPrefix(strings.TrimSpace(rest), "v")
}

// updateAction decides what to do with the version reported by the registry:
// "replace" (newer/unknown), "current" (same), or "older" (no downgrade).
func updateAction(latest, current string) string {
	if latest == "" {
		return "replace"
	}
	switch compareSemver(latest, current) {
	case -1:
		return "older"
	case 0:
		return "current"
	}
	return "replace"
}

// compareSemver compares dotted numeric versions (-1, 0, +1). Non-parsable
// strings compare equal so a sanity-checked binary is still installable.
func compareSemver(a, b string) int {
	am, ai, ap, aok := parseSemver(a)
	bm, bi, bp, bok := parseSemver(b)
	if !aok || !bok {
		return 0
	}
	switch {
	case am != bm:
		if am < bm {
			return -1
		}
		return 1
	case ai != bi:
		if ai < bi {
			return -1
		}
		return 1
	case ap != bp:
		if ap < bp {
			return -1
		}
		return 1
	}
	return 0
}

func parseSemver(s string) (major, minor, patch int, ok bool) {
	n, err := fmt.Sscanf(strings.TrimSpace(s), "%d.%d.%d", &major, &minor, &patch)
	return major, minor, patch, err == nil && n == 3
}

// headerValue returns the value of key (case-insensitive) from -header flags.
func headerValue(h map[string]string, key string) string {
	for k, v := range h {
		if strings.EqualFold(strings.TrimSpace(k), key) {
			return v
		}
	}
	return ""
}

// techHints summarises the root signals when no tech signature matched.
func techHints(info *recon.Info) string {
	var parts []string
	if s := strings.TrimSpace(info.Server); s != "" {
		parts = append(parts, "server="+s)
	}
	if p := strings.TrimSpace(info.PoweredBy); p != "" {
		parts = append(parts, "x-powered-by="+p)
	}
	var cookies []string
	for _, sc := range info.Headers.Values("Set-Cookie") {
		name := strings.TrimSpace(strings.SplitN(sc, "=", 2)[0])
		if name != "" {
			cookies = append(cookies, name)
		}
	}
	if len(cookies) > 0 {
		parts = append(parts, "cookies="+strings.Join(cookies, ","))
	}
	return strings.Join(parts, "; ")
}

// journalHeader mirrors the interesting-header set without importing checks.
func journalHeader(l string) bool {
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

// severityRank maps a severity word to the model's rank; 0 = unknown/off.
func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return model.SevCritical.Rank()
	case "high":
		return model.SevHigh.Rank()
	case "medium":
		return model.SevMedium.Rank()
	case "low":
		return model.SevLow.Rank()
	case "info", "informational":
		return model.SevInfo.Rank()
	}
	return 0
}

func sanitizeHost(h string) string {
	var b strings.Builder
	for _, r := range h {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// gauURLs runs the optional local gau binary (-gau) and returns historical
// URLs; ARAH itself stays free of third-party API dependencies.
func gauURLs(host string) ([]string, error) {
	if _, err := exec.LookPath("gau"); err != nil {
		return nil, fmt.Errorf("gau not found in PATH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "gau", "--threads", "2", host).Output()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("timed out after 90s")
		}
		return nil, err
	}
	if len(out) > 8<<20 {
		out = out[:8<<20]
	}
	seen := map[string]bool{}
	var urls []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, "://") || seen[line] {
			continue
		}
		seen[line] = true
		urls = append(urls, line)
		if len(urls) >= 5000 {
			break
		}
	}
	return urls, nil
}

// validParamName keeps discovery names shell/URL-safe.
func validParamName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '-' || r == '.' || r == '[' || r == ']':
		default:
			return false
		}
	}
	return true
}
