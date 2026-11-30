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
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/nullchalant/arah/internal/checks"
	"github.com/nullchalant/arah/internal/httpx"
	"github.com/nullchalant/arah/internal/model"
	"github.com/nullchalant/arah/internal/nuclei"
	"github.com/nullchalant/arah/internal/recon"
	"github.com/nullchalant/arah/internal/report"
	"github.com/nullchalant/arah/internal/ui"
	"github.com/nullchalant/arah/internal/wordlists"
)

const (
	version   = "0.4.2"
	name      = "ARAH"
	expanded  = "Adaptive Recon & Assessment Harness"
	author    = "nullchalant"
	repo      = "github.com/nullchalant/arah"
	defaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

func main() {
	var (
		target     = flag.String("u", "", "target URL, single host (e.g. https://example.com)")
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
		noColor    = flag.Bool("no-color", false, "disable ANSI colours in the live UI")
		maxProbes  = flag.Int("max-probes", 120, "hard cap on probe paths per run (10-1000)")
	)
	var wordFiles []string
	flag.Func("wordlist", "extra probe paths file, one per line, '#' comments (repeatable)", func(v string) error {
		wordFiles = append(wordFiles, v)
		return nil
	})
	hdrs := map[string]string{}
	flag.Func("header", "extra header 'Key: Value' (repeatable)", func(v string) error {
		i := strings.Index(v, ":")
		if i <= 0 {
			return fmt.Errorf("header must be 'Key: Value'")
		}
		hdrs[strings.TrimSpace(v[:i])] = strings.TrimSpace(v[i+1:])
		return nil
	})
	flag.Parse()

	if *target == "" {
		flag.Usage()
		os.Exit(2)
	}
	base, host, err := normalize(*target)
	if err != nil {
		fmt.Println("bad target:", err)
		os.Exit(2)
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

	// Phase count: recon, fingerprint, report (+ active checks, + nuclei).
	phases := 3
	if *authorized {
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
	if badUA {
		prog.Warn("user-agent %q looks malformed — use -ua-random or a full browser UA", *uaFlag)
	}
	if *maxProbes < 10 {
		*maxProbes = 10
	}
	if *maxProbes > 1000 {
		*maxProbes = 1000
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

	var findings []model.Finding
	var reachable []string
	if *authorized {
		f, r := checks.Run(client, checks.Input{
			Base:      base,
			UA:        ua,
			Headers:   info.Headers,
			Tech:      info.Tech,
			Extra:     extraPaths,
			Robots:    info.Robots,
			Sitemap:   info.Sitemap,
			MaxProbes: *maxProbes,
			UI:        prog,
		})
		findings = append(findings, f...)
		reachable = append(reachable, r...)
	}

	var notes []string
	notes = append(notes, info.Notes...)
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
				UA:          *uaFlag,
				Cookie:      *cookieFlag,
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

	if *outdir == "" {
		*outdir = "arah-out/" + sanitizeHost(host)
	}

	sort.SliceStable(findings, func(i, j int) bool {
		return findings[i].Severity.Rank() > findings[j].Severity.Rank()
	})

	rep := model.Report{
		Tool:   name + " — " + expanded + " (v" + version + ", by " + author + " · " + repo + ")",
		Target: base, Host: host,
		StartedAt: start, FinishedAt: time.Now(),
		Status: info.Status, Title: info.Title, Server: info.Server, PoweredBy: info.PoweredBy,
		TLS: info.TLS, Tech: info.Tech,
		Routes: info.Routes, Robots: info.Robots, Sitemap: info.Sitemap,
		Findings: findings, Notes: notes,
		WAF: wafFromTech(info.Tech),
	}

	prog.Phase("REPORT", "markdown · json · evidence")
	mdPath, jsonPath, err := report.Write(*outdir, rep)
	if err != nil {
		if prog.Enabled() {
			prog.Err("report write failed: %v", err)
		} else {
			fmt.Fprintln(os.Stderr, "report write error:", err)
		}
		os.Exit(1)
	}
	prog.OK("wrote %d finding(s) → %s", len(findings), *outdir)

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
}

func normalize(t string) (base, host string, err error) {
	t = strings.TrimSpace(t)
	if !strings.Contains(t, "://") {
		t = "https://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return "", "", err
	}
	if u.Hostname() == "" {
		return "", "", fmt.Errorf("no host in %q", t)
	}
	scheme := u.Scheme
	if scheme != "http" && scheme != "https" {
		scheme = "https"
	}
	host = u.Hostname()
	base = scheme + "://" + u.Host
	return base, host, nil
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
