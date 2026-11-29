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

	"arah/internal/checks"
	"arah/internal/httpx"
	"arah/internal/model"
	"arah/internal/nuclei"
	"arah/internal/recon"
	"arah/internal/report"
)

const (
	version   = "0.2.0"
	name      = "ARAH"
	expanded  = "Adaptive Recon & Assessment Harness"
	author    = "nullchalant"
	defaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

func main() {
	var (
		target      = flag.String("u", "", "target URL, single host (e.g. https://example.com)")
		rate        = flag.Int("rate", 3, "max requests/sec")
		sev         = flag.String("severity", "medium,high,critical", "nuclei severities to run")
		useNuclei   = flag.Bool("nuclei", true, "run nuclei if installed (hybrid mode)")
		authorized  = flag.Bool("authorized", false, "confirm authorization; enables active GET checks")
		outdir      = flag.String("o", "", "output dir (default ./arah-out/<host>)")
		uaFlag      = flag.String("ua", "", "custom User-Agent")
		uaRandom    = flag.Bool("ua-random", false, "use a random browser User-Agent from the built-in pool")
		proxyFlag   = flag.String("proxy", "", "proxy for anonymity: http://host:port or socks5://user:pass@host:port")
		timeoutSec  = flag.Int("timeout", 25, "per-request timeout in seconds")
		retries     = flag.Int("retries", 1, "retry count on network errors")
		cookieFlag  = flag.String("cookie", "", "Cookie header value (e.g. for authenticated checks)")
		insecure    = flag.Bool("insecure", true, "skip TLS certificate verification")
		threads     = flag.Int("threads", 0, "nuclei concurrency (-c); 0 = nuclei default")
		silent      = flag.Bool("silent", false, "suppress banner + summary (still writes report)")
		jsonOut     = flag.Bool("json", false, "print the report JSON to stdout")
	)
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

	// Resolve User-Agent.
	ua := *uaFlag
	if ua == "" && *uaRandom {
		ua = httpx.RandomUA()
	}
	if ua == "" {
		ua = defaultUA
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

	if !*silent && !*jsonOut {
		printBanner(base, *authorized, *proxyFlag, ua)
	}

	start := time.Now()
	info := recon.Run(client, base)

	var findings []model.Finding
	var reachable []string
	if *authorized {
		f, r := checks.Run(client, base, ua, info.Headers, info.Tech)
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
		if nuclei.Available() {
			nf, _ := nuclei.Run(base, info.Tech, nuclei.Options{
				Rate:        *rate,
				Threads:     *threads,
				Severity:    *sev,
				Proxy:       *proxyFlag,
				RandomAgent: *uaRandom,
				UA:          *uaFlag,
				Cookie:      *cookieFlag,
			})
			findings = append(findings, nf...)
			if len(nf) == 0 {
				notes = append(notes, "nuclei: 0 findings for selected tags/severity.")
			}
		} else {
			notes = append(notes, "nuclei not found in PATH — skipped (hybrid mode).")
		}
	}

	for _, p := range reachable {
		notes = append(notes, "reachable: "+p)
	}

	if *outdir == "" {
		*outdir = "arah-out/" + sanitizeHost(host)
	}

	sort.SliceStable(findings, func(i, j int) bool {
		return findings[i].Severity.Rank() > findings[j].Severity.Rank()
	})

	rep := model.Report{
		Tool: name + " — " + expanded + " (v" + version + ", by " + author + ")",
		Target: base, Host: host,
		StartedAt: start, FinishedAt: time.Now(),
		Status: info.Status, Title: info.Title, Server: info.Server, PoweredBy: info.PoweredBy,
		TLS: info.TLS, Tech: info.Tech,
		Routes: info.Routes, Robots: info.Robots, Sitemap: info.Sitemap,
		Findings: findings, Notes: notes,
		WAF: wafFromTech(info.Tech),
	}

	mdPath, jsonPath, err := report.Write(*outdir, rep)
	if err != nil {
		fmt.Println("report write error:", err)
		os.Exit(1)
	}

	switch {
	case *jsonOut:
		jb, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(jb))
	case *silent:
		// no stdout
	default:
		printSummary(rep, mdPath, jsonPath)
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

func printBanner(base string, authorized bool, proxy, ua string) {
	fmt.Printf("%s v%s — %s\n", name, version, expanded)
	fmt.Printf("by %s · single-target\n\n", author)
	fmt.Printf("Target : %s\n", base)
	if authorized {
		fmt.Println("Mode   : ACTIVE (authorized) — GET-only, rate-limited, scope-locked.")
	} else {
		fmt.Println("Mode   : PASSIVE — add -authorized to enable active GET checks.")
	}
	if proxy != "" {
		fmt.Printf("Proxy  : %s\n", maskProxy(proxy))
	}
	fmt.Printf("UA     : %s\n\n", ua)
}

func printSummary(rep model.Report, mdPath, jsonPath string) {
	fmt.Printf("\n== Summary ==\n")
	fmt.Printf("Status %d", rep.Status)
	if rep.Title != "" {
		fmt.Printf("   Title: %s", rep.Title)
	}
	fmt.Println()
	if rep.Server != "" {
		fmt.Printf("Server: %s", rep.Server)
		if rep.PoweredBy != "" {
			fmt.Printf("   X-Powered-By: %s", rep.PoweredBy)
		}
		fmt.Println()
	}
	if len(rep.Tech) > 0 {
		var names []string
		for _, t := range rep.Tech {
			names = append(names, t.Name)
		}
		fmt.Printf("Tech: %s\n", strings.Join(names, ", "))
	}
	fmt.Printf("Findings: %d\n", len(rep.Findings))
	for _, f := range rep.Findings {
		fmt.Printf("  [%s] %s — %s\n", strings.ToUpper(string(f.Severity)), f.Title, f.URL)
	}
	fmt.Printf("\nReports:\n  %s\n  %s\n", mdPath, jsonPath)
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
