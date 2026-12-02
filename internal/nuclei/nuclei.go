// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package nuclei is ARAH's optional hybrid layer: it shells out to the real
// nuclei binary (never reimplements the engine) and normalises its JSONL.
// Results and scan statistics are streamed to the UI while nuclei runs.
package nuclei

import (
	"bufio"
	"context"
	"encoding/json"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nullchalant/arah/internal/model"
	"github.com/nullchalant/arah/internal/ui"
)

var (
	templatesRe = regexp.MustCompile(`(?i)templates loaded for current scan:\s*(\d+)`)
	statsRe     = regexp.MustCompile(`(?i)requests?:\s*(\d+)(?:\s*/\s*(\d+))?`)
	matchedRe   = regexp.MustCompile(`(?i)matched:\s*(\d+)`)
	tsRe        = regexp.MustCompile(`^\[\d{2}:\d{2}:\d{2}\]\s*`)
)

// Options controls the nuclei subprocess.
type Options struct {
	Rate        int
	Threads     int
	Severity    string
	Proxy       string // http:// or socks5://
	RandomAgent bool
	UA          string
	Cookie      string
	Headers     map[string]string // extra headers (e.g. X-Bug-Bounty: handle)
}

// Available reports whether the nuclei binary is on PATH.
func Available() bool {
	_, err := exec.LookPath("nuclei")
	return err == nil
}

type njson struct {
	TemplateID  string `json:"template-id"`
	MatcherName string `json:"matcher-name"`
	MatchedAt   string `json:"matched-at"`
	Host        string `json:"host"`
	Info        struct {
		Name           string   `json:"name"`
		Severity       string   `json:"severity"`
		Description    string   `json:"description"`
		Tags           []string `json:"tags"`
		Reference      []string `json:"reference"`
		Classification struct {
			CVEID       []string `json:"cve-id"`
			CWEID       []string `json:"cwe-id"`
			CVSSMetrics string   `json:"cvss-metrics"`
			CVSSScore   float64  `json:"cvss-score"`
		} `json:"classification"`
	} `json:"info"`
}

// nstats is nuclei's periodic stats JSON (emitted on stdout when -jsonl and
// -stats are both set).
type nstats struct {
	Requests string `json:"requests"`
	Total    string `json:"total"`
	Matched  string `json:"matched"`
	Percent  string `json:"percent"`
}

// tagsFor maps detected tech to nuclei template tags.
func tagsFor(techs []model.TechResult) []string {
	m := map[string]string{
		"wordpress": "wordpress", "joomla": "joomla", "drupal": "drupal",
		"laravel": "laravel", "spring boot": "spring", "django": "django",
		"rails": "rails", "next.js": "nextjs", "nuxt": "nuxt", "gatsby": "gatsby",
		"apache": "apache", "nginx": "nginx", "microsoft-iis": "iis",
		"tomcat": "tomcat", "php": "php", "asp.net": "aspnet",
		"express": "node", "react": "react", "jquery": "jquery",
		"symfony": "symfony", "flask": "flask", "fastapi": "fastapi",
		"magento": "magento", "jenkins": "jenkins", "codeigniter": "codeigniter",
	}
	set := map[string]bool{}
	for _, t := range techs {
		n := strings.ToLower(t.Name)
		for k, v := range m {
			if strings.Contains(n, k) {
				set[v] = true
			}
		}
	}
	var out []string
	for k := range set {
		out = append(out, k)
	}
	return out
}

// parseFinding decodes one nuclei JSONL result line. Stats lines and
// malformed input return ok == false.
func parseFinding(line, target string) (model.Finding, bool) {
	var n njson
	if json.Unmarshal([]byte(line), &n) != nil || n.TemplateID == "" {
		return model.Finding{}, false
	}
	f := model.Finding{
		ID:          "nuclei-" + n.TemplateID,
		Title:       n.Info.Name,
		Severity:    model.Severity(strings.ToLower(n.Info.Severity)),
		Category:    "nuclei",
		Target:      target,
		URL:         n.MatchedAt,
		Description: n.Info.Description,
		Repro:       "nuclei -u " + target + " -t " + n.TemplateID + " -jsonl -nc",
		Source:      "nuclei",
		Status:      "template-reported",
		References:  n.Info.Reference,
		Technique:   "nuclei template " + n.TemplateID,
	}
	if len(n.Info.Classification.CWEID) > 0 {
		f.CWE = n.Info.Classification.CWEID[0]
	}
	if n.Info.Classification.CVSSScore > 0 {
		f.CVSSScore = n.Info.Classification.CVSSScore
	}
	if n.Info.Classification.CVSSMetrics != "" {
		f.CVSS = n.Info.Classification.CVSSMetrics
	}
	if f.URL == "" {
		f.URL = n.Host
	}
	return f, true
}

// parseStats decodes one nuclei stats JSON line.
func parseStats(line string) (cur, total int, matched string, ok bool) {
	var st nstats
	if json.Unmarshal([]byte(line), &st) != nil || st.Total == "" {
		return 0, 0, "", false
	}
	cur, _ = strconv.Atoi(st.Requests)
	total, _ = strconv.Atoi(st.Total)
	return cur, total, st.Matched, true
}

// buildArgs assembles the nuclei invocation. Custom headers (bug-bounty
// identification, auth extras) are forwarded as -H alongside UA/Cookie.
func buildArgs(target string, techs []model.TechResult, o Options) []string {
	rate := o.Rate
	if rate <= 0 {
		rate = 3
	}
	sev := o.Severity
	if sev == "" {
		sev = "medium,high,critical"
	}
	args := []string{
		"-u", target, "-jsonl", "-nc",
		"-rl", strconv.Itoa(rate),
		"-severity", sev,
		// keep it non-intrusive: no DoS/fuzz/brute-force/default-login templates
		"-etags", "dos,fuzz,intrusive,brute-force,default-login",
		"-stats", "-si", "2",
	}
	if o.Threads > 0 {
		args = append(args, "-c", strconv.Itoa(o.Threads))
	}
	if o.Proxy != "" {
		args = append(args, "-proxy", o.Proxy)
	}
	seen := map[string]bool{}
	if o.RandomAgent {
		args = append(args, "-random-agent")
		seen["user-agent"] = true
	} else if o.UA != "" {
		args = append(args, "-H", "User-Agent: "+o.UA)
		seen["user-agent"] = true
	}
	if o.Cookie != "" {
		args = append(args, "-H", "Cookie: "+o.Cookie)
		seen["cookie"] = true
	}
	for k, v := range o.Headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || seen[lk] || strings.ContainsAny(k+v, "\r\n") {
			continue // skip duplicates and header-injection attempts
		}
		seen[lk] = true
		args = append(args, "-H", k+": "+v)
	}
	tags := tagsFor(techs)
	if len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, ","))
	} else {
		args = append(args, "-tags", "misconfig,exposures,takeovers,tech")
	}
	return args
}

// Run executes nuclei against target and returns normalised findings.
// Findings are streamed to u as they arrive; nuclei's own stats update the bar.
func Run(target string, techs []model.TechResult, o Options, u *ui.UI) ([]model.Finding, error) {
	rate := o.Rate
	if rate <= 0 {
		rate = 3
	}
	sev := o.Severity
	if sev == "" {
		sev = "medium,high,critical"
	}
	args := buildArgs(target, techs, o)
	tags := tagsFor(techs)

	u.Phase("NUCLEI", "hybrid templates · severity "+sev)
	if len(tags) > 0 {
		u.Info("nuclei: tech tags → %s", strings.Join(tags, ", "))
	} else {
		u.Info("nuclei: generic tags → misconfig, exposures, takeovers, tech")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nuclei", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		u.Err("nuclei: %v", err)
		return nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		u.Err("nuclei: %v", err)
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		u.Err("nuclei: failed to start: %v", err)
		return nil, err
	}

	var findings []model.Finding
	var wg sync.WaitGroup
	wg.Add(2)

	// stdout = JSONL findings + periodic stats JSON
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if !strings.HasPrefix(line, "{") {
				continue
			}
			if f, ok := parseFinding(line, target); ok {
				findings = append(findings, f)
				u.Hit(f.Severity, f.Title, f.URL)
				continue
			}
			if cur, total, matched, ok := parseStats(line); ok {
				u.Bar(cur, total, "nuclei · "+matched+" matched")
			}
		}
	}()

	// stderr = logs and stats
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 0, 64<<10), 2<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			if m := templatesRe.FindStringSubmatch(line); m != nil {
				u.Info("nuclei: %s template(s) loaded", m[1])
				continue
			}
			switch {
			case strings.Contains(line, "[WRN]"):
				u.Warn("nuclei: %s", tsRe.ReplaceAllString(line, ""))
			case strings.Contains(line, "[ERR]") || strings.Contains(line, "[FTL]"):
				u.Err("nuclei: %s", tsRe.ReplaceAllString(line, ""))
			case statsRe.MatchString(line):
				m := statsRe.FindStringSubmatch(line)
				cur, _ := strconv.Atoi(m[1])
				total := 0
				if m[2] != "" {
					total, _ = strconv.Atoi(m[2])
				}
				label := "nuclei request"
				if mm := matchedRe.FindStringSubmatch(line); mm != nil {
					label = "nuclei · " + mm[1] + " matched"
				}
				u.Bar(cur, total, label)
			}
		}
	}()

	wg.Wait()
	werr := cmd.Wait()
	if ctx.Err() == context.DeadlineExceeded {
		u.Warn("nuclei: 6m timeout reached — partial results kept")
	} else if werr != nil && len(findings) == 0 {
		u.Warn("nuclei: exited with %v", werr)
	}
	return findings, nil
}
