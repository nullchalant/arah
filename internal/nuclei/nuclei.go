// Package nuclei is ARAH's optional hybrid layer: it shells out to the real
// nuclei binary (never reimplements the engine) and normalises its JSONL.
package nuclei

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"arah/internal/model"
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
		Name        string   `json:"name"`
		Severity    string   `json:"severity"`
		Description string   `json:"description"`
		Tags        []string `json:"tags"`
	} `json:"info"`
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

// Run executes nuclei against target and returns normalised findings.
func Run(target string, techs []model.TechResult, o Options) ([]model.Finding, error) {
	rate := o.Rate
	if rate <= 0 {
		rate = 3
	}
	sev := o.Severity
	if sev == "" {
		sev = "medium,high,critical"
	}
	args := []string{
		"-u", target, "-jsonl", "-silent", "-nc",
		"-rl", strconv.Itoa(rate),
		"-severity", sev,
		// keep it non-intrusive: no DoS/fuzz/brute-force/default-login templates
		"-etags", "dos,fuzz,intrusive,brute-force,default-login",
	}
	if o.Threads > 0 {
		args = append(args, "-c", strconv.Itoa(o.Threads))
	}
	if o.Proxy != "" {
		args = append(args, "-proxy", o.Proxy)
	}
	if o.RandomAgent {
		args = append(args, "-random-agent")
	} else if o.UA != "" {
		args = append(args, "-H", "User-Agent: "+o.UA)
	}
	if o.Cookie != "" {
		args = append(args, "-H", "Cookie: "+o.Cookie)
	}
	if tags := tagsFor(techs); len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, ","))
	} else {
		args = append(args, "-tags", "misconfig,exposures,takeovers,tech")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nuclei", args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	_ = cmd.Run() // timeouts/partial output are fine

	var findings []model.Finding
	for _, line := range strings.Split(out.String(), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var n njson
		if json.Unmarshal([]byte(line), &n) != nil {
			continue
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
		}
		if f.URL == "" {
			f.URL = n.Host
		}
		findings = append(findings, f)
	}
	return findings, nil
}
