// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nullchalant/arah/internal/model"
)

func TestEnrichExposedEnv(t *testing.T) {
	f := model.Finding{ID: "env", Title: "Exposed .env (config/secrets)", Category: "exposure", Severity: model.SevHigh}
	Enrich(&f, nil)
	if f.CWE != "CWE-538" || f.CVSSScore != 7.5 {
		t.Fatalf("classification: cwe=%q score=%v", f.CWE, f.CVSSScore)
	}
	if f.Status != "confirmed" || f.Impact == "" || f.Remediation == "" || f.Expected == "" {
		t.Fatalf("metadata missing: %+v", f)
	}
	if len(f.References) == 0 {
		t.Fatal("references missing")
	}
}

func TestEnrichXSSWithAngularTech(t *testing.T) {
	f := model.Finding{ID: "reflected-xss-q", Title: "Reflected XSS", Category: "xss", Severity: model.SevHigh}
	Enrich(&f, []model.TechResult{{Name: "Angular"}})
	if !strings.Contains(f.Technique, "Angular") {
		t.Fatalf("tech technique missing: %q", f.Technique)
	}
	if !strings.Contains(f.Remediation, "bypassSecurityTrust") {
		t.Fatalf("tech remediation missing: %q", f.Remediation)
	}
	if f.CWE != "CWE-79" {
		t.Fatalf("cwe = %q", f.CWE)
	}
}

func TestEnrichKeepsNucleiClassification(t *testing.T) {
	f := model.Finding{
		ID: "nuclei-cve-2024-1", Title: "CVE", Category: "nuclei", Severity: model.SevHigh,
		CWE: "CWE-77", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", CVSSScore: 9.8,
	}
	Enrich(&f, nil)
	if f.CWE != "CWE-77" || f.CVSSScore != 9.8 {
		t.Fatalf("nuclei metadata overwritten: %+v", f)
	}
}

func TestTechniquesFor(t *testing.T) {
	rows := TechniquesFor([]model.TechResult{
		{Name: "WordPress"}, {Name: "Spring Boot"}, {Name: "Cloudflare"},
	})
	if len(rows) != 3 {
		t.Fatalf("rows = %d (%+v)", len(rows), rows)
	}
	joined := ""
	for _, r := range rows {
		joined += r.Tech + "|" + r.Name + "|" + r.FollowUp + "\n"
	}
	for _, want := range []string{"WordPress", "Spring Boot", "WAF/CDN", "Actuator"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %s", want, joined)
		}
	}
}

func sampleReport() model.Report {
	return model.Report{
		Tool: "ARAH test", Target: "https://target.example", Host: "target.example",
		Status: 200, Title: "Example", Server: "nginx",
		StartedAt:  time.Now().Add(-2 * time.Second),
		FinishedAt: time.Now(),
		Tech:       []model.TechResult{{Name: "nginx"}, {Name: "React"}},
		Run: &model.RunInfo{
			Version: "test", Mode: "authorized", Rate: 3, UA: "arah-test",
			Headers: []string{"X-Program"}, Phases: []string{"recon", "fingerprint", "checks", "report"},
			Requests: 42,
		},
		Findings: []model.Finding{
			{ID: "env", Title: "Exposed .env (config/secrets)", Severity: model.SevHigh, Category: "exposure",
				Target: "https://target.example", URL: "https://target.example/.env",
				Description: "Environment file is reachable.", Evidence: "APP_KEY=secret", Repro: "curl -sS 'https://target.example/.env'", Source: "arah"},
			{ID: "js-sourcemap-main", Title: "Public source map exposes application source (CWE-538)", Severity: model.SevLow,
				Category: "disclosure", Target: "https://target.example", URL: "https://target.example/main.js.map",
				Description: "Map is public.", Repro: "curl -sSI 'https://target.example/main.js.map'", Source: "arah"},
		},
		Notes: []string{"rate: auto-lowered after 1 throttled response."},
	}
}

func TestWriteReportAndSubmissions(t *testing.T) {
	dir := t.TempDir()
	rep := sampleReport()
	md, js, err := Write(dir, rep, Options{Submissions: true, MinSeverity: model.SevLow, Program: "Test Program"})
	if err != nil {
		t.Fatal(err)
	}
	mdBytes, err := os.ReadFile(md)
	if err != nil {
		t.Fatal(err)
	}
	mdText := string(mdBytes)
	for _, want := range []string{
		"# ARAH assessment — target.example",
		"## Run configuration",
		"## Scope & methodology",
		"## Executive summary",
		"## Findings overview",
		"#### Steps to reproduce",
		"#### Evidence",
		"#### Impact",
		"#### Remediation",
		"## Tech-matched techniques",
		"Test Program",
		"CVSS",
		"CWE-538",
	} {
		if !strings.Contains(mdText, want) {
			t.Errorf("report.md missing %q", want)
		}
	}

	var decoded model.Report
	jsBytes, _ := os.ReadFile(js)
	if err := json.Unmarshal(jsBytes, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Findings[0].CWE == "" || decoded.Findings[0].CVSSScore == 0 {
		t.Fatalf("JSON not enriched: %+v", decoded.Findings[0])
	}
	if len(decoded.Techniques) == 0 {
		t.Fatal("techniques missing from JSON")
	}

	subs, err := os.ReadDir(filepath.Join(dir, "submissions"))
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 3 { // 2 drafts + README index
		t.Fatalf("submissions = %d (%v)", len(subs), subs)
	}
	draft, err := os.ReadFile(filepath.Join(dir, "submissions", "01-high-env.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## Steps to reproduce", "## Impact", "## Scope & limitations", "Test Program", "curl"} {
		if !strings.Contains(string(draft), want) {
			t.Errorf("draft missing %q", want)
		}
	}
}

func TestSubmissionsMinSeverity(t *testing.T) {
	dir := t.TempDir()
	_, _, err := Write(dir, sampleReport(), Options{Submissions: true, MinSeverity: model.SevHigh})
	if err != nil {
		t.Fatal(err)
	}
	subs, err := os.ReadDir(filepath.Join(dir, "submissions"))
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 2 { // one high draft + README
		t.Fatalf("submissions = %d (%v)", len(subs), subs)
	}
}

func TestWriteWithoutSubmissions(t *testing.T) {
	dir := t.TempDir()
	_, _, err := Write(dir, sampleReport(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "submissions")); !os.IsNotExist(err) {
		t.Fatal("submissions directory should not exist")
	}
}
