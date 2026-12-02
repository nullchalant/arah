// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package report writes ARAH's Markdown + JSON output and per-finding evidence,
// including bug-bounty-style submission drafts.
package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/nullchalant/arah/internal/model"
)

// Options controls report extras.
type Options struct {
	Submissions bool           // write submissions/<n>-<sev>-<id>.md
	MinSeverity model.Severity // minimum severity for submission drafts (info = all)
	Program     string         // program/program name shown in the report
}

// Write persists report.md, report.json and evidence files under outdir.
func Write(outdir string, rep model.Report, opt Options) (mdPath, jsonPath string, err error) {
	if err := os.MkdirAll(outdir, 0o755); err != nil {
		return "", "", err
	}
	evDir := filepath.Join(outdir, "evidence")
	_ = os.MkdirAll(evDir, 0o755)

	for i := range rep.Findings {
		Enrich(&rep.Findings[i], rep.Tech)
	}
	rep.Techniques = TechniquesFor(rep.Tech)
	if rep.Run != nil && opt.Program != "" {
		rep.Run.Program = opt.Program
	}

	sort.SliceStable(rep.Findings, func(i, j int) bool {
		return rep.Findings[i].Severity.Rank() > rep.Findings[j].Severity.Rank()
	})

	jb, _ := json.MarshalIndent(rep, "", "  ")
	jsonPath = filepath.Join(outdir, "report.json")
	if err = os.WriteFile(jsonPath, jb, 0o644); err != nil {
		return "", "", err
	}

	for i, f := range rep.Findings {
		if f.Evidence == "" {
			continue
		}
		name := fmt.Sprintf("%02d-%s.txt", i+1, sanitize(f.ID))
		_ = os.WriteFile(filepath.Join(evDir, name), []byte(f.Evidence), 0o644)
	}

	// Machine-readable surface map for a separate control-testing/payload stage.
	if len(rep.Surface) > 0 {
		sb, _ := json.MarshalIndent(rep.Surface, "", "  ")
		_ = os.WriteFile(filepath.Join(outdir, "surface.json"), sb, 0o644)
	}

	mdPath = filepath.Join(outdir, "report.md")
	if err = os.WriteFile(mdPath, []byte(buildMD(rep)), 0o644); err != nil {
		return "", "", err
	}
	if opt.Submissions {
		writeSubmissions(outdir, rep, opt)
	}
	return mdPath, jsonPath, nil
}

func buildMD(rep model.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# ARAH assessment — %s\n\n", rep.Host)
	fmt.Fprintf(&b, "**Target:** `%s`  \n", rep.Target)
	if rep.Run != nil {
		fmt.Fprintf(&b, "**Mode:** %s · **Tool:** ARAH v%s · **Requests:** %d  \n",
			runOr(rep.Run.Mode, "unknown"), rep.Run.Version, rep.Run.Requests)
	} else {
		fmt.Fprintf(&b, "**Tool:** %s  \n", rep.Tool)
	}
	b.WriteString("\n")

	writeRunTable(&b, rep)
	writeScope(&b, rep)
	writeSummary(&b, rep)
	writeOverview(&b, rep)
	writeFindings(&b, rep)
	writeTechniques(&b, rep)
	writeAppendix(&b, rep)
	return b.String()
}

func writeRunTable(b *strings.Builder, rep model.Report) {
	b.WriteString("## Run configuration\n\n")
	b.WriteString("| Field | Value |\n|---|---|\n")
	fmt.Fprintf(b, "| Target | `%s` |\n", rep.Target)
	fmt.Fprintf(b, "| Host | `%s` |\n", rep.Host)
	fmt.Fprintf(b, "| Status | %d |\n", rep.Status)
	if rep.Title != "" {
		fmt.Fprintf(b, "| Title | %s |\n", rep.Title)
	}
	if rep.Server != "" {
		fmt.Fprintf(b, "| Server | %s |\n", rep.Server)
	}
	if rep.PoweredBy != "" {
		fmt.Fprintf(b, "| X-Powered-By | %s |\n", rep.PoweredBy)
	}
	fmt.Fprintf(b, "| Started | %s |\n", rep.StartedAt.Format(time.RFC3339))
	fmt.Fprintf(b, "| Finished | %s |\n", rep.FinishedAt.Format(time.RFC3339))
	fmt.Fprintf(b, "| Duration | %s |\n", rep.FinishedAt.Sub(rep.StartedAt).Round(time.Second))
	if rep.Run != nil {
		fmt.Fprintf(b, "| Mode | %s |\n", runOr(rep.Run.Mode, "unknown"))
		if rep.Run.Rate > 0 {
			fmt.Fprintf(b, "| Rate limit | %d req/s |\n", rep.Run.Rate)
		}
		if rep.Run.UA != "" {
			fmt.Fprintf(b, "| User-Agent | `%s` |\n", rep.Run.UA)
		}
		if rep.Run.Proxy != "" {
			fmt.Fprintf(b, "| Proxy | `%s` |\n", rep.Run.Proxy)
		}
		if len(rep.Run.Headers) > 0 {
			fmt.Fprintf(b, "| Custom headers | %s |\n", strings.Join(rep.Run.Headers, ", "))
		}
		if rep.Run.Cookie {
			b.WriteString("| Cookie supplied | yes (value not stored) |\n")
		}
		if len(rep.Run.Phases) > 0 {
			fmt.Fprintf(b, "| Phases | %s |\n", strings.Join(rep.Run.Phases, " → "))
		}
		if rep.Run.Program != "" {
			fmt.Fprintf(b, "| Program | %s |\n", rep.Run.Program)
		}
	}
	fmt.Fprintf(b, "| Findings | %d |\n\n", len(rep.Findings))
}

func writeScope(b *strings.Builder, rep model.Report) {
	b.WriteString("## Scope & methodology\n\n")
	b.WriteString("- Single host, GET-first, scope-locked: off-host redirects are not followed.\n")
	if rep.Run != nil && rep.Run.Mode == "authorized" {
		b.WriteString("- Authorization was confirmed by the operator (`-authorized`); ARAH sent no POST/PUT/DELETE.\n")
	} else {
		b.WriteString("- Passive run: recon + fingerprint only; no active checks were enabled.\n")
	}
	b.WriteString("- Every finding includes a reproduction command; browser execution is **not** verified unless the status says so.\n")
	b.WriteString("- CVSS values are **indicative** (finding-class based), not an environmental score.\n")
	if len(rep.Tech) > 0 {
		var names []string
		for _, t := range rep.Tech {
			names = append(names, t.Name)
		}
		fmt.Fprintf(b, "- Detected stack: %s.\n", strings.Join(names, ", "))
	}
	if len(rep.WAF) > 0 {
		fmt.Fprintf(b, "- WAF/CDN: %s (challenged responses are skipped; re-test via proxy if needed).\n", strings.Join(rep.WAF, ", "))
	}
	b.WriteString("\n")
}

func writeSummary(b *strings.Builder, rep model.Report) {
	b.WriteString("## Executive summary\n\n")
	counts := map[model.Severity]int{}
	for _, f := range rep.Findings {
		counts[f.Severity]++
	}
	var parts []string
	for _, s := range []model.Severity{model.SevCritical, model.SevHigh, model.SevMedium, model.SevLow, model.SevInfo} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	if len(parts) == 0 {
		b.WriteString("No findings were recorded.\n\n")
	} else {
		fmt.Fprintf(b, "**%d finding(s):** %s.\n\n", len(rep.Findings), strings.Join(parts, ", "))
		limit := len(rep.Findings)
		if limit > 3 {
			limit = 3
		}
		for i := 0; i < limit; i++ {
			f := rep.Findings[i]
			fmt.Fprintf(b, "- **%s** — %s (`%s`)\n", strings.ToUpper(string(f.Severity)), f.Title, f.URL)
		}
		b.WriteString("\n")
	}
	if js := rep.JSSurface; js != nil && len(js.Bundles) > 0 {
		fmt.Fprintf(b, "JS surface: %d bundle(s), %d source map(s), %d endpoint(s), %d flag(s), %d param(s).\n",
			len(js.Bundles), jsMapCount(js), len(js.Endpoints), len(js.Flags), len(js.Params))
		if js.SourcesDir != "" {
			fmt.Fprintf(b, "Extracted sources: `%s`.\n", js.SourcesDir)
		}
		b.WriteString("\n")
	}
	b.WriteString("Per-finding submission drafts (when enabled) are in `submissions/`.\n\n")
}

func writeOverview(b *strings.Builder, rep model.Report) {
	b.WriteString("## Findings overview\n\n")
	if len(rep.Findings) == 0 {
		b.WriteString("_No findings._\n\n")
		return
	}
	b.WriteString("| # | Severity | CWE | CVSS | Title | Status | Asset |\n|---|---|---|---|---|---|---|\n")
	for i, f := range rep.Findings {
		cvss := "—"
		if f.CVSSScore > 0 {
			cvss = fmt.Sprintf("%.1f", f.CVSSScore)
		}
		cwe := f.CWE
		if cwe == "" {
			cwe = "—"
		}
		fmt.Fprintf(b, "| %d | %s | %s | %s | %s | %s | `%s` |\n",
			i+1, strings.ToUpper(string(f.Severity)), cwe, cvss,
			escapeTable(f.Title), runOr(f.Status, "—"), strings.ReplaceAll(f.URL, "|", "%7C"))
	}
	b.WriteString("\n")
}

func writeFindings(b *strings.Builder, rep model.Report) {
	if len(rep.Findings) == 0 {
		return
	}
	b.WriteString("## Findings\n\n")
	for i, f := range rep.Findings {
		fmt.Fprintf(b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(string(f.Severity)), f.Title)
		b.WriteString("| Field | Value |\n|---|---|\n")
		if f.CWE != "" {
			fmt.Fprintf(b, "| CWE | %s |\n", f.CWE)
		}
		if f.CVSSScore > 0 {
			fmt.Fprintf(b, "| CVSS | %.1f (indicative) `%s` |\n", f.CVSSScore, f.CVSS)
		}
		if f.Status != "" {
			fmt.Fprintf(b, "| Status | %s |\n", f.Status)
		}
		if f.Technique != "" {
			fmt.Fprintf(b, "| Technique | %s |\n", f.Technique)
		}
		if f.URL != "" {
			fmt.Fprintf(b, "| Asset | `%s` |\n", f.URL)
		}
		fmt.Fprintf(b, "| Source | %s |\n\n", f.Source)

		if f.Description != "" {
			fmt.Fprintf(b, "**Summary.** %s\n\n", f.Description)
		}
		if f.Repro != "" {
			b.WriteString("#### Steps to reproduce\n\n1. Run:\n\n```bash\n")
			b.WriteString(strings.TrimSpace(f.Repro))
			b.WriteString("\n```\n\n")
			if f.Expected != "" {
				fmt.Fprintf(b, "2. Expected: %s\n\n", f.Expected)
			}
		}
		if f.Evidence != "" {
			b.WriteString("#### Evidence\n\n```\n")
			b.WriteString(strings.TrimSpace(f.Evidence))
			b.WriteString("\n```\n\n")
		}
		if f.Impact != "" {
			fmt.Fprintf(b, "#### Impact\n\n%s\n\n", f.Impact)
		}
		if f.Remediation != "" {
			fmt.Fprintf(b, "#### Remediation\n\n%s\n\n", f.Remediation)
		}
		if len(f.References) > 0 {
			b.WriteString("#### References\n\n")
			for _, r := range f.References {
				fmt.Fprintf(b, "- %s\n", r)
			}
			b.WriteString("\n")
		}
	}
}

func writeTechniques(b *strings.Builder, rep model.Report) {
	if len(rep.Techniques) == 0 {
		return
	}
	b.WriteString("## Tech-matched techniques\n\n")
	b.WriteString("Techniques selected from the detected stack, with manual follow-ups.\n\n")
	b.WriteString("| Tech | Technique | Manual follow-up |\n|---|---|---|\n")
	for _, t := range rep.Techniques {
		fmt.Fprintf(b, "| %s | %s | %s |\n", t.Tech, escapeTable(t.Name), escapeTable(t.FollowUp))
	}
	b.WriteString("\n")
}

func writeAppendix(b *strings.Builder, rep model.Report) {
	if len(rep.Surface) > 0 {
		fmt.Fprintf(b, "## Appendix — surface map (%d parameter(s))\n\n", len(rep.Surface))
		b.WriteString("Machine-readable map: `surface.json`.\n\n")
		b.WriteString("| Param | Context | Encoding | Source | URL |\n|---|---|---|---|---|\n")
		limit := len(rep.Surface)
		if limit > 40 {
			limit = 40
		}
		for _, s := range rep.Surface[:limit] {
			fmt.Fprintf(b, "| `%s` | %s | %s | %s | `%s` |\n",
				s.Param, s.Context, s.Encoding, s.Source, strings.ReplaceAll(s.URL, "|", "%7C"))
		}
		if len(rep.Surface) > limit {
			fmt.Fprintf(b, "\n_… %d more in `surface.json`._\n", len(rep.Surface)-limit)
		}
		b.WriteString("\n")
	}
	if js := rep.JSSurface; js != nil && len(js.Bundles) > 0 {
		fmt.Fprintf(b, "## Appendix — JS surface (%d bundle(s))\n\n", len(js.Bundles))
		b.WriteString("Machine-readable map: `jssurface.json`.\n\n")
		b.WriteString("| Bundle | Status | Map | Sources | First-party | Extracted |\n|---|---|---|---|---|---|\n")
		for _, x := range js.Bundles {
			mapCell := "—"
			if x.MapURL != "" {
				mapCell = fmt.Sprintf("%d", x.MapStatus)
			}
			extracted := "—"
			if x.ExtractedDir != "" {
				extracted = "yes"
			}
			fmt.Fprintf(b, "| `%s` | %d | %s | %d | %d | %s |\n",
				strings.ReplaceAll(x.URL, "|", "%7C"), x.Status, mapCell, x.Sources, x.FirstParty, extracted)
		}
		if js.SourcesDir != "" {
			fmt.Fprintf(b, "\nExtracted sources: `%s`\n", js.SourcesDir)
		}
		if len(js.Endpoints) > 0 {
			fmt.Fprintf(b, "\n### JS endpoints (%d)\n\n", len(js.Endpoints))
			limit := len(js.Endpoints)
			if limit > 30 {
				limit = 30
			}
			for _, e := range js.Endpoints[:limit] {
				fmt.Fprintf(b, "- `%s`\n", e)
			}
			if len(js.Endpoints) > limit {
				fmt.Fprintf(b, "- _… %d more in `jssurface.json`._\n", len(js.Endpoints)-limit)
			}
		}
		if len(js.Flags) > 0 {
			fmt.Fprintf(b, "\n### Feature flags (%d)\n\n", len(js.Flags))
			for _, f := range js.Flags {
				fmt.Fprintf(b, "- `%s`\n", f)
			}
		}
		if len(js.Params) > 0 {
			fmt.Fprintf(b, "\n### JS parameters (%d)\n\n", len(js.Params))
			for _, p := range js.Params {
				fmt.Fprintf(b, "- `%s`\n", p)
			}
		}
		if len(js.SecretHints) > 0 {
			fmt.Fprintf(b, "\n### Credential candidates (%d, redacted)\n\n", len(js.SecretHints))
			b.WriteString("| Kind | File | Line | Value |\n|---|---|---|---|\n")
			limit := len(js.SecretHints)
			if limit > 12 {
				limit = 12
			}
			for _, h := range js.SecretHints[:limit] {
				fmt.Fprintf(b, "| %s | `%s` | %d | `%s` |\n", h.Kind, h.File, h.Line, h.Redacted)
			}
		}
		b.WriteString("\n")
	}
	if len(rep.Routes) > 0 {
		fmt.Fprintf(b, "## Appendix — discovered routes (%d)\n\n", len(rep.Routes))
		for _, r := range rep.Routes {
			fmt.Fprintf(b, "- `%s`\n", r)
		}
		b.WriteString("\n")
	}
	if rep.Robots != "" {
		fmt.Fprintf(b, "## Appendix — robots.txt\n\n```\n%s\n```\n\n", strings.TrimSpace(rep.Robots))
	}
	if len(rep.Sitemap) > 0 {
		fmt.Fprintf(b, "## Appendix — sitemap.xml (%d)\n\n", len(rep.Sitemap))
		for _, s := range rep.Sitemap {
			fmt.Fprintf(b, "- %s\n", s)
		}
		b.WriteString("\n")
	}
	if len(rep.Notes) > 0 {
		b.WriteString("## Appendix — run notes\n\n")
		for _, n := range rep.Notes {
			fmt.Fprintf(b, "- %s\n", n)
		}
		b.WriteString("\n")
	}
}

// jsMapCount returns the number of source maps parsed for the JS surface.
func jsMapCount(j *model.JSSurface) int {
	n := 0
	for _, b := range j.Bundles {
		if b.MapStatus == 200 && b.Sources > 0 {
			n++
		}
	}
	return n
}

func runOr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func escapeTable(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}
