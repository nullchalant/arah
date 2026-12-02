// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package report writes ARAH's Markdown + JSON output and per-finding evidence.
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

// Write persists report.md, report.json and evidence files under outdir.
func Write(outdir string, rep model.Report) (mdPath, jsonPath string, err error) {
	if err := os.MkdirAll(outdir, 0o755); err != nil {
		return "", "", err
	}
	evDir := filepath.Join(outdir, "evidence")
	_ = os.MkdirAll(evDir, 0o755)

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
	return mdPath, jsonPath, nil
}

func buildMD(rep model.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# ARAH Framework report — %s\n\n", rep.Target)
	fmt.Fprintf(&b, "| Field | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Host | `%s` |\n", rep.Host)
	fmt.Fprintf(&b, "| Status | %d |\n", rep.Status)
	if rep.Title != "" {
		fmt.Fprintf(&b, "| Title | %s |\n", rep.Title)
	}
	if rep.Server != "" {
		fmt.Fprintf(&b, "| Server | %s |\n", rep.Server)
	}
	if rep.PoweredBy != "" {
		fmt.Fprintf(&b, "| X-Powered-By | %s |\n", rep.PoweredBy)
	}
	fmt.Fprintf(&b, "| Started | %s |\n", rep.StartedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "| Finished | %s |\n", rep.FinishedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "| Findings | %d |\n\n", len(rep.Findings))

	if len(rep.Tech) > 0 {
		fmt.Fprintf(&b, "## Detected tech\n\n")
		for _, t := range rep.Tech {
			fmt.Fprintf(&b, "- **%s** (%s, %d%%) — %s\n", t.Name, t.Category, t.Confidence, t.Evidence)
		}
		b.WriteString("\n")
	}
	if rep.TLS != nil {
		fmt.Fprintf(&b, "## TLS\n\n")
		fmt.Fprintf(&b, "- Subject: `%s`\n- Issuer: `%s`\n- Valid: %s → %s\n- SANs: %s\n\n",
			rep.TLS.Subject, rep.TLS.Issuer, rep.TLS.NotBefore, rep.TLS.NotAfter, strings.Join(rep.TLS.DNSNames, ", "))
	}

	b.WriteString("## Findings\n\n")
	if len(rep.Findings) == 0 {
		b.WriteString("_No findings._\n\n")
	}
	for i, f := range rep.Findings {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(string(f.Severity)), f.Title)
		if f.URL != "" {
			fmt.Fprintf(&b, "- URL: `%s`\n", f.URL)
		}
		fmt.Fprintf(&b, "- Category: %s · Source: %s\n", f.Category, f.Source)
		if f.Description != "" {
			fmt.Fprintf(&b, "- %s\n", f.Description)
		}
		if f.Evidence != "" {
			fmt.Fprintf(&b, "\n**Evidence**\n\n```\n%s\n```\n", f.Evidence)
		}
		if f.Repro != "" {
			fmt.Fprintf(&b, "\n**Repro**\n\n```bash\n%s\n```\n", f.Repro)
		}
		b.WriteString("\n")
	}

	if len(rep.Surface) > 0 {
		fmt.Fprintf(&b, "## Surface map (%d parameter(s))\n\n", len(rep.Surface))
		fmt.Fprintf(&b, "Machine-readable map for a control-testing pass: `surface.json`.\n\n")
		fmt.Fprintf(&b, "| Param | Context | Encoding | Source | URL |\n|---|---|---|---|---|\n")
		limit := len(rep.Surface)
		if limit > 40 {
			limit = 40
		}
		for _, s := range rep.Surface[:limit] {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | `%s` |\n",
				s.Param, s.Context, s.Encoding, s.Source, strings.ReplaceAll(s.URL, "|", "%7C"))
		}
		if len(rep.Surface) > limit {
			fmt.Fprintf(&b, "\n_… %d more in `surface.json`._\n", len(rep.Surface)-limit)
		}
		b.WriteString("\n")
	}

	if js := rep.JSSurface; js != nil && len(js.Bundles) > 0 {
		fmt.Fprintf(&b, "## JS surface (%d bundle(s))\n\n", len(js.Bundles))
		fmt.Fprintf(&b, "Machine-readable map: `jssurface.json`.\n\n")
		fmt.Fprintf(&b, "| Bundle | Status | Map | Sources | First-party | Extracted |\n|---|---|---|---|---|---|\n")
		for _, x := range js.Bundles {
			mapCell := "—"
			if x.MapURL != "" {
				mapCell = fmt.Sprintf("%d", x.MapStatus)
			}
			extracted := "—"
			if x.ExtractedDir != "" {
				extracted = "yes"
			}
			fmt.Fprintf(&b, "| `%s` | %d | %s | %d | %d | %s |\n",
				strings.ReplaceAll(x.URL, "|", "%7C"), x.Status, mapCell, x.Sources, x.FirstParty, extracted)
		}
		if js.SourcesDir != "" {
			fmt.Fprintf(&b, "\nExtracted sources: `%s`\n", js.SourcesDir)
		}
		if len(js.Endpoints) > 0 {
			fmt.Fprintf(&b, "\n### JS endpoints (%d)\n\n", len(js.Endpoints))
			limit := len(js.Endpoints)
			if limit > 30 {
				limit = 30
			}
			for _, e := range js.Endpoints[:limit] {
				fmt.Fprintf(&b, "- `%s`\n", e)
			}
			if len(js.Endpoints) > limit {
				fmt.Fprintf(&b, "- _… %d more in `jssurface.json`._\n", len(js.Endpoints)-limit)
			}
		}
		if len(js.Flags) > 0 {
			fmt.Fprintf(&b, "\n### Feature flags (%d)\n\n", len(js.Flags))
			for _, f := range js.Flags {
				fmt.Fprintf(&b, "- `%s`\n", f)
			}
		}
		if len(js.Params) > 0 {
			fmt.Fprintf(&b, "\n### JS parameters (%d)\n\n", len(js.Params))
			for _, p := range js.Params {
				fmt.Fprintf(&b, "- `%s`\n", p)
			}
		}
		if len(js.SecretHints) > 0 {
			fmt.Fprintf(&b, "\n### Credential candidates (%d, redacted)\n\n", len(js.SecretHints))
			fmt.Fprintf(&b, "| Kind | File | Line | Value |\n|---|---|---|---|\n")
			limit := len(js.SecretHints)
			if limit > 12 {
				limit = 12
			}
			for _, h := range js.SecretHints[:limit] {
				fmt.Fprintf(&b, "| %s | `%s` | %d | `%s` |\n", h.Kind, h.File, h.Line, h.Redacted)
			}
		}
		b.WriteString("\n")
	}

	if len(rep.Routes) > 0 {
		fmt.Fprintf(&b, "## Discovered routes (%d)\n\n", len(rep.Routes))
		for _, r := range rep.Routes {
			fmt.Fprintf(&b, "- `%s`\n", r)
		}
		b.WriteString("\n")
	}
	if rep.Robots != "" {
		fmt.Fprintf(&b, "## robots.txt\n\n```\n%s\n```\n\n", strings.TrimSpace(rep.Robots))
	}
	if len(rep.Sitemap) > 0 {
		fmt.Fprintf(&b, "## sitemap.xml (%d)\n\n", len(rep.Sitemap))
		for _, s := range rep.Sitemap {
			fmt.Fprintf(&b, "- %s\n", s)
		}
		b.WriteString("\n")
	}
	if len(rep.Notes) > 0 {
		fmt.Fprintf(&b, "## Notes\n\n")
		for _, n := range rep.Notes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
		b.WriteString("\n")
	}
	return b.String()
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
