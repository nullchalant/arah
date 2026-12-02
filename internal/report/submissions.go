// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package report

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nullchalant/arah/internal/model"
)

// writeSubmissions writes one bug-bounty-style draft per finding at or above
// the configured minimum severity. Failures are best-effort: the report itself
// has already been written.
func writeSubmissions(outdir string, rep model.Report, opt Options) {
	min := opt.MinSeverity.Rank()
	if min <= 0 {
		min = model.SevInfo.Rank()
	}
	dir := filepath.Join(outdir, "submissions")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	n := 0
	var index []string
	for _, f := range rep.Findings {
		if f.Severity.Rank() < min {
			continue
		}
		n++
		name := fmt.Sprintf("%02d-%s-%s.md", n, sanitize(string(f.Severity)), sanitize(f.ID))
		if err := os.WriteFile(filepath.Join(dir, name), []byte(buildSubmission(rep, f, opt)), 0o644); err != nil {
			continue
		}
		index = append(index, fmt.Sprintf("- [%s — %s](%s)", strings.ToUpper(string(f.Severity)), f.Title, name))
	}
	if len(index) > 0 {
		var b strings.Builder
		fmt.Fprintf(&b, "# Submission drafts — %s\n\n", rep.Host)
		b.WriteString("One draft per finding, ready to adapt for the program's web form.\n\n")
		b.WriteString(strings.Join(index, "\n"))
		b.WriteString("\n")
		_ = os.WriteFile(filepath.Join(dir, "README.md"), []byte(b.String()), 0o644)
	}
}

func buildSubmission(rep model.Report, f model.Finding, opt Options) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s — %s\n\n", f.Title, rep.Host)

	b.WriteString("| Field | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Asset | `%s` |\n", f.URL)
	fmt.Fprintf(&b, "| Host | `%s` |\n", rep.Host)
	if program := submissionProgram(rep, opt); program != "" {
		fmt.Fprintf(&b, "| Program | %s |\n", program)
	}
	fmt.Fprintf(&b, "| Severity | %s |\n", strings.ToUpper(string(f.Severity)))
	if f.CWE != "" {
		fmt.Fprintf(&b, "| CWE | %s |\n", f.CWE)
	}
	if f.CVSSScore > 0 {
		fmt.Fprintf(&b, "| CVSS | %.1f (indicative) `%s` |\n", f.CVSSScore, f.CVSS)
	}
	if f.Status != "" {
		fmt.Fprintf(&b, "| Status | %s |\n", f.Status)
	}
	if f.Technique != "" {
		fmt.Fprintf(&b, "| Technique | %s |\n", f.Technique)
	}
	if rep.Run != nil {
		fmt.Fprintf(&b, "| Tool | ARAH v%s |\n", rep.Run.Version)
	}
	b.WriteString("\n")

	b.WriteString("## Summary\n\n")
	if f.Description != "" {
		b.WriteString(f.Description)
	} else {
		b.WriteString(f.Title)
	}
	b.WriteString("\n\n")

	b.WriteString("## Affected asset\n\n")
	fmt.Fprintf(&b, "- URL: `%s`\n", f.URL)
	if f.Target != "" && f.Target != f.URL {
		fmt.Fprintf(&b, "- Target: `%s`\n", f.Target)
	}
	b.WriteString("\n")

	if f.Repro != "" {
		b.WriteString("## Steps to reproduce\n\n1. Run:\n\n```bash\n")
		b.WriteString(strings.TrimSpace(f.Repro))
		b.WriteString("\n```\n\n")
		if f.Expected != "" {
			fmt.Fprintf(&b, "2. Expected: %s\n\n", f.Expected)
		}
	}

	if f.Evidence != "" {
		b.WriteString("## Evidence\n\n```\n")
		b.WriteString(strings.TrimSpace(f.Evidence))
		b.WriteString("\n```\n\n")
	}

	if f.Impact != "" {
		fmt.Fprintf(&b, "## Impact\n\n%s\n\n", f.Impact)
	}
	if f.Remediation != "" {
		fmt.Fprintf(&b, "## Remediation\n\n%s\n\n", f.Remediation)
	}

	b.WriteString("## Scope & limitations\n\n")
	b.WriteString("- One host, GET-only; no state-changing request was sent.\n")
	if rep.Run != nil && rep.Run.Mode == "authorized" {
		b.WriteString("- Authorization was confirmed by the operator (`-authorized`).\n")
	}
	if strings.Contains(strings.ToLower(f.Status), "not verified") || strings.HasPrefix(strings.ToLower(f.Status), "potential") {
		b.WriteString("- Browser execution was **not** verified by ARAH; confirm manually before submission.\n")
	}
	if f.Status == "candidate" {
		b.WriteString("- This is a **candidate**; validate validity and scope before using the value.\n")
	}
	b.WriteString("- CVSS is indicative and should be adjusted to the program's scoring.\n\n")

	if len(f.References) > 0 {
		b.WriteString("## References\n\n")
		for _, ref := range f.References {
			fmt.Fprintf(&b, "- %s\n", ref)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func submissionProgram(rep model.Report, opt Options) string {
	if rep.Run != nil && rep.Run.Program != "" {
		return rep.Run.Program
	}
	return opt.Program
}
