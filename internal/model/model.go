// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package model holds ARAH's shared data types.
package model

import "time"

// Severity mirrors nuclei/CVSS-style buckets.
type Severity string

const (
	SevInfo     Severity = "info"
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

// Rank gives sort order (higher = more severe).
func (s Severity) Rank() int {
	switch s {
	case SevCritical:
		return 5
	case SevHigh:
		return 4
	case SevMedium:
		return 3
	case SevLow:
		return 2
	case SevInfo:
		return 1
	}
	return 0
}

// Finding is a single result, always with a reproduction command.
type Finding struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	Target      string   `json:"target"`
	URL         string   `json:"url"`
	Evidence    string   `json:"evidence,omitempty"`
	Repro       string   `json:"repro,omitempty"`
	Description string   `json:"description,omitempty"`
	Tech        []string `json:"tech,omitempty"`
	Source      string   `json:"source"` // "arah" | "nuclei"

	// Assessment metadata filled by report.Enrich (bug-bounty report fields).
	CWE         string   `json:"cwe,omitempty"`
	CVSS        string   `json:"cvss,omitempty"` // vector
	CVSSScore   float64  `json:"cvss_score,omitempty"`
	Status      string   `json:"status,omitempty"` // confirmed | potential | candidate | informational | template-reported
	Impact      string   `json:"impact,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Expected    string   `json:"expected,omitempty"`
	Technique   string   `json:"technique,omitempty"`
	References  []string `json:"references,omitempty"`
}

// RunInfo is the sanitized, report-friendly description of one run.
type RunInfo struct {
	Version  string   `json:"version"`
	Mode     string   `json:"mode"` // passive | authorized
	Rate     int      `json:"rate"`
	UA       string   `json:"ua,omitempty"`
	Proxy    string   `json:"proxy,omitempty"`   // masked
	Headers  []string `json:"headers,omitempty"` // header names only
	Cookie   bool     `json:"cookie,omitempty"`
	Phases   []string `json:"phases,omitempty"`
	Requests int      `json:"requests,omitempty"`
	Program  string   `json:"program,omitempty"`
}

// Technique is one tech-matched technique and its manual follow-up.
type Technique struct {
	Tech     string `json:"tech"`
	Name     string `json:"name"`
	FollowUp string `json:"follow_up,omitempty"`
}

// TechResult is a detected technology.
type TechResult struct {
	Name       string `json:"name"`
	Category   string `json:"category"`
	Evidence   string `json:"evidence,omitempty"`
	Confidence int    `json:"confidence"`
}

// TLSInfo is a certificate summary.
type TLSInfo struct {
	Subject   string   `json:"subject,omitempty"`
	Issuer    string   `json:"issuer,omitempty"`
	NotBefore string   `json:"not_before,omitempty"`
	NotAfter  string   `json:"not_after,omitempty"`
	DNSNames  []string `json:"dns_names,omitempty"`
}

// SurfaceEntry is one mapped parameter and its observed reflection behavior.
// It is the hand-off artifact for a separate control-testing/payload stage.
type SurfaceEntry struct {
	URL         string   `json:"url"`
	Param       string   `json:"param"`
	Source      string   `json:"source"`             // seed | harvested | guessed | imported
	GF          []string `json:"gf,omitempty"`       // GF-style pattern tags (xss, redirect, ssrf, …)
	Context     string   `json:"context,omitempty"`  // redirect | client-redirect | auth-required | text | attribute | unquoted | script | style | rcdata | comment | non-html | none
	Encoding    string   `json:"encoding,omitempty"` // raw | encoded | none
	Status      int      `json:"status,omitempty"`
	ContentType string   `json:"content_type,omitempty"`
	CSP         string   `json:"csp,omitempty"`
	Proof       string   `json:"proof,omitempty"`
	Redirect    string   `json:"redirect,omitempty"`
	FindingID   string   `json:"finding_id,omitempty"`
	Severity    Severity `json:"severity,omitempty"`
}

// JSBundle is one client-side bundle analysed by the JS surface pass.
type JSBundle struct {
	URL          string `json:"url"`
	Status       int    `json:"status"`
	Size         int    `json:"size,omitempty"`
	MapURL       string `json:"map_url,omitempty"`
	MapStatus    int    `json:"map_status,omitempty"`
	MapSize      int64  `json:"map_size,omitempty"`
	Sources      int    `json:"sources,omitempty"`
	FirstParty   int    `json:"first_party,omitempty"`
	ExtractedDir string `json:"extracted_dir,omitempty"`
	Note         string `json:"note,omitempty"`
}

// JSSecretHint is a redacted credential candidate found in client-side code.
type JSSecretHint struct {
	Kind     string `json:"kind"`
	File     string `json:"file"`
	Line     int    `json:"line,omitempty"`
	Redacted string `json:"redacted"`
}

// JSSurface is the machine-readable result of the JS surface pass.
type JSSurface struct {
	Bundles      []JSBundle     `json:"bundles,omitempty"`
	Endpoints    []string       `json:"endpoints,omitempty"`
	Routes       []string       `json:"routes,omitempty"`
	Flags        []string       `json:"flags,omitempty"`
	Params       []string       `json:"params,omitempty"`
	SecretHints  []JSSecretHint `json:"secret_hints,omitempty"`
	SourcesDir   string         `json:"sources_dir,omitempty"`
	SkippedHosts int            `json:"skipped_out_of_scope,omitempty"`
}

// Report is the full result of one ARAH run.
type Report struct {
	Tool       string         `json:"tool"`
	Target     string         `json:"target"`
	Host       string         `json:"host"`
	StartedAt  time.Time      `json:"started_at"`
	FinishedAt time.Time      `json:"finished_at"`
	Status     int            `json:"status"`
	Title      string         `json:"title,omitempty"`
	Server     string         `json:"server,omitempty"`
	PoweredBy  string         `json:"powered_by,omitempty"`
	TLS        *TLSInfo       `json:"tls,omitempty"`
	Tech       []TechResult   `json:"tech"`
	WAF        []string       `json:"waf,omitempty"`
	Routes     []string       `json:"routes,omitempty"`
	Robots     string         `json:"robots,omitempty"`
	Sitemap    []string       `json:"sitemap,omitempty"`
	Findings   []Finding      `json:"findings"`
	Surface    []SurfaceEntry `json:"surface,omitempty"`
	JSSurface  *JSSurface     `json:"js_surface,omitempty"`
	Techniques []Technique    `json:"techniques,omitempty"`
	Run        *RunInfo       `json:"run,omitempty"`
	Notes      []string       `json:"notes,omitempty"`
}
