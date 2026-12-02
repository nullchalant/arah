// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package report

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/nullchalant/arah/internal/model"
)

// WriteSARIF persists rep as SARIF 2.1.0. It returns the file path.
func WriteSARIF(outdir string, rep model.Report, toolVersion string) (string, error) {
	rules := make([]sarifRule, 0, len(rep.Findings))
	results := make([]sarifResult, 0, len(rep.Findings))
	seen := map[string]bool{}

	for _, f := range rep.Findings {
		if !seen[f.ID] {
			seen[f.ID] = true
			rules = append(rules, sarifRule{
				ID:               f.ID,
				Name:             f.ID,
				ShortDescription: sarifText{Text: f.Title},
				Properties: map[string]any{
					"category": f.Category,
					"severity": string(f.Severity),
					"cwe":      f.CWE,
					"status":   f.Status,
					"cvss":     f.CVSSScore,
				},
			})
		}
		uri := f.URL
		if uri == "" {
			uri = f.Target
		}
		msg := f.Title
		if f.Description != "" {
			msg += " — " + f.Description
		}
		res := sarifResult{
			RuleID:  f.ID,
			Level:   sarifLevel(f.Severity),
			Message: sarifText{Text: msg},
			Properties: map[string]any{
				"category": f.Category,
				"severity": string(f.Severity),
				"source":   f.Source,
				"cwe":      f.CWE,
				"status":   f.Status,
				"cvss":     f.CVSSScore,
			},
		}
		if uri != "" {
			res.Locations = []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: uri},
				},
			}}
		}
		results = append(results, res)
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "ARAH",
				Version:        toolVersion,
				InformationURI: "https://github.com/nullchalant/arah",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(outdir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(outdir, "report.sarif")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// sarifLevel maps ARAH severities onto SARIF result levels.
func sarifLevel(s model.Severity) string {
	switch s {
	case model.SevCritical, model.SevHigh:
		return "error"
	case model.SevMedium:
		return "warning"
	default:
		return "note"
	}
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription sarifText      `json:"shortDescription"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}
