// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/nullchalant/arah/internal/model"
)

func TestWriteSARIF(t *testing.T) {
	dir := t.TempDir()
	rep := model.Report{
		Target: "https://target.example",
		Findings: []model.Finding{
			{ID: "exposed-env", Title: "Exposed .env", Severity: model.SevHigh, Category: "exposure",
				URL: "https://target.example/.env", Source: "arah", Description: "secrets"},
			{ID: "exposed-env", Title: "Exposed .env", Severity: model.SevHigh, Category: "exposure",
				URL: "https://target.example/other/.env", Source: "arah"},
			{ID: "js-sourcemap", Title: "Public source map", Severity: model.SevLow, Category: "disclosure",
				URL: "https://target.example/app.js.map", Source: "arah"},
			{ID: "headers", Title: "Security headers", Severity: model.SevInfo, Category: "misconfig",
				Target: "https://target.example", Source: "arah"},
		},
	}
	path, err := WriteSARIF(dir, rep, "test")
	if err != nil {
		t.Fatal(err)
	}
	if path != filepath.Join(dir, "report.sarif") {
		t.Fatalf("path = %s", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != "2.1.0" || len(got.Runs) != 1 {
		t.Fatalf("bad envelope: %+v", got)
	}
	run := got.Runs[0]
	if run.Tool.Driver.Name != "ARAH" || len(run.Tool.Driver.Rules) != 3 {
		t.Fatalf("rules should be unique by id: %+v", run.Tool.Driver.Rules)
	}
	if len(run.Results) != 4 {
		t.Fatalf("results = %d", len(run.Results))
	}
	levels := map[string]string{"exposed-env": "error", "js-sourcemap": "note", "headers": "note"}
	for _, r := range run.Results {
		if want := levels[r.RuleID]; r.Level != want {
			t.Errorf("%s level = %q, want %q", r.RuleID, r.Level, want)
		}
		if r.RuleID == "headers" && (len(r.Locations) != 1 || r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "https://target.example") {
			t.Errorf("target fallback missing: %+v", r.Locations)
		}
	}
}
