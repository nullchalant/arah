// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package main

import (
	"testing"

	"github.com/nullchalant/arah/internal/model"
)

func TestDedupeFindings(t *testing.T) {
	fs := []model.Finding{
		{Title: "Exposed .env", URL: "https://t/.env", Severity: model.SevMedium, Source: "arah"},
		{Title: "Exposed .env", URL: "https://t/.env", Severity: model.SevHigh, Source: "nuclei"},
		{Title: "Exposed .env", URL: "https://t/.env", Severity: model.SevLow, Source: "arah"},
		{Title: "Other", URL: "https://t/other", Severity: model.SevLow},
	}
	out, removed := dedupeFindings(fs)
	if removed != 2 || len(out) != 2 {
		t.Fatalf("dedupe = %d findings, removed %d (want 2, 2)", len(out), removed)
	}
	if out[0].Severity != model.SevHigh {
		t.Fatalf("kept severity = %q, want high", out[0].Severity)
	}
}

func TestUALooksMalformed(t *testing.T) {
	cases := map[string]bool{
		"true":              true,
		"Mozilla/5.0 (X11)": false,
		"curl/8.5.0":        false,
		"":                  true,
		"x":                 true,
	}
	for ua, want := range cases {
		if got := uaLooksMalformed(ua); got != want {
			t.Errorf("uaLooksMalformed(%q) = %v, want %v", ua, got, want)
		}
	}
}
