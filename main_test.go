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

func TestNormalizeSeed(t *testing.T) {
	cases := []struct {
		in, base, host, seed string
	}{
		{"example.com", "https://example.com", "example.com", ""},
		{"https://example.com/", "https://example.com", "example.com", ""},
		{"https://example.com/blog?q=1", "https://example.com", "example.com", "https://example.com/blog?q=1"},
		{"vulnbank.org/blog?q=", "https://vulnbank.org", "vulnbank.org", "https://vulnbank.org/blog?q="},
	}
	for _, tc := range cases {
		base, host, seed, err := normalize(tc.in)
		if err != nil {
			t.Fatalf("normalize(%q): %v", tc.in, err)
		}
		if base != tc.base || host != tc.host || seed != tc.seed {
			t.Errorf("normalize(%q) = (%q,%q,%q), want (%q,%q,%q)",
				tc.in, base, host, seed, tc.base, tc.host, tc.seed)
		}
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
