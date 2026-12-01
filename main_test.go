// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package main

import (
	"os"
	"path/filepath"
	"strings"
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

func TestWithEnvReplacesKey(t *testing.T) {
	env := withEnv([]string{"A=1", "GOBIN=/old", "B=2"}, "GOBIN=/new")
	var got []string
	for _, e := range env {
		if strings.HasPrefix(e, "GOBIN=") {
			got = append(got, e)
		}
	}
	if len(got) != 1 || got[0] != "GOBIN=/new" {
		t.Errorf("GOBIN entries = %v, want exactly GOBIN=/new", got)
	}
}

func TestCopyFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("hello"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(src, dst, 0o755); err != nil {
		t.Fatalf("copyFile: %v", err)
	}
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "hello" {
		t.Errorf("copied content = %q, want hello", b)
	}
}

func TestVersionFromLine(t *testing.T) {
	got := versionFromLine("ARAH v0.8.4 — Adaptive Recon & Assessment Harness (repo)")
	if got != "0.8.4" {
		t.Errorf("versionFromLine = %q, want 0.8.4", got)
	}
	if got := versionFromLine("nonsense"); got != "" {
		t.Errorf("versionFromLine(nonsense) = %q, want empty", got)
	}
}

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.8.3", "0.8.4", -1},
		{"0.8.4", "0.8.4", 0},
		{"0.9.0", "0.8.9", 1},
		{"1.0.0", "0.99.99", 1},
		{"bad", "0.8.4", 0},
	}
	for _, tc := range cases {
		if got := compareSemver(tc.a, tc.b); got != tc.want {
			t.Errorf("compareSemver(%q,%q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestUpdateAction(t *testing.T) {
	cases := []struct{ latest, current, want string }{
		{"0.8.6", "0.8.5", "replace"},
		{"0.8.5", "0.8.5", "current"},
		{"0.8.4", "0.8.5", "older"},
		{"", "0.8.5", "replace"},
	}
	for _, tc := range cases {
		if got := updateAction(tc.latest, tc.current); got != tc.want {
			t.Errorf("updateAction(%q,%q) = %q, want %q", tc.latest, tc.current, got, tc.want)
		}
	}
}

func TestTailText(t *testing.T) {
	if got := tailText("abcdef", 3); got != "def" {
		t.Errorf("tailText short = %q", got)
	}
	if got := tailText("abc", 10); got != "abc" {
		t.Errorf("tailText long = %q", got)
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
