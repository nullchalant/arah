// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package csp

import (
	"strings"
	"testing"
)

func hasIssue(a Analysis, directive, problemPart string) bool {
	for _, i := range a.Issues {
		if i.Directive == directive && strings.Contains(i.Problem, problemPart) {
			return true
		}
	}
	return false
}

func TestStrongNoncePolicy(t *testing.T) {
	p := "script-src 'nonce-abc123' 'strict-dynamic' https:; object-src 'none'; base-uri 'none'"
	a := Analyze(p)
	if !a.Present || !a.Strong {
		t.Fatalf("expected strong: %+v", a)
	}
	if !Mitigates(p) {
		t.Fatal("Mitigates = false")
	}
	if len(a.Issues) != 0 {
		t.Fatalf("unexpected issues: %+v", a.Issues)
	}
}

func TestUnsafeInlineIsWeak(t *testing.T) {
	p := "default-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'"
	a := Analyze(p)
	if a.Strong {
		t.Fatal("unsafe-inline should be weak")
	}
	if !hasIssue(a, "default-src", "unsafe-inline") {
		t.Fatalf("missing unsafe-inline issue: %+v", a.Issues)
	}
}

func TestUnsafeInlineIgnoredWithNonce(t *testing.T) {
	p := "script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'; base-uri 'none'"
	a := Analyze(p)
	if !a.Strong || a.ScriptWeak {
		t.Fatalf("nonce makes unsafe-inline inert; expected strong: %+v", a)
	}
	if hasIssue(a, "script-src", "unsafe-inline") {
		t.Fatalf("unsafe-inline should be ignored with a nonce: %+v", a.Issues)
	}
}

func TestHostAllowlistMitigatesInline(t *testing.T) {
	a := Analyze("script-src 'self'")
	if !a.Strong || a.ScriptWeak {
		t.Fatalf("'self' should block inline execution: %+v", a)
	}
	if hasIssue(a, "script-src", "unsafe-inline") {
		t.Fatalf("unexpected script issue: %+v", a.Issues)
	}
	// Hardening gaps remain visible without marking the policy weak.
	if !hasIssue(a, "object-src", "object-src") || !hasIssue(a, "base-uri", "base-uri") {
		t.Fatalf("hardening issues missing: %+v", a.Issues)
	}
}

func TestWildcardAndScheme(t *testing.T) {
	a := Analyze("script-src * data:; object-src 'none'; base-uri 'none'")
	if a.Strong {
		t.Fatal("wildcard/data should be weak")
	}
	if !hasIssue(a, "script-src", "wildcard") || !hasIssue(a, "script-src", "data:") {
		t.Fatalf("missing wildcard/data issues: %+v", a.Issues)
	}
}

func TestMissingDirectives(t *testing.T) {
	a := Analyze("default-src 'self'")
	if !hasIssue(a, "object-src", "object-src") {
		t.Fatalf("missing object-src issue: %+v", a.Issues)
	}
	if !hasIssue(a, "base-uri", "base-uri") {
		t.Fatalf("missing base-uri issue: %+v", a.Issues)
	}
	if !a.Strong {
		t.Fatal("default-src 'self' still blocks inline execution")
	}
}

func TestEmpty(t *testing.T) {
	a := Analyze("  ")
	if a.Present || a.Strong || len(a.Issues) != 0 {
		t.Fatalf("empty header: %+v", a)
	}
}

func TestMultiplePoliciesAnyStrong(t *testing.T) {
	a := Analyze("script-src 'unsafe-inline'; object-src 'none'; base-uri 'none', " +
		"script-src 'nonce-x'; object-src 'none'; base-uri 'none'")
	if !a.Strong {
		t.Fatal("one strong policy should mitigate")
	}
}
