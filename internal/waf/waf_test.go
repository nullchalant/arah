// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package waf

import (
	"net/http"
	"testing"
)

func TestCloudflareChallenge(t *testing.T) {
	h := http.Header{}
	h.Set("cf-ray", "abc123")
	h.Set("cf-mitigated", "challenge")
	body := []byte(`<html><title>Just a moment...</title><script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script></html>`)
	sig := Detect(403, h, body)
	if sig.Vendor != "Cloudflare" {
		t.Fatalf("vendor = %q, want Cloudflare", sig.Vendor)
	}
	if !sig.Challenge || !sig.Masked() {
		t.Fatalf("expected challenge, got %+v", sig)
	}
}

func TestIncapsulaBlock(t *testing.T) {
	h := http.Header{}
	h.Set("X-CDN", "Incapsula")
	body := []byte(`Request unsuccessful. Incapsula incident ID: 123-456`)
	sig := Detect(403, h, body)
	if sig.Vendor != "Imperva (Incapsula)" || !sig.Blocked {
		t.Fatalf("unexpected signal: %+v", sig)
	}
}

func TestNormalPageNotFlagged(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "nginx")
	h.Set("Content-Type", "text/html")
	sig := Detect(200, h, []byte(`<html><title>Welcome</title><body>hello</body></html>`))
	if sig.Masked() || sig.Vendor != "" {
		t.Fatalf("benign page flagged: %+v", sig)
	}
}

func TestPlain403NotFlagged(t *testing.T) {
	sig := Detect(403, http.Header{}, []byte(`Forbidden`))
	if sig.Masked() {
		t.Fatalf("plain 403 flagged as masked: %+v", sig)
	}
}

func TestF5Block(t *testing.T) {
	sig := Detect(403, http.Header{}, []byte(`<html><body>The requested URL was rejected. Please consult with your administrator.</body></html>`))
	if !sig.Blocked {
		t.Fatalf("F5 block page not detected: %+v", sig)
	}
}

func TestVendorFromCookie(t *testing.T) {
	h := http.Header{}
	h.Add("Set-Cookie", "__cf_bm=abc; Domain=x; Path=/")
	sig := Detect(200, h, []byte("<html>ok</html>"))
	if sig.Vendor != "Cloudflare" {
		t.Fatalf("vendor = %q, want Cloudflare", sig.Vendor)
	}
	if sig.Masked() {
		t.Fatalf("vendor-only response must not be marked masked")
	}
}
