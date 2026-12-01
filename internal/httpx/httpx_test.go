// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package httpx

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func newTestClient(t *testing.T, perSec int) (*Client, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/throttle" {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{PerSec: perSec, ScopeHost: u.Hostname(), Timeout: 5e9})
	if err != nil {
		t.Fatal(err)
	}
	return c, srv.URL
}

func TestCustomHeadersSent(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Bug-Bounty")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(Options{
		PerSec:    1000,
		UA:        "test",
		ScopeHost: u.Hostname(),
		Headers:   map[string]string{"X-Bug-Bounty": "hunter"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(srv.URL); err != nil {
		t.Fatal(err)
	}
	if got != "hunter" {
		t.Fatalf("X-Bug-Bounty = %q, want hunter", got)
	}
}

func TestThrottleTriggersBackoff(t *testing.T) {
	c, base := newTestClient(t, 1000)
	before := c.MinGap()
	if _, err := c.Get(base + "/throttle"); err != nil {
		t.Fatal(err)
	}
	if got := c.Throttles(); got != 1 {
		t.Fatalf("Throttles() = %d, want 1", got)
	}
	if after := c.MinGap(); after <= before {
		t.Fatalf("MinGap did not widen: %v -> %v", before, after)
	}
}

func TestOKDoesNotBackoff(t *testing.T) {
	c, base := newTestClient(t, 1000)
	if _, err := c.Get(base + "/ok"); err != nil {
		t.Fatal(err)
	}
	if got := c.Throttles(); got != 0 {
		t.Fatalf("Throttles() = %d, want 0", got)
	}
}

func TestBackoffCaps(t *testing.T) {
	c, _ := newTestClient(t, 1000)
	for i := 0; i < 30; i++ {
		c.SlowDown()
	}
	if g := c.MinGap(); g > 2*1e9 {
		t.Fatalf("MinGap exceeded cap: %v", g)
	}
}

func TestParseRetryAfter(t *testing.T) {
	if d := parseRetryAfter("2"); d != 2*1e9 {
		t.Fatalf("seconds parse = %v", d)
	}
	if d := parseRetryAfter("garbage"); d != 0 {
		t.Fatalf("garbage parse = %v, want 0", d)
	}
	if d := parseRetryAfter(""); d != 0 {
		t.Fatalf("empty parse = %v, want 0", d)
	}
}
