// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package jsmap

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nullchalant/arah/internal/httpx"
)

func TestDetectMapURL(t *testing.T) {
	cases := []struct {
		name, bundle, body, header, want string
	}{
		{"comment", "https://t/static/js/a.js", "x\n//# sourceMappingURL=a.js.map", "", "https://t/static/js/a.js.map"},
		{"at-comment", "https://t/a.js", "x\n//@ sourceMappingURL=b.map", "", "https://t/b.map"},
		{"header", "https://t/a.js", "x", "/m/c.map", "https://t/m/c.map"},
		{"none", "https://t/a.js", "x", "", ""},
		{"last-wins", "https://t/a.js", "//# sourceMappingURL=old.map\n//# sourceMappingURL=new.map", "", "https://t/new.map"},
	}
	for _, c := range cases {
		if got := detectMapURL(c.bundle, c.body, c.header); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestParseMap(t *testing.T) {
	srcs, contents, err := parseMap([]byte(`{"version":3,"sources":["a.ts","b.ts"],"sourcesContent":["x","y"]}`))
	if err != nil || len(srcs) != 2 || contents[1] != "y" {
		t.Fatalf("parse: %v %d %v", err, len(srcs), contents)
	}
	if _, _, err := parseMap([]byte(`{"version":2,"sources":[]}`)); err == nil {
		t.Fatal("expected version error")
	}
	if _, _, err := parseMap([]byte(`not json`)); err == nil {
		t.Fatal("expected json error")
	}
}

func TestAnalyzeText(t *testing.T) {
	ep, rt, fl, pr := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	analyzeText(`
		fetch("/api/Users/Me?email=1");
		post(`+"`"+`/api/order-windows/${id}/close`+"`"+`);
		const r = { path: "/admin/taxonomy" };
		if (features["update-own-role"]) {}
		new URLSearchParams(location.search).get("market");
		axios.get("/api/x", { params: { companyCode: 1, plantId: 2 } });
	`, ep, rt, fl, pr)
	if !ep["/api/Users/Me"] || !rt["/admin/taxonomy"] || !fl["update-own-role"] {
		t.Fatalf("missing extraction: ep=%v rt=%v fl=%v", ep, rt, fl)
	}
	for _, want := range []string{"email", "market", "companyCode", "plantId"} {
		if !pr[want] {
			t.Errorf("missing param %q (got %v)", want, pr)
		}
	}
	if pr["headers"] || pr["method"] {
		t.Errorf("reserved keys leaked into params: %v", pr)
	}
}

func TestProbePaths(t *testing.T) {
	got := ProbePaths([]string{
		"/api/users/{id}",
		"/api/orders/${orderId}/items",
		"/api/markets/:marketId",
		"/api/users/{id}", // duplicate
		"/static/app.js",
		"/api/export?format=x",
		"/api/*",
		"/",
	}, 20)
	want := []string{"/api/users/1", "/api/orders/1/items", "/api/markets/1", "/api/export"}
	if len(got) != len(want) {
		t.Fatalf("ProbePaths = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ProbePaths[%d] = %q, want %q (%v)", i, got[i], want[i], got)
		}
	}
	if n := len(ProbePaths([]string{"/a/1", "/a/2", "/a/3"}, 2)); n != 2 {
		t.Fatalf("cap not applied: %d", n)
	}
	if urls := ProbeURLs("https://t/", []string{"/api/x"}, 5); len(urls) != 1 || urls[0] != "https://t/api/x" {
		t.Fatalf("ProbeURLs = %v", urls)
	}
}

func TestSecretScanAndRedact(t *testing.T) {
	hints := scanText("const k = 'AKIAABCDEFGHIJKLMNOP'; // line 1", "src/env.ts")
	if len(hints) != 1 || hints[0].Kind != "aws-access-key" {
		t.Fatalf("hints: %+v", hints)
	}
	if strings.Contains(hints[0].Redacted, "ABCDEFGHIJKLMNOP") {
		t.Fatalf("value not redacted: %s", hints[0].Redacted)
	}
	if hints[0].Line != 1 || hints[0].File != "src/env.ts" {
		t.Fatalf("location: %+v", hints[0])
	}
}

func TestSafeName(t *testing.T) {
	if got := safeName("../../etc/passwd"); strings.Contains(got, "..") || strings.HasPrefix(got, "/") {
		t.Fatalf("traversal survived: %q", got)
	}
	if got := safeName("webpack://app/./src/auth/config.ts"); got != "src/auth/config.ts" {
		t.Fatalf("prefix: %q", got)
	}
}

func TestRunEndToEnd(t *testing.T) {
	const mapJSON = `{
	  "version": 3,
	  "file": "app.js",
	  "sources": [
	    "webpack://demo/./src/app.ts",
	    "webpack://demo/./node_modules/lib/index.js"
	  ],
	  "sourcesContent": [
	    "const r = { path: \"/admin\" }; fetch(\"/api/Users/Me?email=1\"); if (features[\"update-own-role\"]) {}; const k = \"AKIAABCDEFGHIJKLMNOP\"; new URLSearchParams(location.search).get(\"market\");",
	    "module.exports = 1;"
	  ],
	  "mappings": ""
	}`

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><script src="/static/js/app.js"></script></body></html>`))
	})
	mux.HandleFunc("/static/js/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("console.log(1);\n//# sourceMappingURL=app.js.map\n"))
	})
	mux.HandleFunc("/static/js/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(mapJSON))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c, err := httpx.New(httpx.Options{
		PerSec:    1000,
		ScopeHost: "127.0.0.1",
		Timeout:   5 * time.Second,
		Insecure:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	root, err := c.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	findings, stats, surface := Run(c, Input{
		Base:        srv.URL,
		RootBody:    root.Body,
		MaxScripts:  5,
		MaxMaps:     2,
		MaxMapBytes: 1 << 20,
		OutDir:      out,
		Extract:     true,
	})

	if stats.Bundles != 1 || stats.Maps != 1 {
		t.Fatalf("stats: %+v", stats)
	}
	if stats.Sources != 2 || stats.FirstParty != 1 {
		t.Fatalf("sources: %+v", stats)
	}
	if stats.Secrets != 1 {
		t.Fatalf("secrets: %+v", stats)
	}
	if len(findings) != 2 {
		t.Fatalf("findings: %d %+v", len(findings), findings)
	}
	if surface == nil || len(surface.Bundles) != 1 || surface.Bundles[0].MapStatus != 200 {
		t.Fatalf("surface: %+v", surface)
	}
	if len(surface.Endpoints) == 0 || len(surface.Flags) != 1 || len(surface.Routes) == 0 {
		t.Fatalf("surface lists: %+v", surface)
	}
	if len(surface.Params) == 0 {
		t.Fatalf("expected JS params, got %+v", surface)
	}
	extracted := filepath.Join(out, "js-src", "app-js", "src", "app.ts")
	if _, err := os.Stat(extracted); err != nil {
		t.Fatalf("extracted source missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out, "jssurface.json")); err != nil {
		t.Fatalf("jssurface.json missing: %v", err)
	}
	jb, _ := json.Marshal(surface)
	if strings.Contains(string(jb), "AKIAABCDEFGHIJKLMNOP") {
		t.Fatal("raw secret leaked into surface JSON")
	}
}
