// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package reflect

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/nullchalant/arah/internal/httpx"
	"github.com/nullchalant/arah/internal/model"
	"github.com/nullchalant/arah/internal/ui"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"text", `<p>HERE</p>`, "text"},
		{"attribute", `<input value="HERE">`, "attribute"},
		{"single attribute", `<input value='HERE'>`, "attribute"},
		{"unquoted", `<input value=HERE>`, "unquoted"},
		{"href", `<a href="HERE">x</a>`, "attribute-url"},
		{"src", `<img src='HERE'>`, "attribute-url"},
		{"action unquoted", `<form action=HERE>`, "attribute-url"},
		{"data attr", `<object data="HERE">`, "attribute-url"},
		{"event handler", `<div onclick="HERE">`, "attribute"},
		{"script", `<script>var x="HERE";</script>`, "script"},
		{"style", `<style>.x{content:"HERE"}</style>`, "style"},
		{"title", `<title>HERE</title>`, "rcdata"},
		{"textarea", `<textarea>HERE</textarea>`, "rcdata"},
		{"comment", `<!-- HERE -->`, "comment"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idx := strings.Index(tc.body, "HERE")
			if idx < 0 {
				t.Fatal("bad fixture")
			}
			if got := classify([]byte(tc.body), idx); got != tc.want {
				t.Errorf("classify(%q) = %q, want %q", tc.body, got, tc.want)
			}
		})
	}
}

func TestHarvestHTML(t *testing.T) {
	const page = `<html><body>
<a href="/go?next=/home&amp;x=1">go</a>
<a href="#frag">skip</a>
<a href="javascript:void(0)">skip</a>
<form action="/search" method="get"><input name="q"><select name="lang"></select></form>
<form action="/login" method="post"><input name="user"></form>
</body></html>`

	var got []string
	harvestHTML("https://target.example/page", []byte(page), func(raw, _ string) {
		got = append(got, raw)
	})
	joined := strings.Join(got, "\n")
	for _, want := range []string{
		"https://target.example/go?next=/home&x=1",
		"https://target.example/search?q=1",
		"https://target.example/search?lang=1",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("harvestHTML missing %q (got:\n%s)", want, joined)
		}
	}
	if strings.Contains(joined, "user") {
		t.Errorf("POST form fields must not be harvested:\n%s", joined)
	}
	if strings.Contains(joined, "javascript") || strings.Contains(joined, "#frag") {
		t.Errorf("non-navigational links leaked into harvest:\n%s", joined)
	}
}

func TestRedirectish(t *testing.T) {
	for _, p := range []string{"next", "redirect_uri", "returnUrl", "url", "goto", "callback_url"} {
		if !redirectish(p) {
			t.Errorf("redirectish(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"q", "id", "search", "lang"} {
		if redirectish(p) {
			t.Errorf("redirectish(%q) = true, want false", p)
		}
	}
}

func TestUnsafeParam(t *testing.T) {
	for _, p := range []string{"logout", "delete_user", "checkout_url", "reset", "update"} {
		if !unsafeParam(p) {
			t.Errorf("unsafeParam(%q) = false, want true", p)
		}
	}
	for _, p := range []string{"q", "credit_card", "query", "name"} {
		if unsafeParam(p) {
			t.Errorf("unsafeParam(%q) = true, want false", p)
		}
	}
}

func TestWithParamPreservesOthers(t *testing.T) {
	got := withParam("https://target.example/p?keep=1&q=old", "q", `arah"><b>`)
	if !strings.Contains(got, "keep=1") {
		t.Errorf("other parameters were dropped: %s", got)
	}
	if strings.Contains(got, `"`) || strings.Contains(got, "<") {
		t.Errorf("payload was not percent-encoded (shell safety): %s", got)
	}
}

func TestConfirmedRedirect(t *testing.T) {
	if !confirmedRedirect("https://"+canaryHost+"/arahdeadbeef", "arahdeadbeef") {
		t.Error("absolute canary redirect not confirmed")
	}
	if !confirmedRedirect("//"+canaryHost+"/arahdeadbeef", "arahdeadbeef") {
		t.Error("protocol-relative canary redirect not confirmed")
	}
	if confirmedRedirect("https://target.example/home?c=arahdeadbeef", "arahdeadbeef") {
		t.Error("same-host redirect must not be confirmed")
	}
	if confirmedRedirect("https://evil.example/arahdeadbeef", "arahdeadbeef") {
		t.Error("redirect without the canary host must not be confirmed")
	}
}

func TestClientRedirect(t *testing.T) {
	tok := "arahdeadbeef"
	if !clientRedirect([]byte(`<meta http-equiv="refresh" content="0;url=https://arah.invalid/`+tok+`">`), tok) {
		t.Error("meta refresh sink not detected")
	}
	if !clientRedirect([]byte(`<script>window.location = "/home?c=`+tok+`";</script>`), tok) {
		t.Error("JS location sink not detected")
	}
	if clientRedirect([]byte(`<p>`+tok+`</p>`), tok) {
		t.Error("plain reflection must not be treated as a client redirect")
	}
}

func TestRunFindsOpenRedirectAndXSS(t *testing.T) {
	page := `<!doctype html><a href="/go?next=/home">go</a>
<form action="/search" method="get"><input name="q"></form>`

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, page)
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if strings.Contains(next, canaryHost) {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		fmt.Fprint(w, "home")
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("q"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := testClient(t, srv.URL)
	in := Input{
		Base:      srv.URL,
		UA:        "arah-test",
		Routes:    []string{"/go?next=/home", "/search?q=hello"},
		RootBody:  []byte(page),
		MaxParams: 10,
		MaxPages:  2,
		UI:        ui.New(ui.Config{}),
	}
	findings, st := Run(client, in)

	if st.Endpoints != 2 {
		t.Errorf("endpoints = %d, want 2", st.Endpoints)
	}
	if st.Probes == 0 {
		t.Error("expected probes > 0")
	}
	var gotRedirect, gotXSS bool
	for _, f := range findings {
		switch f.Category {
		case "redirect":
			gotRedirect = true
			if f.Severity != model.SevMedium {
				t.Errorf("open redirect severity = %s, want medium", f.Severity)
			}
			if f.Repro == "" {
				t.Error("open redirect finding has no repro")
			}
		case "xss":
			if strings.Contains(f.Title, "Reflected XSS") {
				gotXSS = true
				if f.Severity != model.SevHigh {
					t.Errorf("XSS severity = %s, want high (no CSP)", f.Severity)
				}
			}
		}
	}
	if !gotRedirect {
		t.Errorf("expected an open-redirect finding; got %+v", findings)
	}
	if !gotXSS {
		t.Errorf("expected a reflected-XSS finding; got %+v", findings)
	}

	var sawText, sawRedirect bool
	for _, e := range st.Map {
		if e.Param == "q" && e.Context == "text" && e.Encoding == "raw" {
			sawText = true
		}
		if e.Param == "next" && e.Context == "redirect" {
			sawRedirect = true
		}
	}
	if !sawText || !sawRedirect {
		t.Errorf("surface map missing text/redirect entries: %+v", st.Map)
	}
}

func TestPayloadLadderAccepted(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("q"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:         srv.URL,
		UA:           "arah-test",
		Routes:       []string{"/echo?q=hello"},
		PayloadLevel: "basic",
		MaxPayloads:  2,
		MaxParams:    5,
		MaxPages:     1,
		UI:           ui.New(ui.Config{}),
	}
	findings, st := Run(testClient(t, srv.URL), in)
	var gotPayload bool
	for _, f := range findings {
		if strings.Contains(f.Title, "context payload accepted") {
			gotPayload = true
			if f.Severity != model.SevHigh {
				t.Errorf("payload finding severity = %s, want high (no CSP)", f.Severity)
			}
			if !strings.Contains(f.Evidence, "Payload:") {
				t.Errorf("payload finding missing payload evidence: %s", f.Evidence)
			}
		}
	}
	if !gotPayload {
		t.Errorf("expected a context-payload finding; got %+v", findings)
	}
	var mapped bool
	for _, e := range st.Map {
		if e.Param == "q" && e.Encoding == "raw" && strings.HasPrefix(e.Proof, "context payload reflected") {
			mapped = true
		}
	}
	if !mapped {
		t.Errorf("surface map missing payload confirmation: %+v", st.Map)
	}
}

func TestPayloadLadderNotRunWhenEncoded(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(r.URL.Query().Get("q")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:         srv.URL,
		UA:           "arah-test",
		Routes:       []string{"/echo?q=hello"},
		PayloadLevel: "advanced",
		MaxPayloads:  5,
		MaxParams:    5,
		MaxPages:     1,
		UI:           ui.New(ui.Config{}),
	}
	findings, st := Run(testClient(t, srv.URL), in)
	if len(findings) != 0 {
		t.Errorf("encoded reflection must not trigger payload testing, got %+v", findings)
	}
	if len(st.Map) != 1 || st.Map[0].Encoding != "encoded" {
		t.Errorf("map = %+v, want one encoded entry", st.Map)
	}
}

func TestEncodedReflectionIsNotReported(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(r.URL.Query().Get("q")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:      srv.URL,
		UA:        "arah-test",
		Routes:    []string{"/echo?q=hello"},
		MaxParams: 5,
		MaxPages:  1,
		UI:        ui.New(ui.Config{}),
	}
	findings, _ := Run(testClient(t, srv.URL), in)
	if len(findings) != 0 {
		t.Errorf("encoded reflection must not be reported, got %+v", findings)
	}
}

func TestURIAttributeLadder(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<a href="/next?to=%s">go</a>`, r.URL.Query().Get("q"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:         srv.URL,
		UA:           "arah-test",
		Routes:       []string{"/go?q=hello"},
		MaxParams:    5,
		MaxPages:     1,
		PayloadLevel: "basic",
		MaxPayloads:  3,
		UI:           ui.New(ui.Config{}),
	}
	findings, _ := Run(testClient(t, srv.URL), in)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1 (%+v)", len(findings), findings)
	}
	if !strings.Contains(findings[0].ID, "xss-payload") {
		t.Fatalf("ladder did not upgrade the URL context: %+v", findings[0])
	}
	if !strings.Contains(strings.ToLower(findings[0].Description), "javascript:") && !strings.Contains(strings.ToLower(findings[0].Description), "payload") {
		t.Fatalf("description missing payload detail: %s", findings[0].Description)
	}
}

func TestCSPDowngradesXSS(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "script-src 'self'")
		fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("q"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:      srv.URL,
		UA:        "arah-test",
		Routes:    []string{"/echo?q=hello"},
		MaxParams: 5,
		MaxPages:  1,
		UI:        ui.New(ui.Config{}),
	}
	findings, _ := Run(testClient(t, srv.URL), in)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	if findings[0].Severity != model.SevMedium {
		t.Errorf("severity with CSP = %s, want medium", findings[0].Severity)
	}
}

func TestParamDiscoveryFindsUnlinkedEndpoint(t *testing.T) {
	const page = `<a href="/blog">blog</a>`
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, page)
	})
	mux.HandleFunc("/blog", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("q"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:       srv.URL,
		UA:         "arah-test",
		Routes:     []string{"/blog"},
		RootBody:   []byte(page),
		ParamWords: []string{"q", "search"},
		XSSOnly:    true,
		MaxParams:  10,
		MaxPages:   1,
		UI:         ui.New(ui.Config{}),
	}
	findings, st := Run(testClient(t, srv.URL), in)
	if st.Discovered == 0 {
		t.Fatal("expected guessed endpoints from parameter discovery")
	}
	var gotXSS bool
	for _, f := range findings {
		if f.Category == "xss" && strings.Contains(f.Title, "Reflected XSS") {
			gotXSS = true
		}
	}
	if !gotXSS {
		t.Errorf("expected an XSS finding on the guessed /blog?q= endpoint; got %+v", findings)
	}
}

func TestImportedURLsAreProbed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("q"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:      srv.URL,
		UA:        "arah-test",
		URLs:      []string{srv.URL + "/search?q=old"},
		XSSOnly:   true,
		MaxParams: 5,
		MaxPages:  1,
		UI:        ui.New(ui.Config{}),
	}
	findings, st := Run(testClient(t, srv.URL), in)
	if st.Endpoints == 0 {
		t.Fatal("imported URL was not harvested")
	}
	var gotXSS bool
	for _, f := range findings {
		if f.Category == "xss" && strings.Contains(f.Title, "Reflected XSS") {
			gotXSS = true
		}
	}
	if !gotXSS {
		t.Errorf("expected an XSS finding from the imported URL; got %+v", findings)
	}
}

func TestXSSOnlySkipsRedirectProbes(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if strings.Contains(next, canaryHost) {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		fmt.Fprint(w, "home")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:      srv.URL,
		UA:        "arah-test",
		Routes:    []string{"/go?next=/home"},
		XSSOnly:   true,
		MaxParams: 5,
		MaxPages:  1,
		UI:        ui.New(ui.Config{}),
	}
	findings, _ := Run(testClient(t, srv.URL), in)
	for _, f := range findings {
		if f.Category == "redirect" {
			t.Errorf("XSS-only mode must not report redirects: %+v", f)
		}
	}
}

func testClient(t *testing.T, rawBase string) *httpx.Client {
	t.Helper()
	host := strings.TrimPrefix(rawBase, "http://")
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	c, err := httpx.New(httpx.Options{
		PerSec:    500,
		UA:        "arah-test",
		ScopeHost: host,
		Retries:   0,
	})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	return c
}

func TestCommentBreakout(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/c", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<div><!-- %s --></div>", r.URL.Query().Get("q"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:      srv.URL,
		UA:        "arah-test",
		Routes:    []string{"/c?q=hello"},
		MaxParams: 5,
		MaxPages:  1,
		UI:        ui.New(ui.Config{}),
	}
	findings, st := Run(testClient(t, srv.URL), in)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1: %+v", len(findings), findings)
	}
	f := findings[0]
	if !strings.Contains(f.Title, "raw HTML injection") {
		t.Errorf("title = %q, want HTML injection", f.Title)
	}
	if !strings.Contains(f.Evidence, "breakout") {
		t.Errorf("evidence should mention the comment breakout:\n%s", f.Evidence)
	}
	if len(st.Map) != 1 || st.Map[0].Context != "text" {
		t.Errorf("map = %+v, want a text context after breakout", st.Map)
	}
}

func TestEntityDecodeBypass(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/e", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		q := strings.ReplaceAll(r.URL.Query().Get("q"), "<", "") // literal < blocked
		fmt.Fprintf(w, "<p>%s</p>", html.UnescapeString(q))      // entities decoded
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:         srv.URL,
		UA:           "arah-test",
		Routes:       []string{"/e?q=hello"},
		PayloadLevel: "advanced",
		MaxPayloads:  12,
		MaxParams:    5,
		MaxPages:     1,
		UI:           ui.New(ui.Config{}),
	}
	findings, _ := Run(testClient(t, srv.URL), in)
	var got bool
	for _, f := range findings {
		if strings.Contains(f.Title, "context payload accepted") {
			got = true
			if !strings.Contains(f.Evidence, "&lt;img") && !strings.Contains(f.Evidence, "&#60;") {
				t.Errorf("accepted payload should be an entity-encoded bypass:\n%s", f.Evidence)
			}
		}
	}
	if !got {
		t.Errorf("expected an entity-decode bypass finding, got %+v", findings)
	}
}

func TestDoubleURIDecodeBypass(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/d", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		q := strings.ReplaceAll(r.URL.Query().Get("q"), "<", "") // one decode, then < blocked
		dec, _ := url.QueryUnescape(q)                           // second decode
		fmt.Fprintf(w, "<p>%s</p>", dec)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:         srv.URL,
		UA:           "arah-test",
		Routes:       []string{"/d?q=hello"},
		PayloadLevel: "advanced",
		MaxPayloads:  12,
		MaxParams:    5,
		MaxPages:     1,
		UI:           ui.New(ui.Config{}),
	}
	findings, _ := Run(testClient(t, srv.URL), in)
	var got bool
	for _, f := range findings {
		if strings.Contains(f.Title, "context payload accepted") && strings.Contains(f.Evidence, "<svg") {
			got = true
		}
	}
	if !got {
		t.Errorf("expected a double-URL-decode bypass finding, got %+v", findings)
	}
}

func TestGFilterRestrictsEndpoints(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("q"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:      srv.URL,
		UA:        "arah-test",
		Routes:    []string{"/search?q=hello", "/item?id=7"},
		GF:        []string{"xss"},
		MaxParams: 10,
		MaxPages:  1,
		UI:        ui.New(ui.Config{}),
	}
	_, st := Run(testClient(t, srv.URL), in)
	for _, e := range st.Map {
		if e.Param == "id" {
			t.Errorf("GF filter should have dropped id= (map: %+v)", st.Map)
		}
	}
	if len(st.Map) != 1 || st.Map[0].Param != "q" {
		t.Errorf("map = %+v, want only q", st.Map)
	}
	if len(st.Map[0].GF) == 0 {
		t.Errorf("surface entry should carry GF tags: %+v", st.Map[0])
	}
}

func TestUppercaseTransformBypass(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/u", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<p>%s</p>", strings.ToUpper(r.URL.Query().Get("q")))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:         srv.URL,
		UA:           "arah-test",
		Routes:       []string{"/u?q=hello"},
		PayloadLevel: "advanced",
		MaxPayloads:  12,
		MaxParams:    5,
		MaxPages:     1,
		UI:           ui.New(ui.Config{}),
	}
	findings, st := Run(testClient(t, srv.URL), in)
	var got bool
	for _, f := range findings {
		if strings.Contains(f.Title, "context payload accepted") {
			got = true
			if !strings.Contains(f.Evidence, "&#") {
				t.Errorf("uppercase bypass should use numeric entities:\n%s", f.Evidence)
			}
		}
	}
	if !got {
		t.Fatalf("expected an uppercase-transform bypass finding, got %+v", findings)
	}
	if len(st.Map) != 1 || !strings.Contains(st.Map[0].Proof, "uppercase transform") {
		t.Errorf("surface map should fingerprint the uppercase transform: %+v", st.Map)
	}
}

func TestCrossHostRedirectIsAuthRequired(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/lab", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://idp.example/auth?next=/lab")
		w.WriteHeader(http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:      srv.URL,
		UA:        "arah-test",
		Routes:    []string{"/lab?q=hello"},
		MaxParams: 5,
		MaxPages:  1,
		UI:        ui.New(ui.Config{}),
	}
	findings, st := Run(testClient(t, srv.URL), in)
	if len(findings) != 0 {
		t.Errorf("auth redirect must not produce a finding: %+v", findings)
	}
	if len(st.Map) != 1 {
		t.Fatalf("map = %+v, want one entry", st.Map)
	}
	if st.Map[0].Context != "auth-required" || !strings.Contains(st.Map[0].Proof, "idp.example") {
		t.Errorf("map entry should flag the auth wall: %+v", st.Map[0])
	}
}
