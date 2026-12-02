// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package domxss

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nullchalant/arah/internal/httpx"
	"github.com/nullchalant/arah/internal/model"
	"github.com/nullchalant/arah/internal/ui"
)

const vulnBankLike = `<!doctype html><html><body>
<p>blog</p>
<script>
window.addEventListener('DOMContentLoaded', function() {
  const urlParams = new URLSearchParams(window.location.search);
  const query = urlParams.get('q');
  if (query) {
    document.getElementById('search-info').innerHTML = 'Searching for: <strong>' + query + '</strong>';
  }
});
</script>
</body></html>`

func TestInlineSourceToSink(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	in := Input{
		Base:     srv.URL,
		RootBody: []byte(vulnBankLike),
		MaxPages: 2,
		UI:       ui.New(ui.Config{}),
	}
	findings, st := Run(testClient(t, srv.URL), in)
	if st.Pages != 1 {
		t.Errorf("pages = %d, want 1", st.Pages)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1: %+v", len(findings), findings)
	}
	f := findings[0]
	if !strings.Contains(f.Title, "Potential DOM XSS") {
		t.Errorf("title = %q", f.Title)
	}
	if f.Severity != model.SevMedium {
		t.Errorf("severity = %s, want medium", f.Severity)
	}
	for _, want := range []string{"innerHTML", "URLSearchParams", "q"} {
		if !strings.Contains(f.Evidence, want) {
			t.Errorf("evidence missing %q:\n%s", want, f.Evidence)
		}
	}
	if !strings.Contains(f.URL, "q=") {
		t.Errorf("repro URL missing parameter: %s", f.URL)
	}
	if !strings.Contains(f.Repro, "dalfox") {
		t.Errorf("repro should suggest a headless check: %s", f.Repro)
	}
}

func TestExternalScript(t *testing.T) {
	const js = `const p = new URLSearchParams(location.search);
document.getElementById('x').innerHTML = p.get('msg');`
	mux := http.NewServeMux()
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, js)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:     srv.URL,
		RootBody: []byte(`<script src="/static/app.js"></script>`),
		MaxPages: 2,
		UI:       ui.New(ui.Config{}),
	}
	findings, st := Run(testClient(t, srv.URL), in)
	if st.Scripts != 1 {
		t.Errorf("scripts = %d, want 1", st.Scripts)
	}
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1: %+v", len(findings), findings)
	}
	if !strings.Contains(findings[0].URL, "msg=") {
		t.Errorf("expected msg parameter in repro: %s", findings[0].URL)
	}
}

func TestNoSinkNoFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	in := Input{
		Base:     srv.URL,
		RootBody: []byte(`<script>const q = new URLSearchParams(location.search).get('q'); console.log(q);</script>`),
		MaxPages: 2,
		UI:       ui.New(ui.Config{}),
	}
	findings, _ := Run(testClient(t, srv.URL), in)
	if len(findings) != 0 {
		t.Errorf("source without sink must not be reported: %+v", findings)
	}
}

func TestNavigationAssignmentNotASource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	in := Input{
		Base:     srv.URL,
		RootBody: []byte(`<script>window.location.href = '/dashboard'; document.getElementById('m').innerHTML = 'x';</script>`),
		MaxPages: 2,
		UI:       ui.New(ui.Config{}),
	}
	findings, _ := Run(testClient(t, srv.URL), in)
	if len(findings) != 0 {
		t.Errorf("navigation assignment must not count as a DOM source: %+v", findings)
	}
}

func TestNoFlowFarApart(t *testing.T) {
	// Source and sink coexist in one file but are unrelated and far apart
	// (merchant-dashboard style tab hash vs a table render).
	js := `const hash = window.location.hash || '#overview';` +
		strings.Repeat("\nvar pad = 1;", 400) +
		"\ndocument.body.innerHTML = render();"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	in := Input{
		Base:     srv.URL,
		RootBody: []byte("<script>" + js + "</script>"),
		MaxPages: 2,
		UI:       ui.New(ui.Config{}),
	}
	findings, _ := Run(testClient(t, srv.URL), in)
	if len(findings) != 0 {
		t.Errorf("unrelated source/sink far apart must not be reported: %+v", findings)
	}
}

func TestVendorScriptSkipped(t *testing.T) {
	const lib = `var x = new URLSearchParams(location.search); document.body.innerHTML = x.get('q');`
	mux := http.NewServeMux()
	mux.HandleFunc("/static/swagger-ui-bundle.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, lib)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:     srv.URL,
		RootBody: []byte(`<script src="/static/swagger-ui-bundle.js"></script>`),
		MaxPages: 2,
		UI:       ui.New(ui.Config{}),
	}
	findings, st := Run(testClient(t, srv.URL), in)
	if len(findings) != 0 {
		t.Errorf("vendor script must be skipped: %+v", findings)
	}
	if st.Scripts != 0 {
		t.Errorf("vendor script should not be fetched, scripts = %d", st.Scripts)
	}
}

func TestMinifiedScriptSkipped(t *testing.T) {
	long := strings.Repeat("var a=1;", 400) // single very long line
	js := long + `var x=new URLSearchParams(location.search);document.body.innerHTML=x.get('q');`
	mux := http.NewServeMux()
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, js)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:     srv.URL,
		RootBody: []byte(`<script src="/static/app.js"></script>`),
		MaxPages: 2,
		UI:       ui.New(ui.Config{}),
	}
	findings, _ := Run(testClient(t, srv.URL), in)
	if len(findings) != 0 {
		t.Errorf("minified script must be skipped: %+v", findings)
	}
}

func TestHashSourceRepro(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	in := Input{
		Base:     srv.URL,
		RootBody: []byte(`<script>document.body.innerHTML = location.hash;</script>`),
		MaxPages: 2,
		UI:       ui.New(ui.Config{}),
	}
	findings, _ := Run(testClient(t, srv.URL), in)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	if !strings.Contains(findings[0].URL, "#") {
		t.Errorf("hash-source repro should use a fragment: %s", findings[0].URL)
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

func TestDeepMinifiedScriptMined(t *testing.T) {
	long := strings.Repeat("var a=1;", 400) // single very long line
	js := long + `var x=new URLSearchParams(location.search);document.body.innerHTML=x.get('q');`
	mux := http.NewServeMux()
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, js)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	in := Input{
		Base:     srv.URL,
		RootBody: []byte(`<script src="/static/app.js"></script>`),
		MaxPages: 2,
		Deep:     true,
		UI:       ui.New(ui.Config{}),
	}
	findings, st := Run(testClient(t, srv.URL), in)
	if len(findings) != 1 {
		t.Fatalf("deep mode should mine the minified bundle, got %d: %+v", len(findings), findings)
	}
	if st.Scripts != 1 {
		t.Errorf("scripts analysed = %d, want 1", st.Scripts)
	}
	if !strings.Contains(findings[0].Evidence, "innerHTML") {
		t.Errorf("evidence missing sink: %s", findings[0].Evidence)
	}
}

func TestPostMessageWithoutOrigin(t *testing.T) {
	fs := analyzeScript("inline", "https://t.example/",
		`addEventListener("message", function(e){ document.body.innerHTML = e.data; });`, false)
	found := false
	for _, f := range fs {
		if strings.HasPrefix(f.ID, "dom-postmessage-") {
			found = true
		}
	}
	if !found {
		t.Fatalf("postMessage finding missing: %+v", fs)
	}
}

func TestPostMessageWithOrigin(t *testing.T) {
	fs := analyzeScript("inline", "https://t.example/",
		`addEventListener("message", function(e){ if (e.origin !== "https://ok.example") return; document.body.innerHTML = e.data; });`, false)
	for _, f := range fs {
		if strings.HasPrefix(f.ID, "dom-postmessage-") {
			t.Fatalf("origin-checked listener flagged: %+v", f)
		}
	}
}

func TestPostMessageNoSink(t *testing.T) {
	fs := analyzeScript("inline", "https://t.example/",
		`addEventListener("message", function(e){ console.log(e.data); });`, false)
	for _, f := range fs {
		if strings.HasPrefix(f.ID, "dom-postmessage-") {
			t.Fatalf("listener without a sink flagged: %+v", f)
		}
	}
}

func TestInlineHandlerMining(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()

	body := `<body><img src=x onerror="document.body.innerHTML=location.hash"></body>`
	in := Input{
		Base:     srv.URL,
		RootBody: []byte(body),
		MaxPages: 2,
		UI:       ui.New(ui.Config{}),
	}
	findings, _ := Run(testClient(t, srv.URL), in)
	var got bool
	for _, f := range findings {
		if strings.Contains(f.Title, "inline handler") {
			got = true
			if !strings.Contains(f.Evidence, "onerror") {
				t.Errorf("evidence should include the handler: %s", f.Evidence)
			}
		}
	}
	if !got {
		t.Errorf("expected inline-handler DOM finding, got %+v", findings)
	}
}
