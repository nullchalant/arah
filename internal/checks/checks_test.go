// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package checks

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nullchalant/arah/internal/httpx"
	"github.com/nullchalant/arah/internal/model"
	"github.com/nullchalant/arah/internal/ui"
)

const sampleRobots = `# comment
User-agent: *
Disallow: /documentation/
Disallow: /phpmyadmin/*
Allow: /public
Disallow: /private
Disallow: /
Disallow: /*.php$
`

func TestRobotsPaths(t *testing.T) {
	got := robotsPaths(sampleRobots, []string{
		"https://target.example/sitemap/page",
		"https://other.example/ignored?x=1",
	})
	joined := strings.Join(got, ",")
	for _, want := range []string{"/documentation/", "/phpmyadmin/", "/public", "/private", "/sitemap/page"} {
		if !strings.Contains(joined, want) {
			t.Errorf("robotsPaths missing %q (got %s)", want, joined)
		}
	}
	if strings.Contains(joined, "x=1") || strings.Contains(joined, "?") {
		t.Errorf("query strings should be stripped from sitemap paths: %s", joined)
	}
	for _, p := range got {
		if p == "/" || strings.ContainsAny(p, "*$") {
			t.Errorf("invalid probe path %q", p)
		}
	}
}

func TestBuildProbesCaps(t *testing.T) {
	var extra []string
	for i := 0; i < 300; i++ {
		extra = append(extra, fmt.Sprintf("/custom/%d", i))
	}
	robots := []string{"/robots-one", "/robots-two"}

	withExtra := buildProbes(nil, extra, nil, 120)
	if len(withExtra) != 120 {
		t.Fatalf("buildProbes with extras = %d, want 120", len(withExtra))
	}

	all := buildProbes(nil, extra, robots, 120)
	if len(all) > 120 {
		t.Fatalf("buildProbes total = %d, exceeds 120", len(all))
	}
	joined := strings.Join(all, ",")
	for _, want := range []string{"/custom/0,", "/robots-one", "/robots-two"} {
		if !strings.Contains(joined, want) {
			t.Errorf("buildProbes missing %q", want)
		}
	}

	builtin := buildProbes(nil, nil, nil, 120)
	if len(builtin) < 20 {
		t.Fatalf("built-in probes = %d, want >= 20", len(builtin))
	}
}

func TestBuildProbesMaxCap(t *testing.T) {
	var extra []string
	for i := 0; i < 300; i++ {
		extra = append(extra, fmt.Sprintf("/custom/%d", i))
	}
	if got := buildProbes(nil, extra, nil, 40); len(got) != 40 {
		t.Fatalf("max=40 probes = %d, want 40", len(got))
	}
	if got := buildProbes(nil, nil, nil, 10); len(got) != 10 {
		t.Fatalf("max=10 probes = %d, want 10", len(got))
	}
}

func TestCredentialFileValidators(t *testing.T) {
	if ok, _, sev := htpasswdVal(200, []byte("admin:$apr1$abc$def\n"), "text/plain"); !ok || sev != model.SevHigh {
		t.Fatalf("htpasswd = %v %q", ok, sev)
	}
	if ok, _, _ := htpasswdVal(200, []byte("<html>login</html>"), "text/html"); ok {
		t.Fatal("HTML page flagged as .htpasswd")
	}
	if ok, _, sev := npmrcVal(200, []byte("//registry.npmjs.org/:_authToken=abc\n"), "text/plain"); !ok || sev != model.SevHigh {
		t.Fatalf("npmrc = %v %q", ok, sev)
	}
	if ok, _, _ := ideaVal(200, []byte(`<project version="4">`), "application/xml"); !ok {
		t.Fatal("idea workspace not detected")
	}
	if ok, _, _ := hgRequiresVal(200, []byte("revlogv1\nstore\n"), "text/plain"); !ok {
		t.Fatal("hg requires not detected")
	}
}

func TestMergePathsCapAndDedupe(t *testing.T) {
	base := []string{"/.env", "/.git/config"}
	extra := []string{"/.env", "/robot", "/robot", "/extra"}
	out := mergePaths(base, extra, 4)
	if len(out) != 4 {
		t.Fatalf("len = %d, want 4 (%v)", len(out), out)
	}
	seen := map[string]bool{}
	for _, p := range out {
		if seen[p] {
			t.Fatalf("duplicate path %q", p)
		}
		seen[p] = true
	}
}

func TestDirListVal(t *testing.T) {
	body := []byte(`<html><head><title>Index of /private/</title></head><body><h1>Index of /private/</h1><pre>../</pre></body></html>`)
	ok, title, sev := dirListVal(200, body, "text/html")
	if !ok || sev != model.SevMedium || !strings.Contains(title, "Directory listing") {
		t.Fatalf("dirListVal = %v %q %q", ok, title, sev)
	}
	if ok, _, _ := dirListVal(404, body, "text/html"); ok {
		t.Fatal("404 should not be a finding")
	}
	if ok, _, _ := dirListVal(200, []byte(`<html><title>Welcome</title></html>`), "text/html"); ok {
		t.Fatal("normal page flagged as listing")
	}
}

func TestValidatorForFallsBackToDirList(t *testing.T) {
	if v := validatorFor("/documentation"); v == nil {
		t.Fatal("extensionless path should get a validator")
	}
	if v := validatorFor("/assets/app.css"); v != nil {
		t.Fatal("file-like path should not get dirListVal")
	}
}

func TestCookieAudit(t *testing.T) {
	h := http.Header{}
	h.Add("Set-Cookie", "PHPSESSID=abc; Path=/")
	fs := cookieAudit(h, "https://target.example", "UA")
	if len(fs) != 1 || fs[0].Severity != model.SevLow {
		t.Fatalf("unexpected findings: %+v", fs)
	}
	ev := fs[0].Evidence
	for _, want := range []string{"Secure", "HttpOnly", "SameSite"} {
		if !strings.Contains(ev, want) {
			t.Errorf("evidence missing %q: %s", want, ev)
		}
	}

	h2 := http.Header{}
	h2.Add("Set-Cookie", "PHPSESSID=abc; Path=/; Secure; HttpOnly; SameSite=Lax")
	if fs := cookieAudit(h2, "https://target.example", "UA"); len(fs) != 0 {
		t.Fatalf("flagged a fully-set cookie: %+v", fs)
	}

	h3 := http.Header{}
	h3.Add("Set-Cookie", "theme=dark; Path=/")
	if fs := cookieAudit(h3, "https://target.example", "UA"); len(fs) != 0 {
		t.Fatalf("non-session cookie flagged: %+v", fs)
	}
}

func TestSoft404Matches(t *testing.T) {
	body := []byte("<html><title>Not found</title></html>")
	b := soft404{ok: true, status: 200, body: body, norm: normalizeBody(body), ct: "text/html; charset=utf-8"}

	if !b.matches(200, []byte("<html>  <title>Not   found</title></html> "), "text/html") {
		t.Fatal("normalized-identical body should match")
	}
	if b.matches(404, body, "text/html") {
		t.Fatal("different status must not match")
	}
	if b.matches(200, []byte(strings.Repeat("y", len(body))), "application/json") {
		t.Fatal("different content-type class must not match")
	}
	if b.matches(200, []byte(strings.Repeat("y", len(body)+2048)), "text/html") {
		t.Fatal("far larger body must not match")
	}
	if !b.matches(200, []byte(strings.Repeat("y", len(body)+10)), "text/html; charset=utf-8") {
		t.Fatal("near-identical length with same content-type should match")
	}

	b404 := soft404{ok: true, status: 404, body: body, norm: normalizeBody(body), ct: "text/html"}
	if !b404.matches(404, body, "text/html") {
		t.Fatal("identical 404 page should match")
	}
	if (soft404{}).matches(200, body, "text/html") {
		t.Fatal("disabled baseline must never match")
	}
}

func TestSoft404SuppressesWildcardProbes(t *testing.T) {
	page := `<html><head><title>Index of /</title></head><body><h1>Index of /</h1></body></html>`
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(page))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	newClient := func() *httpx.Client {
		c, err := httpx.New(httpx.Options{
			PerSec:    1000,
			ScopeHost: "127.0.0.1",
			Timeout:   5 * time.Second,
			Insecure:  true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	in := Input{
		Base:      srv.URL,
		Extra:     []string{"/documentation"},
		MaxProbes: 120,
		Soft404:   true,
		UI:        ui.New(ui.Config{Enabled: false}),
	}
	fs, _, st := Run(newClient(), in)
	if !st.BaselineOK || st.Suppressed == 0 {
		t.Fatalf("baseline not applied: %+v", st)
	}
	for _, f := range fs {
		if strings.Contains(f.Title, "Directory listing") {
			t.Fatalf("wildcard page was validated: %+v", f)
		}
	}

	in.Soft404 = false
	in.UI = ui.New(ui.Config{Enabled: false})
	fs2, _, st2 := Run(newClient(), in)
	if st2.Suppressed != 0 {
		t.Fatalf("suppressed without baseline: %+v", st2)
	}
	found := false
	for _, f := range fs2 {
		if strings.Contains(f.Title, "Directory listing") {
			found = true
		}
	}
	if !found {
		t.Fatal("expected a directory-listing finding without the baseline")
	}
}

func TestHeaderSignals(t *testing.T) {
	h := http.Header{}
	h.Set("Logged-In-User", "admin")
	h.Set("X-Debug-Token", "abc123")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Type", "text/html")
	fs := headerSignals(h, "https://target.example", "UA")
	if len(fs) != 1 {
		t.Fatalf("expected 1 signal finding, got %d", len(fs))
	}
	if !strings.Contains(strings.ToLower(fs[0].Evidence), "logged-in-user") {
		t.Errorf("missing logged-in-user: %s", fs[0].Evidence)
	}
	if strings.Contains(strings.ToLower(fs[0].Evidence), "content-type") {
		t.Errorf("benign header included: %s", fs[0].Evidence)
	}
}
