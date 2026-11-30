// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package recon does the passive fingerprint + route discovery pass.
package recon

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/nullchalant/arah/internal/httpx"
	"github.com/nullchalant/arah/internal/model"
	"github.com/nullchalant/arah/internal/tech"
	"github.com/nullchalant/arah/internal/ui"
	"github.com/nullchalant/arah/internal/waf"
)

var (
	titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	linkRe  = regexp.MustCompile(`(?i)(?:href|src)\s*=\s*["']([^"'#]+)["']`)
	locRe   = regexp.MustCompile(`(?is)<loc>\s*([^<]+?)\s*</loc>`)
	spaceRe = regexp.MustCompile(`\s+`)
)

// Info is the outcome of the recon pass.
type Info struct {
	Status    int
	Title     string
	Server    string
	PoweredBy string
	Headers   http.Header
	Body      []byte
	Tech      []model.TechResult
	Routes    []string
	Robots    string
	Sitemap   []string
	TLS       *model.TLSInfo
	Notes     []string
}

// Run performs recon against base (scheme://host, no trailing path).
func Run(c *httpx.Client, base string, u *ui.UI) *Info {
	info := &Info{Headers: http.Header{}}

	u.Phase("RECON", "root fetch · title · route extraction")

	headers := map[string]string{"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
	resp, err := c.Do("GET", base, headers)
	if err == nil {
		info.Status = resp.Status
		info.Headers = resp.Header
		info.Body = resp.Body
		info.Server = resp.Header.Get("Server")
		info.PoweredBy = resp.Header.Get("X-Powered-By")
		if m := titleRe.FindSubmatch(resp.Body); len(m) > 1 {
			info.Title = strings.TrimSpace(spaceRe.ReplaceAllString(string(m[1]), " "))
			if len(info.Title) > 200 {
				info.Title = info.Title[:200]
			}
		}
		info.Routes = extractRoutes(base, string(resp.Body))

		title := info.Title
		if title == "" {
			title = "(no <title>)"
		}
		u.Info("root: HTTP %d · %q · %d route(s) · %d B body",
			info.Status, title, len(info.Routes), len(info.Body))

		// WAF-awareness: flag root challenge/block pages early.
		if sig := waf.Detect(info.Status, info.Headers, info.Body); sig.Masked() {
			who := sig.Vendor
			if who == "" {
				who = "web application firewall"
			}
			info.Notes = append(info.Notes, fmt.Sprintf("waf: %s challenge/block page on root (%s)", who, sig.Evidence))
			u.Warn("waf: %s challenge/block on root — responses may be masked", who)
		}
	} else {
		info.Notes = append(info.Notes, "root fetch failed: "+err.Error())
		u.Warn("root fetch failed: %v", err)
	}

	u.Phase("FINGERPRINT", "tech signatures · TLS · robots/sitemap")

	info.Tech = tech.Detect(info.Headers, info.Body, info.Headers.Values("Set-Cookie"))
	if len(info.Tech) > 0 {
		var names []string
		for _, t := range info.Tech {
			names = append(names, t.Name)
		}
		u.OK("tech: %s", strings.Join(names, ", "))
		for _, t := range info.Tech {
			u.Info("  %-12s %-10s %s", t.Name, t.Category, t.Evidence)
		}
	} else {
		u.Info("tech: no signature matched")
	}

	// robots.txt
	if r, err := c.Get(base + "/robots.txt"); err == nil && r.Status == 200 && len(r.Body) < 100<<10 {
		info.Robots = string(r.Body)
		u.Info("robots.txt: present · %d B · %d disallow rule(s)",
			len(r.Body), strings.Count(info.Robots, "Disallow:"))
	} else {
		u.Info("robots.txt: not present")
	}

	// sitemap.xml
	if s, err := c.Get(base + "/sitemap.xml"); err == nil && s.Status == 200 {
		for _, m := range locRe.FindAllSubmatch(s.Body, -1) {
			if len(m) > 1 {
				info.Sitemap = append(info.Sitemap, string(m[1]))
			}
		}
		u.Info("sitemap.xml: present · %d URL(s)", len(info.Sitemap))
	} else {
		u.Info("sitemap.xml: not present")
	}

	info.TLS = tlsInfo(base)
	if info.TLS != nil {
		u.Info("TLS: issuer %q · expires %s", info.TLS.Issuer, info.TLS.NotAfter)
	} else if strings.HasPrefix(base, "https://") {
		u.Warn("TLS: certificate details unavailable")
	}
	return info
}

// extractRoutes pulls same-host links out of the HTML.
func extractRoutes(base, body string) []string {
	bu, _ := url.Parse(base)
	wantHost := ""
	if bu != nil {
		wantHost = strings.ToLower(bu.Hostname())
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range linkRe.FindAllStringSubmatch(body, -1) {
		ref := strings.TrimSpace(m[1])
		if ref == "" || strings.HasPrefix(ref, "#") {
			continue
		}
		lower := strings.ToLower(ref)
		if strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "mailto:") || strings.HasPrefix(lower, "data:") {
			continue
		}
		if strings.HasPrefix(ref, "//") {
			continue
		}
		if strings.HasPrefix(ref, "http") {
			u, err := url.Parse(ref)
			if err != nil || strings.ToLower(u.Hostname()) != wantHost {
				continue
			}
			ref = u.RequestURI()
		}
		if !strings.HasPrefix(ref, "/") {
			continue
		}
		if !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
		if len(out) >= 150 {
			break
		}
	}
	return out
}

func tlsInfo(base string) *model.TLSInfo {
	u, err := url.Parse(base)
	if err != nil {
		return nil
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	nd := net.Dialer{Timeout: 8 * time.Second}
	raw, err := nd.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil
	}
	defer raw.Close()
	tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	if err := tc.Handshake(); err != nil {
		return nil
	}
	st := tc.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return nil
	}
	cert := st.PeerCertificates[0]
	return &model.TLSInfo{
		Subject:   cert.Subject.String(),
		Issuer:    cert.Issuer.String(),
		NotBefore: cert.NotBefore.Format(time.RFC3339),
		NotAfter:  cert.NotAfter.Format(time.RFC3339),
		DNSNames:  cert.DNSNames,
	}
}
