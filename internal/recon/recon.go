// Package recon does the passive fingerprint + route discovery pass.
package recon

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"arah/internal/httpx"
	"arah/internal/model"
	"arah/internal/tech"
)

var (
	titleRe  = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	linkRe   = regexp.MustCompile(`(?i)(?:href|src)\s*=\s*["']([^"'#]+)["']`)
	locRe    = regexp.MustCompile(`(?is)<loc>\s*([^<]+?)\s*</loc>`)
	spaceRe  = regexp.MustCompile(`\s+`)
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
func Run(c *httpx.Client, base string) *Info {
	info := &Info{Headers: http.Header{}}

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
		info.Tech = tech.Detect(resp.Header, resp.Body, resp.Header.Values("Set-Cookie"))
		info.Routes = extractRoutes(base, string(resp.Body))
	} else {
		info.Notes = append(info.Notes, "root fetch failed: "+err.Error())
	}

	// robots.txt
	if r, err := c.Get(base + "/robots.txt"); err == nil && r.Status == 200 && len(r.Body) < 100<<10 {
		info.Robots = string(r.Body)
	}
	// sitemap.xml
	if s, err := c.Get(base + "/sitemap.xml"); err == nil && s.Status == 200 {
		for _, m := range locRe.FindAllSubmatch(s.Body, -1) {
			if len(m) > 1 {
				info.Sitemap = append(info.Sitemap, string(m[1]))
			}
		}
	}
	info.TLS = tlsInfo(base)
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
