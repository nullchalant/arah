// Package checks runs ARAH's own safe, GET-only detection checks and
// produces findings that each carry a copy-paste reproduction command.
package checks

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"arah/internal/httpx"
	"arah/internal/model"
	"arah/internal/wordlists"
)

// valFn validates a response; returns (hit, title, severity). Evidence is added by the caller.
type valFn func(status int, body []byte, ct string) (bool, string, model.Severity)

var envLine = regexp.MustCompile(`(?m)^[A-Za-z_][A-Za-z0-9_]*\s*=`)

// Run executes the authorized active checks and returns findings + interesting reachable paths.
func Run(c *httpx.Client, base, ua string, hdr http.Header, techs []model.TechResult) ([]model.Finding, []string) {
	var findings []model.Finding
	findings = append(findings, headerAudit(hdr, base, ua)...)
	findings = append(findings, corsCheck(c, base, ua)...)
	findings = append(findings, optionsCheck(c, base, ua)...)

	var reachable []string
	seenR := map[string]bool{}
	addR := func(s string) {
		if !seenR[s] {
			seenR[s] = true
			reachable = append(reachable, s)
		}
	}

	paths := wordlists.ForTech(techs)
	if len(paths) > 90 {
		paths = paths[:90]
	}
	for _, p := range paths {
		url := base + p
		resp, err := c.Get(url)
		if err != nil {
			continue
		}
		ct := resp.Header.Get("Content-Type")
		if v := validatorFor(p); v != nil {
			if ok, title, sev := v(resp.Status, resp.Body, ct); ok {
				findings = append(findings, model.Finding{
					ID:       slug(p),
					Title:    title,
					Severity: sev,
					Category: "exposure",
					Target:   base,
					URL:      url,
					Evidence: snippet(resp.Body),
					Repro:    curlRepro(ua, url),
					Source:   "arah",
				})
			}
		} else if resp.Status == 401 || resp.Status == 403 || resp.Status == 405 {
			addR(fmt.Sprintf("%d %s", resp.Status, p))
		} else if resp.Status == 200 && !strings.Contains(strings.ToLower(ct), "text/html") {
			addR(fmt.Sprintf("200 %s (%s)", p, ct))
		}
	}
	return findings, reachable
}

// ---- generic checks ----

func headerAudit(h http.Header, base, ua string) []model.Finding {
	var missing []string
	for _, name := range []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"} {
		if h.Get(name) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return []model.Finding{{
		ID: "security-headers", Title: "Security headers review", Severity: model.SevInfo,
		Category: "misconfig", Target: base, URL: base,
		Evidence:    "Missing: " + strings.Join(missing, ", "),
		Repro:       fmt.Sprintf("curl -sSI -A '%s' '%s'", ua, base),
		Description: "Informational. Missing security headers are usually out of scope (best-practice only).",
		Source:      "arah",
	}}
}

func corsCheck(c *httpx.Client, base, ua string) []model.Finding {
	origin := "https://arah.example"
	resp, err := c.Do("GET", base, map[string]string{"Origin": origin})
	if err != nil {
		return nil
	}
	acao := resp.Header.Get("Access-Control-Allow-Origin")
	creds := resp.Header.Get("Access-Control-Allow-Credentials")
	if acao != origin && acao != "*" {
		return nil
	}
	title, sev := "CORS wildcard (*)", model.SevLow
	if acao == origin {
		title = "Permissive CORS (reflects Origin)"
	}
	if creds == "true" && acao == origin {
		title, sev = "CORS reflects Origin with credentials", model.SevMedium
	}
	return []model.Finding{{
		ID: "cors", Title: title, Severity: sev, Category: "misconfig", Target: base, URL: base,
		Evidence:    "Access-Control-Allow-Origin: " + acao + "\nAccess-Control-Allow-Credentials: " + creds,
		Repro:       fmt.Sprintf("curl -sSI -A '%s' -H 'Origin: %s' '%s'", ua, origin, base),
		Description: "CORS on non-sensitive endpoints is OOS for many programs; escalate only with sensitive data exposure.",
		Source:      "arah",
	}}
}

func optionsCheck(c *httpx.Client, base, ua string) []model.Finding {
	resp, err := c.Do("OPTIONS", base, nil)
	if err != nil {
		return nil
	}
	allow := resp.Header.Get("Allow")
	if allow == "" {
		return nil
	}
	return []model.Finding{{
		ID: "http-methods", Title: "HTTP methods advertised (OPTIONS)", Severity: model.SevInfo,
		Category: "misconfig", Target: base, URL: base,
		Evidence: "Allow: " + allow,
		Repro:    fmt.Sprintf("curl -sS -X OPTIONS -A '%s' '%s' -D -", ua, base),
		Source:   "arah",
	}}
}

// ---- exposure validators ----

func validatorFor(path string) valFn {
	l := strings.ToLower(path)
	switch {
	case strings.HasSuffix(l, ".env") || strings.HasSuffix(l, ".env.local"):
		return envVal
	case strings.Contains(l, ".git/config"):
		return gitCfgVal
	case strings.Contains(l, ".git/head"):
		return gitHeadVal
	case strings.HasSuffix(l, "composer.lock"):
		return jsonPackagesVal
	case strings.HasSuffix(l, "composer.json") || strings.HasSuffix(l, "package.json"):
		return jsonManifestVal
	case strings.HasSuffix(l, ".ds_store"):
		return dsStoreVal
	case strings.HasSuffix(l, ".zip"):
		return zipVal
	case strings.Contains(l, "phpinfo") || strings.HasSuffix(l, "info.php"):
		return phpinfoVal
	case strings.HasSuffix(l, "server-status"):
		return serverStatusVal
	case strings.Contains(l, "swagger") || strings.Contains(l, "openapi") || strings.HasSuffix(l, "api-docs"):
		return swaggerVal
	case strings.HasSuffix(l, "security.txt"):
		return secTxtVal
	case strings.HasSuffix(l, "wp-json/wp/v2/users"):
		return wpUsersVal
	case strings.Contains(l, "actuator/env"):
		return actuatorEnvVal
	case strings.Contains(l, "actuator"):
		return actuatorVal
	case strings.HasSuffix(l, "web.config"):
		return webConfigVal
	case strings.HasSuffix(l, "appsettings.json"):
		return appSettingsVal
	case strings.HasSuffix(l, "trace.axd"):
		return traceVal
	case strings.HasSuffix(l, "dockerfile"):
		return dockerfileVal
	case strings.HasSuffix(l, "docker-compose.yml"):
		return composeVal
	case strings.HasSuffix(l, "procfile"):
		return procfileVal
	case strings.HasSuffix(l, "manager/html"):
		return tomcatVal
	case strings.Contains(l, "telescope") || strings.Contains(l, "horizon"):
		return telescopeVal
	}
	return nil
}

func envVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status != 200 || len(body) == 0 {
		return false, "", ""
	}
	lb := strings.ToLower(string(body))
	if strings.Contains(lb, "<html") || strings.Contains(lb, "<!doctype") {
		return false, "", ""
	}
	if envLine.Match(body) {
		return true, "Exposed .env (config/secrets)", model.SevHigh
	}
	return false, "", ""
}

func gitCfgVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "[core]") && strings.Contains(strings.ToLower(string(body)), "repositoryformatversion") {
		return true, "Exposed .git/config", model.SevMedium
	}
	return false, "", ""
}

func gitHeadVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.HasPrefix(strings.TrimSpace(string(body)), "ref:") {
		return true, "Exposed .git/HEAD", model.SevMedium
	}
	return false, "", ""
}

func jsonManifestVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status != 200 {
		return false, "", ""
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return false, "", ""
	}
	if _, ok := m["name"]; ok || m["require"] != nil || m["dependencies"] != nil {
		return true, "Exposed package manifest (versions disclosure)", model.SevLow
	}
	return false, "", ""
}

func jsonPackagesVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status != 200 {
		return false, "", ""
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return false, "", ""
	}
	if m["packages"] != nil {
		return true, "Exposed dependency lockfile", model.SevLow
	}
	return false, "", ""
}

func dsStoreVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && len(body) > 8 && strings.HasPrefix(string(body), "\x00\x00\x00\x01Bud1") {
		return true, "Exposed .DS_Store", model.SevLow
	}
	return false, "", ""
}

func zipVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && len(body) > 4 && strings.HasPrefix(string(body), "PK\x03\x04") {
		return true, "Backup archive exposed", model.SevMedium
	}
	return false, "", ""
}

func phpinfoVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "phpinfo()") {
		return true, "phpinfo() exposed", model.SevMedium
	}
	return false, "", ""
}

func serverStatusVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "Apache Server Status") {
		return true, "Apache mod_status exposed", model.SevMedium
	}
	return false, "", ""
}

func swaggerVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status != 200 {
		return false, "", ""
	}
	var m map[string]any
	if json.Unmarshal(body, &m) == nil {
		if _, ok := m["paths"]; ok {
			return true, "Swagger/OpenAPI spec exposed", model.SevLow
		}
	}
	return false, "", ""
}

func secTxtVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && (strings.Contains(string(body), "Contact:") || strings.Contains(string(body), "Policy:")) {
		return true, "security.txt present", model.SevInfo
	}
	return false, "", ""
}

func wpUsersVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "\"slug\"") {
		return true, "WordPress REST users enumerated", model.SevMedium
	}
	return false, "", ""
}

func actuatorEnvVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "propertySources") {
		return true, "Spring Actuator /env exposed", model.SevHigh
	}
	return false, "", ""
}

func actuatorVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && !strings.Contains(strings.ToLower(ct), "html") {
		return true, "Spring Actuator endpoint reachable", model.SevLow
	}
	return false, "", ""
}

func webConfigVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "<configuration") {
		return true, "web.config exposed", model.SevMedium
	}
	return false, "", ""
}

func appSettingsVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "ConnectionStrings") {
		return true, "appsettings.json exposed (connection strings)", model.SevHigh
	}
	return false, "", ""
}

func traceVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && (strings.Contains(string(body), "Application Trace") || strings.Contains(string(body), "Request Details")) {
		return true, "ASP.NET trace.axd exposed", model.SevMedium
	}
	return false, "", ""
}

func dockerfileVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(string(body))), "FROM") {
		return true, "Dockerfile exposed", model.SevLow
	}
	return false, "", ""
}

func composeVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "services:") {
		return true, "docker-compose.yml exposed", model.SevLow
	}
	return false, "", ""
}

func procfileVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	if status == 200 && strings.Contains(string(body), "web:") {
		return true, "Procfile exposed", model.SevLow
	}
	return false, "", ""
}

func tomcatVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	s := string(body)
	if status == 200 && strings.Contains(s, "Tomcat") && strings.Contains(s, "Manager") {
		return true, "Tomcat manager accessible", model.SevHigh
	}
	return false, "", ""
}

func telescopeVal(status int, body []byte, ct string) (bool, string, model.Severity) {
	lb := strings.ToLower(string(body))
	if status == 200 && (strings.Contains(lb, "telescope") || strings.Contains(lb, "horizon")) {
		return true, "Laravel Telescope/Horizon exposed", model.SevMedium
	}
	return false, "", ""
}

// ---- helpers ----

func snippet(b []byte) string {
	s := string(b)
	if len(s) > 800 {
		s = s[:800] + "…"
	}
	return s
}

func curlRepro(ua, url string) string {
	return fmt.Sprintf("curl -sS -A '%s' '%s' | head -c 2000", ua, url)
}

func slug(p string) string {
	var b strings.Builder
	for _, r := range strings.Trim(p, "/") {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := b.String()
	if s == "" {
		s = "root"
	}
	return s
}
