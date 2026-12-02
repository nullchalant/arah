// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package report

import (
	"strings"

	"github.com/nullchalant/arah/internal/model"
)

// fmeta is the assessment metadata inferred for one finding class.
type fmeta struct {
	CWE         string
	CVSS        string
	Score       float64
	Status      string
	Impact      string
	Remediation string
	Expected    string
	Technique   string
	Refs        []string
}

// Enrich fills the bug-bounty report fields for every finding. Values already
// set (e.g. CWE/CVSS from a nuclei template) are kept; the rest is inferred
// from the finding ID/title/category and the detected tech stack.
func Enrich(f *model.Finding, tech []model.TechResult) {
	m := metaFor(f)
	if f.CWE == "" {
		f.CWE = m.CWE
	}
	if f.CVSS == "" {
		f.CVSS = m.CVSS
	}
	if f.CVSSScore == 0 {
		f.CVSSScore = m.Score
	}
	if f.Status == "" {
		f.Status = m.Status
	}
	if f.Impact == "" {
		f.Impact = m.Impact
	}
	if f.Remediation == "" {
		f.Remediation = m.Remediation
	}
	if f.Expected == "" {
		f.Expected = m.Expected
	}
	if f.Technique == "" {
		f.Technique = m.Technique
	}
	f.References = dedupe(append(f.References, m.Refs...))
	addTechContext(f, tech)
}

func metaFor(f *model.Finding) fmeta {
	id := strings.ToLower(f.ID)
	title := strings.ToLower(f.Title)

	switch {
	case strings.HasPrefix(id, "reflected-xss"):
		return fmeta{
			CWE: "CWE-79", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", Score: 6.1,
			Status:      "confirmed (server-side reflection; browser execution not verified)",
			Impact:      "A crafted link can execute script in a victim's session on the target origin, enabling session/token theft and actions performed as the victim.",
			Remediation: "Apply context-aware output encoding and server-side input validation; add a strict CSP (nonce/hash, no unsafe-inline) as defense in depth.",
			Expected:    "The parameter value is reflected in the response without encoding (see evidence).",
			Technique:   "Reflected XSS — context classification + inert proof",
			Refs:        []string{"https://cwe.mitre.org/data/definitions/79.html", "https://owasp.org/www-community/attacks/xss/", "https://portswigger.net/web-security/cross-site-scripting"},
		}
	case strings.HasPrefix(id, "xss-payload"):
		return fmeta{
			CWE: "CWE-79", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", Score: 6.1,
			Status:      "confirmed (payload reflected; browser execution not verified)",
			Impact:      "A context-specific payload survives filtering and is reflected verbatim; a victim who opens the crafted URL may execute it.",
			Remediation: "Encode output for the exact context and reject dangerous markup; keep a strict CSP.",
			Expected:    "The payload appears verbatim in the response body.",
			Technique:   "Context payload ladder (opt-in)",
			Refs:        []string{"https://cwe.mitre.org/data/definitions/79.html", "https://portswigger.net/web-security/cross-site-scripting/cheat-sheet"},
		}
	case strings.HasPrefix(id, "reflection-url-attribute"):
		return fmeta{
			CWE: "CWE-79", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", Score: 5.4,
			Status:      "potential",
			Impact:      "A javascript: or data: value in a navigable URL attribute executes when a user activates the element.",
			Remediation: "Allowlist URL schemes (http/https) and percent-encode attribute values.",
			Expected:    "The inert proof is reflected inside href/src/action/…; a scheme payload needs manual confirmation.",
			Technique:   "URL-attribute reflection (javascript:/data:)",
			Refs:        []string{"https://cwe.mitre.org/data/definitions/79.html"},
		}
	case strings.HasPrefix(id, "reflection-review"):
		return fmeta{
			CWE: "CWE-79", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", Score: 5.4,
			Status:      "potential",
			Impact:      "Input reaches a raw-text context; a specific breakout may still execute script.",
			Remediation: "Encode output for the exact context (script/style/rcdata).",
			Expected:    "The value is reflected in a raw-text element; manual breakout required.",
			Technique:   "Reflection review (script/style/rcdata)",
			Refs:        []string{"https://cwe.mitre.org/data/definitions/79.html"},
		}
	case strings.HasPrefix(id, "dom-postmessage"):
		return fmeta{
			CWE: "CWE-346", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", Score: 5.4,
			Status:      "potential",
			Impact:      "A cross-origin window can deliver a message that reaches an HTML sink, potentially executing script in the page.",
			Remediation: "Validate event.origin against an allowlist and event.source; never pass message data to HTML sinks.",
			Expected:    "A message listener reaches a sink without an apparent origin check.",
			Technique:   "postMessage origin check (static)",
			Refs:        []string{"https://cwe.mitre.org/data/definitions/346.html", "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html"},
		}
	case strings.HasPrefix(id, "dom-xss"):
		return fmeta{
			CWE: "CWE-79", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N", Score: 5.4,
			Status:      "potential",
			Impact:      "A URL-controlled source flows into an HTML/JS sink; a crafted link may execute script client-side.",
			Remediation: "Use textContent/DOM APIs instead of HTML-string sinks; validate URL sources.",
			Expected:    "A static source→sink flow exists; confirm execution in a browser.",
			Technique:   "Static DOM source→sink",
			Refs:        []string{"https://cwe.mitre.org/data/definitions/79.html", "https://portswigger.net/web-security/cross-site-scripting/dom-based"},
		}
	case strings.HasPrefix(id, "open-redirect"):
		return fmeta{
			CWE: "CWE-601", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", Score: 6.1,
			Status:      "confirmed",
			Impact:      "A crafted link redirects users to an attacker-controlled host, enabling phishing and OAuth token theft.",
			Remediation: "Allowlist destination hosts or use relative redirects.",
			Expected:    "The Location header points to the external canary.",
			Technique:   "Open redirect (inert canary)",
			Refs:        []string{"https://cwe.mitre.org/data/definitions/601.html"},
		}
	case strings.HasPrefix(id, "js-sourcemap"):
		return fmeta{
			CWE: "CWE-538", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", Score: 5.3,
			Status:      "confirmed",
			Impact:      "The full original source, configuration and API inventory are disclosed, reducing the cost of every follow-up attack.",
			Remediation: "Disable production source maps or upload them privately to the error-monitoring backend.",
			Expected:    "HTTP 200 text/plain map with sources and sourcesContent.",
			Technique:   "Public source map",
			Refs:        []string{"https://cwe.mitre.org/data/definitions/538.html"},
		}
	case strings.HasPrefix(id, "js-credential-candidate"):
		return fmeta{
			CWE: "CWE-798", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", Score: 7.5,
			Status:      "candidate",
			Impact:      "A credential-shaped value is shipped to the browser; if valid, it may grant access to the related service.",
			Remediation: "Rotate the credential, move it server-side, and remove it from bundles/maps.",
			Expected:    "A narrow credential pattern appears in the bundle or reconstructed source (value redacted).",
			Technique:   "Client-side credential pattern scan",
			Refs:        []string{"https://cwe.mitre.org/data/definitions/798.html"},
		}
	case strings.HasPrefix(id, "nuclei-"):
		return fmeta{
			Status:      "template-reported",
			Impact:      "Reported by an external nuclei template; validate the affected component and the template's matcher.",
			Remediation: "Follow the template's remediation guidance for the affected component.",
			Technique:   "nuclei template match",
		}
	}

	// Title-specific exposure/config classes.
	switch {
	case strings.Contains(title, "directory listing"):
		return exposureMeta("CWE-548", 5.3, "confirmed",
			"The directory index discloses file names and structure that can seed further attacks.",
			"Disable autoindex/directory browsing on the server.",
			"An HTML index page lists the directory contents.",
			"Directory listing")
	case strings.Contains(title, ".env"):
		return exposureMeta("CWE-538", 7.5, "confirmed",
			"Environment files commonly contain credentials, API keys and connection strings.",
			"Remove the file from the web root, rotate exposed secrets, and block dotfiles at the server.",
			"The response contains environment-style KEY=value lines.",
			"Exposed environment file")
	case strings.Contains(title, ".git/"):
		return exposureMeta("CWE-538", 5.3, "confirmed",
			"Git metadata can disclose source, remotes and history.",
			"Remove .git from the web root and block dotfiles.",
			"The response contains git metadata (config/HEAD).",
			"Exposed VCS metadata")
	case strings.Contains(title, ".htpasswd"):
		return exposureMeta("CWE-798", 7.5, "confirmed",
			"Password hashes can be cracked offline or reused.",
			"Remove the file from the web root and rotate credentials.",
			"The response contains htpasswd-style user:hash lines.",
			"Exposed password file")
	case strings.Contains(title, ".npmrc"):
		return exposureMeta("CWE-798", 7.5, "confirmed",
			"Registry tokens can allow package publishing or private package access.",
			"Remove .npmrc, rotate the token and use CI-scoped credentials.",
			"The response contains registry/auth-token configuration.",
			"Exposed registry credentials")
	case strings.Contains(title, "phpinfo"):
		return exposureMeta("CWE-200", 5.3, "confirmed",
			"phpinfo discloses paths, modules and configuration.",
			"Remove phpinfo pages and disable display_errors in production.",
			"The response contains the phpinfo() page.",
			"phpinfo exposure")
	case strings.Contains(title, "actuator /env"):
		return exposureMeta("CWE-200", 7.5, "confirmed",
			"Actuator /env can expose configuration and credentials.",
			"Restrict Actuator to a secured management port; disable /env and /heapdump.",
			"The response contains propertySources.",
			"Spring Actuator /env")
	case strings.Contains(title, "actuator"):
		return exposureMeta("CWE-200", 5.3, "confirmed",
			"Actuator endpoints disclose runtime and configuration details.",
			"Restrict Actuator endpoints and require authentication.",
			"An Actuator endpoint is reachable.",
			"Spring Actuator")
	case strings.Contains(title, "swagger") || strings.Contains(title, "openapi"):
		return exposureMeta("CWE-200", 5.3, "confirmed",
			"An API specification discloses endpoints, parameters and schemas.",
			"Restrict API docs to authorized users in production.",
			"The response contains a paths/OpenAPI document.",
			"API specification exposure")
	case strings.Contains(title, "web.config"):
		return exposureMeta("CWE-538", 7.5, "confirmed",
			"web.config can contain connection strings and auth settings.",
			"Remove it from the web root and block static config files.",
			"The response contains a <configuration> document.",
			"web.config exposure")
	case strings.Contains(title, "appsettings.json"):
		return exposureMeta("CWE-538", 7.5, "confirmed",
			"appsettings.json can contain connection strings and secrets.",
			"Remove it from the web root and store secrets in a vault.",
			"The response contains ConnectionStrings.",
			"appsettings.json exposure")
	case strings.Contains(title, "trace.axd"):
		return exposureMeta("CWE-200", 5.3, "confirmed",
			"ASP.NET tracing can disclose request details and server paths.",
			"Disable tracing in production.",
			"The response contains the trace viewer.",
			"ASP.NET trace")
	case strings.Contains(title, "dockerfile"):
		return exposureMeta("CWE-538", 3.7, "confirmed",
			"A Dockerfile discloses build steps and base images.",
			"Remove build files from the web root.",
			"The response starts with FROM.",
			"Build file exposure")
	case strings.Contains(title, "docker-compose"):
		return exposureMeta("CWE-538", 3.7, "confirmed",
			"docker-compose.yml discloses services and sometimes secrets.",
			"Remove compose files from the web root.",
			"The response contains services:.",
			"Build file exposure")
	case strings.Contains(title, "procfile"):
		return exposureMeta("CWE-538", 3.7, "confirmed",
			"A Procfile discloses runtime commands.",
			"Remove it from the web root.",
			"The response contains a web: entry.",
			"Build file exposure")
	case strings.Contains(title, "backup archive"):
		return exposureMeta("CWE-538", 5.3, "confirmed",
			"Backup archives can contain source, configuration and data.",
			"Remove backups from the web root and block archive extensions.",
			"The response is a ZIP archive.",
			"Backup archive exposure")
	case strings.Contains(title, "package manifest") || strings.Contains(title, "lockfile"):
		return exposureMeta("CWE-200", 3.7, "confirmed",
			"Dependency manifests disclose versions and can seed supply-chain checks.",
			"Remove manifests/lockfiles from the web root.",
			"The response is a package manifest/lockfile.",
			"Dependency disclosure")
	case strings.Contains(title, "wordpress rest users"):
		return exposureMeta("CWE-200", 3.7, "confirmed",
			"User enumeration enables targeted credential attacks; often out of scope standalone.",
			"Restrict the REST users endpoint and disable user enumeration.",
			"The response contains user slugs.",
			"WordPress user enumeration")
	case strings.Contains(title, "security.txt"):
		return fmeta{
			Status: "informational", Technique: "security.txt discovery",
			Impact:      "Not a vulnerability; documents the disclosure contact.",
			Remediation: "None.",
			Expected:    "The file contains Contact:/Policy: fields.",
			Refs:        []string{"https://www.rfc-editor.org/rfc/rfc9116"},
		}
	}

	// Generic config findings by ID.
	switch id {
	case "security-headers":
		return fmeta{
			CWE: "CWE-693", Status: "informational",
			Impact:      "Defense-in-depth only; missing headers are usually out of scope as a standalone finding.",
			Remediation: "Add HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy and Permissions-Policy.",
			Expected:    "One or more security headers are missing from the response.",
			Technique:   "Security-header audit",
			Refs:        []string{"https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"},
		}
	case "header-signals":
		return fmeta{
			CWE: "CWE-200", Status: "informational",
			Impact:      "Debug/backend headers can leak internal state; review manually.",
			Remediation: "Remove debug and backend-identifying headers in production.",
			Expected:    "Uncommon x-debug/x-backend/server headers are present.",
			Technique:   "Header signal audit",
		}
	case "cookie-flags":
		return fmeta{
			CWE: "CWE-614", CVSS: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", Score: 3.1,
			Status:      "informational",
			Impact:      "A session cookie without Secure/HttpOnly/SameSite is easier to steal or replay.",
			Remediation: "Set Secure, HttpOnly and SameSite on session cookies.",
			Expected:    "A session cookie is missing one or more flags.",
			Technique:   "Cookie flag audit",
			Refs:        []string{"https://cwe.mitre.org/data/definitions/614.html"},
		}
	case "cors":
		return fmeta{
			CWE: "CWE-942", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", Score: 5.3,
			Status:      "confirmed (configuration observed)",
			Impact:      "A permissive policy can let another origin read responses if the endpoint relies on cookies.",
			Remediation: "Allowlist trusted origins and avoid reflecting arbitrary Origin values with credentials.",
			Expected:    "Access-Control-Allow-Origin reflects the test origin or is *.",
			Technique:   "CORS policy check",
			Refs:        []string{"https://cwe.mitre.org/data/definitions/942.html"},
		}
	case "http-methods":
		return fmeta{
			CWE: "CWE-650", Status: "informational",
			Impact:      "Advertised methods can reveal state-changing endpoints.",
			Remediation: "Restrict methods at the server and application layer.",
			Expected:    "The OPTIONS response advertises an Allow header.",
			Technique:   "HTTP method advertisement",
		}
	case "csp-weak":
		return fmeta{
			CWE: "CWE-693", Status: "informational",
			Impact:      "A bypassable CSP does not mitigate an injection; a weak policy can create a false sense of safety.",
			Remediation: "Use a nonce/hash-based script policy with strict-dynamic, object-src 'none' and base-uri 'none'.",
			Expected:    "The CSP allows inline/eval or a broad script source.",
			Technique:   "CSP policy review",
			Refs:        []string{"https://cwe.mitre.org/data/definitions/693.html", "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"},
		}
	}

	// Category fallback.
	switch strings.ToLower(f.Category) {
	case "xss":
		return fmeta{CWE: "CWE-79", Status: "potential", Impact: "Client-side script execution may be possible.", Remediation: "Encode output for context and avoid HTML-string sinks.", Technique: "XSS review"}
	case "secret":
		return fmeta{CWE: "CWE-798", Status: "candidate", Impact: "A credential-shaped value was found; validate scope before use.", Remediation: "Rotate and move the credential server-side.", Technique: "Credential scan"}
	case "disclosure":
		return fmeta{CWE: "CWE-538", Status: "confirmed", Impact: "Information disclosure.", Remediation: "Remove the exposed artifact.", Technique: "Information disclosure"}
	case "exposure":
		return fmeta{CWE: "CWE-200", Status: "confirmed", Impact: "Sensitive content is reachable.", Remediation: "Remove or restrict the exposed resource.", Technique: "Exposure check"}
	case "misconfig":
		return fmeta{CWE: "CWE-693", Status: "informational", Impact: "Configuration weakness (defense-in-depth).", Remediation: "Harden the configuration.", Technique: "Configuration check"}
	}
	return fmeta{Status: "informational", Technique: "Manual review"}
}

func exposureMeta(cwe string, score float64, status, impact, remediation, expected, technique string) fmeta {
	m := fmeta{
		CWE: cwe, Status: status, Impact: impact, Remediation: remediation,
		Expected: expected, Technique: technique,
	}
	if cwe != "" {
		m.Refs = append(m.Refs, cweURL(cwe))
	}
	if score > 0 {
		m.CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
		if score >= 7 {
			m.CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
		} else if score < 4 {
			m.CVSS = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
		}
		m.Score = score
	}
	return m
}

// ---- tech-aware text and technique matrix ----

type techText struct {
	keys        []string
	categories  []string
	titleHas    []string
	remediation string
	impact      string
	technique   string
	refs        []string
}

var techTexts = []techText{
	{keys: []string{"wordpress"}, categories: []string{"exposure", "disclosure"},
		remediation: "Keep WordPress core and plugins patched; disable REST user listing and XML-RPC when unused.",
		impact:      "WordPress user enumeration and plugin CVEs are common follow-ups.",
		technique:   "WordPress paths (REST users, xmlrpc, config backups)",
		refs:        []string{"https://wordpress.org/support/article/hardening-wordpress/"}},
	{keys: []string{"spring boot"}, categories: []string{"exposure"},
		remediation: "Restrict Actuator to a secured management port; never expose /env, /heapdump or /configprops.",
		impact:      "Actuator exposure can leak configuration, credentials and heap contents.",
		technique:   "Spring Actuator endpoints",
		refs:        []string{"https://docs.spring.io/spring-boot/reference/actuator/endpoints.html"}},
	{keys: []string{"laravel"}, categories: []string{"exposure", "disclosure"},
		remediation: "Set APP_DEBUG=false, restrict Telescope/Horizon, and rotate APP_KEY if it leaked.",
		impact:      "Debug pages and Telescope can expose queries, sessions and environment secrets.",
		technique:   "Laravel debug/Telescope",
		refs:        []string{"https://laravel.com/docs/security"}},
	{keys: []string{"microsoft-iis", "asp.net"}, categories: []string{"exposure", "disclosure"},
		remediation: "Remove web.config/appsettings.json/trace.axd from the web root and disable tracing.",
		impact:      "Configuration and trace endpoints can disclose connection strings and request data.",
		technique:   "IIS/ASP.NET config and trace",
		refs:        []string{"https://learn.microsoft.com/iis/configuration/"}},
	{keys: []string{"tomcat", "coyote/jetty"}, categories: []string{"exposure"},
		remediation: "Remove manager/examples applications and require authentication.",
		impact:      "Manager access can lead to application deployment.",
		technique:   "Tomcat manager/examples"},
	{keys: []string{"jenkins"}, categories: []string{"exposure", "misconfig"},
		remediation: "Require authentication and disable/restrict the script console.",
		impact:      "Anonymous script-console access is remote code execution.",
		technique:   "Jenkins console"},
	{keys: []string{"angular"}, categories: []string{"xss"},
		remediation: "Avoid bypassSecurityTrust*; rely on Angular's sanitizer; migrate off AngularJS 1.x (EOL) and use a strict CSP.",
		impact:      "AngularJS 1.x client-side template injection can execute script without HTML injection.",
		technique:   "Angular CSP/CSTI review",
		refs:        []string{"https://portswigger.net/research/xss-without-html-client-side-template-injection-with-angularjs"}},
	{keys: []string{"react", "next.js", "vue.js", "nuxt", "gatsby"}, categories: []string{"xss", "disclosure"},
		remediation: "Disable production source maps, avoid dangerouslySetInnerHTML/v-html, and never ship secrets in the bundle.",
		impact:      "Client-side sinks and source maps can expose tokens and DOM-XSS paths.",
		technique:   "SPA source-map/DOM review"},
	{keys: []string{"jquery"}, categories: []string{"xss"},
		remediation: "Avoid .html()/.append() with untrusted data; use text()/DOM APIs.",
		impact:      "jQuery HTML sinks are a common DOM-XSS path.",
		technique:   "jQuery DOM sinks"},
	{keys: []string{"apache", "nginx", "litespeed", "caddy", "openresty"}, categories: []string{"exposure", "misconfig"},
		remediation: "Disable autoindex, restrict /server-status, and remove version banners.",
		impact:      "Directory listing and status pages disclose files and traffic.",
		technique:   "Web-server status/listing"},
	{keys: []string{"django", "flask", "fastapi"}, categories: []string{"exposure", "xss", "misconfig"},
		remediation: "Disable DEBUG, remove .env from the web root, and restrict the admin interface.",
		impact:      "Debug tracebacks and env files can leak secrets and source.",
		technique:   "Python framework debug/config"},
	{keys: []string{"php"}, categories: []string{"exposure"},
		remediation: "Remove phpinfo and config backups; disable display_errors in production.",
		impact:      "Debug/config pages disclose paths, modules and credentials.",
		technique:   "PHP debug/config"},
	{keys: []string{"drupal", "joomla", "magento", "symfony", "codeigniter"}, categories: []string{"exposure", "disclosure"},
		remediation: "Patch core/plugins, remove config backups, and restrict admin paths.",
		impact:      "Known CMS CVEs and config-backup exposure are common follow-ups.",
		technique:   "CMS fingerprint paths"},
}

// addTechContext appends tech-specific remediation/impact/references to the
// findings it actually relates to, and labels the technique.
func addTechContext(f *model.Finding, tech []model.TechResult) {
	names := techNames(tech)
	if len(names) == 0 {
		return
	}
	title := strings.ToLower(f.Title)
	cat := strings.ToLower(f.Category)
	for _, t := range techTexts {
		if !hasAnyTech(names, t.keys...) {
			continue
		}
		if len(t.categories) > 0 && !containsString(t.categories, cat) {
			continue
		}
		if len(t.titleHas) > 0 && !containsAny(title, t.titleHas...) {
			continue
		}
		if t.remediation != "" {
			f.Remediation = joinText(f.Remediation, t.remediation)
		}
		if t.impact != "" {
			f.Impact = joinText(f.Impact, t.impact)
		}
		f.Technique = joinUnique(f.Technique, t.technique)
		f.References = dedupe(append(f.References, t.refs...))
	}
}

// TechniquesFor returns the tech-matched technique matrix for the report.
func TechniquesFor(tech []model.TechResult) []model.Technique {
	names := techNames(tech)
	seen := map[string]bool{}
	var out []model.Technique
	add := func(techName, name, follow string) {
		key := strings.ToLower(techName + "|" + name)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, model.Technique{Tech: techName, Name: name, FollowUp: follow})
	}
	table := []struct {
		keys     []string
		label    string
		name     string
		followUp string
	}{
		{[]string{"wordpress"}, "WordPress", "REST user enumeration, XML-RPC, config backups", "Check plugin CVEs and xmlrpc.php if enabled."},
		{[]string{"spring boot"}, "Spring Boot", "Actuator endpoints (/actuator, /env, /heapdump)", "Try /actuator/heapdump and /actuator/env with the supplied session."},
		{[]string{"laravel"}, "Laravel", "Telescope/Horizon, .env, debug pages", "Check APP_DEBUG and ignition/debug endpoints."},
		{[]string{"microsoft-iis", "asp.net"}, "IIS/ASP.NET", "web.config, appsettings.json, trace.axd", "Check ASP.NET tracing and static config exposure."},
		{[]string{"tomcat", "coyote/jetty"}, "Tomcat/Jetty", "manager/html, examples", "Check default manager credentials and the examples app."},
		{[]string{"jenkins"}, "Jenkins", "script console, anonymous access", "Check /script and /manage without authentication."},
		{[]string{"angular"}, "Angular", "CSP review + AngularJS CSTI", "If AngularJS 1.x + ng-app, test {{7*7}} CSTI manually."},
		{[]string{"react", "next.js", "vue.js", "nuxt", "gatsby"}, "SPA framework", "JS surface/source maps, DOM sinks", "Review jssurface.json for endpoints, flags and unsafe sinks."},
		{[]string{"jquery"}, "jQuery", "DOM sinks (.html/.append), URL sources", "Check the DOM-XSS findings for source→sink flows."},
		{[]string{"apache", "nginx", "litespeed", "caddy", "openresty"}, "Web server", "server-status, autoindex, version", "Check /server-status and directory listing."},
		{[]string{"django", "flask", "fastapi"}, "Python framework", "debug pages, .env, admin", "Check DEBUG tracebacks and the admin interface."},
		{[]string{"php"}, "PHP", "phpinfo, config backups, debug", "Check phpinfo and .env/backup variants."},
		{[]string{"drupal", "joomla", "magento", "symfony", "codeigniter"}, "CMS", "config backups, admin paths, known CVEs", "Fingerprint the version and check advisories."},
		{[]string{"cloudflare", "akamai", "imperva", "imperva incapsula", "f5 big-ip", "sucuri", "aws waf", "azure front door", "fastly", "datadome", "barracuda", "fortiweb"}, "WAF/CDN", "WAF-aware backoff; masked responses skipped", "If responses were challenged, replay via a proxy."},
	}
	for _, row := range table {
		for _, n := range names {
			if containsString(row.keys, n) {
				add(row.label, row.name, row.followUp)
				break
			}
		}
	}
	return out
}

// ---- helpers ----

func techNames(tech []model.TechResult) []string {
	var out []string
	seen := map[string]bool{}
	for _, t := range tech {
		n := strings.ToLower(strings.TrimSpace(t.Name))
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

func hasAnyTech(names []string, keys ...string) bool {
	for _, n := range names {
		for _, k := range keys {
			if n == k || strings.Contains(n, k) {
				return true
			}
		}
	}
	return false
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func containsAny(text string, subs ...string) bool {
	for _, s := range subs {
		if strings.Contains(text, s) {
			return true
		}
	}
	return false
}

func joinText(a, b string) string {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" {
		return b
	}
	if b == "" || strings.Contains(a, b) {
		return a
	}
	return a + " " + b
}

func joinUnique(a, b string) string {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" {
		return b
	}
	if b == "" || strings.Contains(a, b) {
		return a
	}
	return a + " · " + b
}

func cweURL(cwe string) string {
	n := strings.TrimSpace(strings.TrimPrefix(strings.ToUpper(cwe), "CWE-"))
	if n == "" {
		return ""
	}
	return "https://cwe.mitre.org/data/definitions/" + n + ".html"
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
