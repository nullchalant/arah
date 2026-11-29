// Package wordlists holds ARAH's built-in per-techstack path lists.
package wordlists

import (
	"strings"

	"arah/internal/model"
)

// Generic paths attempted on every target (all GET, all safe).
var Generic = []string{
	"/robots.txt",
	"/sitemap.xml",
	"/.well-known/security.txt",
	"/composer.json",
	"/composer.lock",
	"/package.json",
	"/yarn.lock",
	"/.env",
	"/.env.local",
	"/.git/config",
	"/.git/HEAD",
	"/.DS_Store",
	"/Dockerfile",
	"/docker-compose.yml",
	"/Procfile",
	"/swagger.json",
	"/openapi.json",
	"/api-docs",
	"/server-status",
	"/phpinfo.php",
	"/info.php",
	"/backup.zip",
	"/db.sql",
}

// ByTech adds tech-specific paths. Keys are lowercased tech-name keywords.
var ByTech = map[string][]string{
	"wordpress": {"/wp-login.php", "/wp-admin/", "/wp-json/wp/v2/users", "/xmlrpc.php", "/readme.html", "/wp-config.php.bak"},
	"joomla":    {"/administrator/", "/configuration.php.bak", "/README.txt"},
	"drupal":    {"/CHANGELOG.txt", "/user/login", "/core/CHANGELOG.txt"},
	"laravel":   {"/telescope", "/horizon", "/storage/logs/laravel.log", "/.env"},
	"spring":    {"/actuator", "/actuator/health", "/actuator/env", "/actuator/heapdump", "/actuator/mappings"},
	"django":    {"/admin/", "/__debug__/", "/static/admin/"},
	"rails":     {"/rails/info/properties", "/assets/"},
	"next.js":   {"/_next/static/", "/build-manifest.json", "/_next/static/chunks/"},
	"nextjs":    {"/_next/static/", "/build-manifest.json"},
	"php":       {"/composer.json", "/vendor/composer/installed.json", "/.htaccess"},
	"express":   {"/package.json", "/.env", "/server.js"},
	"asp.net":   {"/web.config", "/appsettings.json", "/trace.axd"},
	".net":      {"/web.config", "/appsettings.json"},
	"tomcat":    {"/manager/html", "/host-manager/html", "/examples/"},
}

// ForTech returns Generic plus any tech-specific lists that match detected tech.
func ForTech(techs []model.TechResult) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range Generic {
		add(p)
	}
	for _, t := range techs {
		name := strings.ToLower(t.Name)
		for key, paths := range ByTech {
			if strings.Contains(name, key) {
				for _, p := range paths {
					add(p)
				}
			}
		}
	}
	return out
}
