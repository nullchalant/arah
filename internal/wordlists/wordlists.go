// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package wordlists holds ARAH's built-in per-techstack path lists.
package wordlists

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/nullchalant/arah/internal/model"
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
	"/.svn/entries",
	"/.hg/requires",
	"/.DS_Store",
	"/.idea/workspace.xml",
	"/.htpasswd",
	"/.npmrc",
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
	"wordpress": {
		"/wp-login.php", "/wp-admin/", "/wp-json/", "/wp-json/wp/v2/users",
		"/xmlrpc.php", "/readme.html", "/license.txt", "/wp-config.php.bak",
		"/wp-config.php~", "/wp-content/debug.log", "/wp-content/uploads/",
		"/wp-includes/version.php",
	},
	"joomla": {
		"/administrator/", "/configuration.php.bak", "/README.txt", "/htaccess.txt",
		"/web.config.txt", "/administrator/manifests/files/joomla.xml",
		"/language/en-GB/en-GB.xml", "/libraries/vendor/",
	},
	"drupal": {
		"/CHANGELOG.txt", "/core/CHANGELOG.txt", "/user/login", "/user/register",
		"/core/install.php", "/update.php", "/sites/default/settings.php",
		"/sites/default/files/", "/core/COPYRIGHT.txt",
	},
	"laravel": {
		"/telescope", "/telescope/requests", "/horizon", "/storage/logs/laravel.log",
		"/.env", "/vendor/autoload.php", "/storage/framework/",
	},
	"spring": {
		"/actuator", "/actuator/health", "/actuator/env", "/actuator/heapdump",
		"/actuator/mappings", "/actuator/loggers", "/actuator/httptrace",
		"/actuator/sessions", "/actuator/configprops", "/actuator/threaddump",
		"/actuator/beans", "/actuator/conditions", "/v2/api-docs", "/v3/api-docs",
		"/swagger-ui.html", "/swagger-ui/index.html", "/h2-console",
	},
	"django": {
		"/admin/", "/__debug__/", "/static/admin/", "/api/", "/api/v1/",
		"/user/login/", "/accounts/login/",
	},
	"rails": {
		"/rails/info/properties", "/rails/info/routes", "/assets/",
		"/config/database.yml", "/Gemfile", "/Gemfile.lock", "/log/development.log",
	},
	"next.js": {
		"/_next/static/", "/build-manifest.json", "/_next/static/chunks/",
		"/_next/static/development/_buildManifest.js",
		"/_next/server/middleware-manifest.json",
	},
	"nextjs": {
		"/_next/static/", "/build-manifest.json", "/_next/static/chunks/",
	},
	"nuxt": {
		"/_nuxt/", "/_nuxt/manifest.json", "/__nuxt_error",
	},
	"gatsby": {
		"/page-data/", "/gatsby-config.js", "/static/",
	},
	"vue": {
		"/manifest.json", "/service-worker.js", "/static/css/",
	},
	"react": {
		"/manifest.json", "/service-worker.js", "/static/js/",
	},
	"angular": {
		"/assets/", "/main.js", "/polyfills.js", "/runtime.js", "/favicon.ico",
	},
	"php": {
		"/composer.json", "/composer.lock", "/vendor/composer/installed.json",
		"/vendor/autoload.php", "/.htaccess", "/phpinfo.php", "/info.php", "/.env",
	},
	"express": {
		"/package.json", "/package-lock.json", "/.env", "/server.js", "/app.js",
		"/index.js", "/node_modules/", "/README.md",
	},
	"magento": {
		"/app/etc/env.php", "/app/etc/local.xml", "/downloader/", "/admin/",
		"/customer/account/login/", "/media/", "/static/version",
	},
	"symfony": {
		"/app/config/parameters.yml", "/config/parameters.yml",
		"/config/services.yaml", "/_profiler", "/_wdt", "/app_dev.php",
		"/public/index.php",
	},
	"flask": {
		"/static/", "/templates/", "/console", "/debug",
	},
	"fastapi": {
		"/docs", "/redoc", "/openapi.json", "/api",
	},
	"codeigniter": {
		"/application/config/database.php", "/application/config/config.php",
		"/index.php", "/system/", "/user_guide/",
	},
	"tomcat": {
		"/manager/html", "/host-manager/html", "/examples/", "/docs/",
		"/WEB-INF/web.xml", "/examples/servlets/servlet/HelloWorldExample",
	},
	"jenkins": {
		"/script", "/manage", "/api/json", "/computer/", "/credentials/", "/configure",
	},
}

// LoadLines reads one item per line (URLs, parameter names, …): blank lines and
// '#' comments are skipped, entries are de-duplicated and capped. "-" reads stdin
// and fails fast when stdin is a terminal (otherwise it would block on EOF).
func LoadLines(path string, max int) ([]string, error) {
	var b []byte
	var err error
	if path == "-" {
		if fi, serr := os.Stdin.Stat(); serr == nil && fi.Mode()&os.ModeCharDevice != 0 {
			return nil, fmt.Errorf("stdin is a terminal — pipe input (e.g. gau host | arah … -urls -) or pass a file")
		}
		b, err = io.ReadAll(io.LimitReader(os.Stdin, 4<<20+1))
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	if len(b) > 4<<20 {
		return nil, fmt.Errorf("file too large (max 4 MiB)")
	}
	if max <= 0 {
		max = 20000
	}
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || len(line) > 2048 {
			continue
		}
		key := strings.ToLower(line)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, line)
		if len(out) >= max {
			break
		}
	}
	return out, nil
}

// LoadFile reads user-supplied probe paths: one path per line, '#' comments and
// blanks ignored. Bare names ("admin", "api/v1") are normalized to "/admin" and
// "/api/v1" so SecLists-style files work directly. Capped at 5000 entries / 2 MiB.
func LoadFile(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) > 2<<20 {
		return nil, fmt.Errorf("file too large (max 2 MiB)")
	}
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "://") ||
			strings.ContainsAny(line, " \t\r\\") ||
			strings.Contains(line, "..") ||
			strings.HasPrefix(line, "//") {
			continue
		}
		if !strings.HasPrefix(line, "/") {
			line = "/" + line
		}
		if len(line) > 200 {
			continue
		}
		if seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
		if len(out) >= 5000 {
			break
		}
	}
	return out, nil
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
