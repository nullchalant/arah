// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package tech is ARAH's built-in technology fingerprinting engine.
package tech

import (
	"net/http"
	"strings"

	"github.com/nullchalant/arah/internal/model"
)

// Sig is one detection signature. Headers values are lowercase substrings;
// "*" means "header present". Cookies and Body are lowercase substrings.
type Sig struct {
	Name       string
	Category   string // server, platform, cdn, waf, language, framework, cms, js
	Headers    map[string]string
	Cookies    []string
	Body       []string
	Confidence int
}

func (s Sig) match(h http.Header, lb, cb string) (string, bool) {
	for k, v := range s.Headers {
		got := strings.ToLower(h.Get(k))
		if got == "" {
			continue
		}
		if v == "*" || strings.Contains(got, v) {
			return "header " + k + ": " + got, true
		}
	}
	for _, c := range s.Cookies {
		if c != "" && strings.Contains(cb, strings.ToLower(c)) {
			return "cookie " + c, true
		}
	}
	for _, b := range s.Body {
		if b != "" && strings.Contains(lb, strings.ToLower(b)) {
			return "body contains " + b, true
		}
	}
	return "", false
}

// Signatures is ARAH's embedded techstack database. Extend freely.
var Signatures = []Sig{
	// ---- servers ----
	{Name: "Apache", Category: "server", Headers: map[string]string{"server": "apache"}, Confidence: 85},
	{Name: "nginx", Category: "server", Headers: map[string]string{"server": "nginx"}, Confidence: 85},
	{Name: "Microsoft-IIS", Category: "server", Headers: map[string]string{"server": "microsoft-iis"}, Confidence: 85},
	{Name: "LiteSpeed", Category: "server", Headers: map[string]string{"server": "litespeed"}, Confidence: 85},
	{Name: "Caddy", Category: "server", Headers: map[string]string{"server": "caddy"}, Confidence: 85},
	{Name: "OpenResty", Category: "server", Headers: map[string]string{"server": "openresty"}, Confidence: 80},
	{Name: "Kestrel", Category: "server", Headers: map[string]string{"server": "kestrel"}, Confidence: 80},
	{Name: "Coyote/Jetty", Category: "server", Headers: map[string]string{"server": "coyote"}, Confidence: 70},

	// ---- platforms / CDN / LB (WAF-ish) ----
	{Name: "Heroku", Category: "platform", Headers: map[string]string{"server": "heroku"}, Confidence: 70},
	{Name: "Vercel", Category: "platform", Headers: map[string]string{"x-vercel-id": "*"}, Confidence: 80},
	{Name: "Netlify", Category: "platform", Headers: map[string]string{"x-nf-request-id": "*"}, Confidence: 80},
	{Name: "GitHub Pages", Category: "platform", Headers: map[string]string{"server": "github.com"}, Confidence: 80},
	{Name: "Google Frontend", Category: "platform", Headers: map[string]string{"server": "gws"}, Confidence: 60},
	{Name: "Amazon S3", Category: "platform", Headers: map[string]string{"server": "amazon s3"}, Confidence: 80},
	{Name: "CloudFront", Category: "cdn", Headers: map[string]string{"x-amz-cf-id": "*"}, Confidence: 80},
	{Name: "Fastly", Category: "cdn", Headers: map[string]string{"x-served-by": "*"}, Confidence: 75},
	{Name: "Cloudflare", Category: "cdn", Headers: map[string]string{"cf-ray": "*"}, Confidence: 85},
	{Name: "Akamai", Category: "cdn", Headers: map[string]string{"x-akamai-transformed": "*"}, Confidence: 85},
	{Name: "Akamai", Category: "cdn", Headers: map[string]string{"server": "akamaighost"}, Confidence: 80},
	{Name: "Varnish", Category: "cdn", Headers: map[string]string{"x-varnish": "*"}, Confidence: 70},
	{Name: "F5 BIG-IP", Category: "waf", Cookies: []string{"bigipserver"}, Confidence: 75},
	{Name: "AWS ALB", Category: "lb", Cookies: []string{"awsalb", "awsalbcors"}, Confidence: 70},
	{Name: "AWS WAF", Category: "waf", Headers: map[string]string{"x-amzn-waf-action": "*"}, Confidence: 85},
	{Name: "Sucuri", Category: "waf", Headers: map[string]string{"x-sucuri-id": "*"}, Cookies: []string{"sucuri_cloudproxy"}, Confidence: 85},
	{Name: "Imperva Incapsula", Category: "waf", Headers: map[string]string{"x-cdn": "incapsula"}, Cookies: []string{"incap_ses", "visid_incap"}, Confidence: 85},
	{Name: "Imperva", Category: "waf", Headers: map[string]string{"x-iinfo": "*"}, Confidence: 70},
	{Name: "Azure Front Door", Category: "waf", Headers: map[string]string{"x-azure-ref": "*"}, Confidence: 75},
	{Name: "DataDome", Category: "waf", Headers: map[string]string{"x-datadome": "*"}, Cookies: []string{"datadome"}, Confidence: 85},
	{Name: "Barracuda", Category: "waf", Cookies: []string{"barra_counter_session"}, Confidence: 75},
	{Name: "FortiWeb", Category: "waf", Cookies: []string{"fortiweb"}, Confidence: 75},

	// ---- languages ----
	{Name: "PHP", Category: "language", Headers: map[string]string{"x-powered-by": "php"}, Cookies: []string{"phpsessid"}, Confidence: 80},
	{Name: "ASP.NET", Category: "framework", Headers: map[string]string{"x-aspnet-version": "*"}, Cookies: []string{"asp.net_sessionid"}, Body: []string{"__viewstate"}, Confidence: 80},
	{Name: "Express", Category: "framework", Headers: map[string]string{"x-powered-by": "express"}, Confidence: 80},
	{Name: "Java", Category: "language", Cookies: []string{"jsessionid"}, Confidence: 50},

	// ---- JS frameworks ----
	{Name: "Next.js", Category: "framework", Headers: map[string]string{"x-powered-by": "next.js"}, Body: []string{"self.__next_f", "__next_data__", "/_next/"}, Confidence: 90},
	{Name: "React", Category: "js", Body: []string{"data-reactroot", "__react_"}, Confidence: 60},
	{Name: "Vue.js", Category: "js", Body: []string{"data-v-", "__vue__"}, Confidence: 55},
	{Name: "Angular", Category: "js", Body: []string{"ng-version", "ng-app"}, Confidence: 60},
	{Name: "Nuxt", Category: "framework", Body: []string{"__nuxt__", "/_nuxt/"}, Confidence: 80},
	{Name: "Gatsby", Category: "framework", Body: []string{"___gatsby", "/gatsby-"}, Confidence: 70},
	{Name: "jQuery", Category: "js", Body: []string{"jquery.min.js", "jquery-"}, Confidence: 50},

	// ---- CMS / app frameworks ----
	{Name: "WordPress", Category: "cms", Body: []string{"/wp-content/", "/wp-includes/"}, Confidence: 85},
	{Name: "Joomla", Category: "cms", Body: []string{"/media/system/js/", "joomla!"}, Confidence: 75},
	{Name: "Drupal", Category: "cms", Headers: map[string]string{"x-generator": "drupal"}, Body: []string{"drupal.settings", "/sites/default/files"}, Confidence: 80},
	{Name: "Laravel", Category: "framework", Cookies: []string{"laravel_session", "xsrf-token"}, Confidence: 75},
	{Name: "Django", Category: "framework", Cookies: []string{"csrftoken"}, Confidence: 55},
	{Name: "Rails", Category: "framework", Headers: map[string]string{"x-runtime": "*"}, Cookies: []string{"_session_id", "_rails"}, Body: []string{"csrf-token"}, Confidence: 60},
	{Name: "Spring Boot", Category: "framework", Body: []string{"whitelabel error page"}, Confidence: 70},
	{Name: "CodeIgniter", Category: "framework", Cookies: []string{"ci_session"}, Confidence: 70},
	{Name: "Symfony", Category: "framework", Headers: map[string]string{"x-debug-token": "*"}, Confidence: 70},
	{Name: "Flask", Category: "framework", Headers: map[string]string{"server": "werkzeug"}, Confidence: 85},
	{Name: "FastAPI", Category: "framework", Headers: map[string]string{"server": "uvicorn"}, Confidence: 85},
	{Name: "Magento", Category: "cms", Cookies: []string{"frontend", "adminhtml"}, Body: []string{"mage/", "mage-init"}, Confidence: 65},
	{Name: "Jenkins", Category: "app", Headers: map[string]string{"x-jenkins": "*"}, Confidence: 85},
	{Name: "Tomcat", Category: "server", Body: []string{"apache tomcat"}, Confidence: 70},
}

// Detect matches the signature DB against response headers, body and cookies.
func Detect(h http.Header, body []byte, setCookies []string) []model.TechResult {
	lb := strings.ToLower(string(body))
	cb := strings.ToLower(strings.Join(setCookies, " ; "))
	var out []model.TechResult
	seen := map[string]bool{}
	for _, s := range Signatures {
		if ev, ok := s.match(h, lb, cb); ok && !seen[s.Name] {
			seen[s.Name] = true
			out = append(out, model.TechResult{Name: s.Name, Category: s.Category, Evidence: ev, Confidence: s.Confidence})
		}
	}
	return out
}
