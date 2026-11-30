// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package waf fingerprints web application firewalls and detects block or
// challenge pages, so callers can back off and flag results that may be
// masked. It never generates bypass traffic — detection only.
package waf

import (
	"net/http"
	"strings"
)

// Signal is the outcome of inspecting one response.
type Signal struct {
	Vendor    string // best-effort vendor, "" if unknown
	Blocked   bool   // explicit block page
	Challenge bool   // JS/CAPTCHA challenge page
	Status    int
	Evidence  string // which header/cookie/marker matched
}

// Masked reports whether the response was refused or challenged.
func (s Signal) Masked() bool { return s.Blocked || s.Challenge }

type vendor struct {
	name    string
	headers map[string]string
	cookies []string
}

// vendors are matched by headers/cookies only (cheap, reliable).
var vendors = []vendor{
	{"Cloudflare", map[string]string{"cf-ray": "*", "cf-mitigated": "*"}, []string{"__cf_bm", "cf_clearance"}},
	{"Akamai", map[string]string{"x-akamai-transformed": "*", "server": "akamaighost"}, nil},
	{"Imperva (Incapsula)", map[string]string{"x-cdn": "incapsula", "x-iinfo": "*"}, []string{"incap_ses", "visid_incap"}},
	{"AWS WAF", map[string]string{"x-amzn-waf-action": "*"}, []string{"awsalb", "awsalbcors"}},
	{"Azure Front Door", map[string]string{"x-azure-ref": "*"}, nil},
	{"Sucuri", map[string]string{"x-sucuri-id": "*"}, []string{"sucuri_cloudproxy"}},
	{"DataDome", map[string]string{"x-datadome": "*", "x-dd-b": "*"}, []string{"datadome"}},
	{"F5 BIG-IP", nil, []string{"bigipserver"}},
	{"Barracuda", nil, []string{"barra_counter_session"}},
	{"FortiWeb", nil, []string{"fortiweb"}},
	{"Fastly", map[string]string{"x-served-by": "*"}, nil},
}

// Body markers. Kept deliberately specific to avoid flagging ordinary pages.
var (
	challengeMarkers = []string{
		"cf-chl",
		"/cdn-cgi/challenge-platform/",
		"just a moment...",
		"checking your browser",
		"captcha-delivery.com",
		"challenge-validation",
	}
	blockMarkers = []string{
		"attention required! | cloudflare",
		"cf-error-details",
		"the requested url was rejected",  // F5
		"request unsuccessful. incapsula", // Imperva
		"sucuri website firewall - access denied",
		"request blocked",         // AWS WAF default
		"pardon our interruption", // Imperva/Distil
		"mod_security",            // ModSecurity error page
		"not acceptable!",         // Apache ModSecurity 406
		"you have been blocked",   // generic WAF
	}
)

// Detect inspects a response for WAF presence and block/challenge pages.
func Detect(status int, h http.Header, body []byte) Signal {
	sig := Signal{Status: status}
	if h == nil {
		h = http.Header{}
	}
	cb := strings.ToLower(strings.Join(h.Values("Set-Cookie"), " ; "))

	for _, v := range vendors {
		if ev := matchVendor(v, h, cb); ev != "" {
			sig.Vendor = v.name
			sig.Evidence = ev
			break
		}
	}

	// Only look at the first 256 KiB of the body.
	if len(body) > 256<<10 {
		body = body[:256<<10]
	}
	lb := strings.ToLower(string(body))
	for _, m := range challengeMarkers {
		if strings.Contains(lb, m) {
			sig.Challenge = true
			sig.Evidence = appendEvidence(sig.Evidence, "body contains "+m)
			return sig
		}
	}
	for _, m := range blockMarkers {
		if strings.Contains(lb, m) {
			sig.Blocked = true
			sig.Evidence = appendEvidence(sig.Evidence, "body contains "+m)
			return sig
		}
	}
	return sig
}

func matchVendor(v vendor, h http.Header, lowerCookies string) string {
	for k, want := range v.headers {
		got := strings.ToLower(h.Get(k))
		if got == "" {
			continue
		}
		if want == "*" || strings.Contains(got, want) {
			return "header " + k
		}
	}
	for _, c := range v.cookies {
		if c != "" && strings.Contains(lowerCookies, strings.ToLower(c)) {
			return "cookie " + c
		}
	}
	return ""
}

func appendEvidence(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + "; " + add
}
