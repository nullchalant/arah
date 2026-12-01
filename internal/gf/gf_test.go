// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package gf

import (
	"strings"
	"testing"
)

func TestMatchClassifiesShapes(t *testing.T) {
	cases := []struct {
		url  string
		want string
	}{
		{"https://target.example/search?q=hello", "xss"},
		{"https://target.example/RXSS/GET/15.php?fname=hello", "xss"},
		{"https://target.example/profile?username=bob", "xss"},
		{"https://target.example/login?next=/dashboard", "redirect"},
		{"https://target.example/fetch?url=http://127.0.0.1:22/", "ssrf"},
		{"https://target.example/blog?q=%7B%7B7*7%7D%7D", "ssti"},
		{"https://target.example/item?id=1%27%20or%201=1--", "sqli"},
		{"https://target.example/download?file=../../etc/passwd", "lfi"},
		{"https://target.example/ping?host=127.0.0.1;whoami", "rce"},
		{"https://target.example/admin?debug=true", "debug_logic"},
		{"https://target.example/avatar?image=1", "upload_fields"},
		{"https://target.example/orders?order_id=42", "idor"},
		{"https://target.example/cb?access_token=abc", "interestingparams"},
		{"https://target.example/view.php?page=home", "php_source"},
		{"https://target.example/graphql?query=%7Bme%7Bid%7D%7D", "graphql"},
	}
	for _, tc := range cases {
		if got := Match(tc.url); !contains(got, tc.want) {
			t.Errorf("Match(%q) = %v, want %q", tc.url, got, tc.want)
		}
	}
}

func TestMatchIgnoresPlainURL(t *testing.T) {
	if got := Match("https://target.example/static/site.css"); len(got) != 0 {
		t.Errorf("plain asset should match nothing, got %v", got)
	}
}

func TestMatchAnyFilters(t *testing.T) {
	u := "https://target.example/search?q=hello&next=/home"
	if got := MatchAny(u, []string{"redirect"}); len(got) != 1 || got[0] != "redirect" {
		t.Errorf("MatchAny redirect = %v", got)
	}
	if got := MatchAny(u, nil); len(got) < 2 {
		t.Errorf("empty want should tag everything, got %v", got)
	}
	if got := MatchAny("https://target.example/search?q=x", []string{"redirect"}); len(got) != 0 {
		t.Errorf("filter must drop non-matching URLs, got %v", got)
	}
}

func TestParseNames(t *testing.T) {
	got := ParseNames(" XSS, redirect;ssrf  xss ")
	want := []string{"xss", "redirect", "ssrf"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("ParseNames = %v, want %v", got, want)
	}
}

func TestAllPatternsCompile(t *testing.T) {
	for _, r := range rules {
		if len(r.res) != len(r.Patterns) {
			t.Errorf("rule %s: %d/%d patterns compiled", r.Name, len(r.res), len(r.Patterns))
		}
	}
	if !Known("xss") || Known("nope") {
		t.Errorf("Known() misbehaves")
	}
}

func contains(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
