// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package gf implements GF-style URL/parameter pattern matching. It is the
// classification half of the "gf + nuclei" workflow: given a URL, report which
// bug classes its path and query shape suggest, so the reflection pass can
// prioritise (or restrict itself to) the parameters worth probing.
//
// The pattern set is a curated, RE2-compatible subset of the community
// tomnomnom/gf and 1ndianl33t/Gf-Patterns collections, tuned for ARAH's
// GET-only, single-host surface rather than raw response grep. Patterns match
// the full URL string (path + query) and are case-insensitive.
package gf

import (
	"regexp"
	"sort"
	"strings"
)

// Rule is one named pattern group.
type Rule struct {
	Name     string   `json:"name"`
	Desc     string   `json:"desc"`
	Patterns []string `json:"patterns"`
}

type compiledRule struct {
	Rule
	res []*regexp.Regexp
}

// defs is the embedded pattern set. Keep patterns RE2-safe (no lookarounds or
// backreferences) so they compile without a third-party regex engine.
var defs = []Rule{
	{
		Name: "xss",
		Desc: "reflection-prone parameter names and XSS-shaped values",
		Patterns: []string{
			// Prefixed/suffixed names count too: fname, username, search_term, …
			`(?i)[?&](?:q|s|[a-z0-9_]*(?:name|email|comment|message|msg|content|body|title|subject|search|query|keyword|keywords|term|text|page|view|cat|category|tag|lang|locale|callback|redirect|next|return|url))=`,
			`(?i)=[^&\s]*(?:%3c|<)[^&\s]*(?:%3e|>)`,
			`(?i)=[^&\s]*(?:%22|%27|"|')[^&\s]*(?:on[a-z]{3,}|javascript:)`,
			`(?i)(?:onerror|onload|ontoggle|onfocus|onmouseover|onanimationstart)\s*=`,
			`(?i)=[^&\s]*</?(?:script|img|svg|iframe|body|details|input)`,
		},
	},
	{
		Name: "redirect",
		Desc: "open-redirect shaped parameter names and absolute/relative URL values",
		Patterns: []string{
			`(?i)[?&](?:redirect|redirect_uri|redirect_url|redirecturl|url|link|goto|return|returnurl|return_url|returnto|return_to|returnpath|next|continue|destination|dest|target|redir|forward|out|callback|callback_url|back|backurl|ref|referrer|image_url|img_url)=`,
			`(?i)=[^&\s]*(?:https?:|%2f%2f|//)[^&\s]*`,
		},
	},
	{
		Name: "ssrf",
		Desc: "URL/host/address parameters and loopback or metadata values",
		Patterns: []string{
			`(?i)[?&](?:url|uri|link|src|source|dest|destination|target|host|hostname|ip|domain|port|proxy|path|feed|webhook|callback|image|img|load|fetch|request|api|endpoint|service|site|server|window|reference|continue)=`,
			`(?i)=[^&\s]*(?:127\.0\.0\.1|localhost|169\.254\.169\.254|\[::1\]|0\.0\.0\.0|metadata\.google|169\.254)`,
		},
	},
	{
		Name: "ssti",
		Desc: "template-injection shaped parameters and expression delimiters",
		Patterns: []string{
			`(?i)[?&](?:name|q|search|template|page|view|content|message|msg|comment|title|subject|email|username|lang|locale|cmd|id|data|input|value|text|body)=`,
			`(?i)=[^&\s]*(?:\{\{|\$\{|\{%)`,
			`(?i)=[^&\s]*(?:%7b%7b|%24%7b)`,
		},
	},
	{
		Name: "sqli",
		Desc: "SQL-prone identifiers and injection-shaped values",
		Patterns: []string{
			`(?i)[?&](?:id|select|where|order|sort|group|union|query|q|search|filter|cat|category|product|item|user|account|report|column|table|row|limit|offset|num|pid|uid)=`,
			`(?i)=[^&\s]*(?:'|%27|"|%22|--|%2d%2d|\bor\b|\bunion\b|\bselect\b|\bsleep\s*\(|\bbenchmark\s*\()`,
		},
	},
	{
		Name: "lfi",
		Desc: "file/path parameters and traversal or wrapper values",
		Patterns: []string{
			`(?i)[?&](?:file|filename|path|filepath|page|template|include|require|doc|document|folder|dir|directory|root|load|read|download|view|content|src|source|url|lang|locale|conf|config|pg|data|module)=`,
			`(?i)=[^&\s]*(?:\.\./|%2e%2e|/etc/|/proc/|c:\\|file://|php://|expect://|data://)`,
		},
	},
	{
		Name: "rce",
		Desc: "command-execution shaped parameters and shell metacharacters",
		Patterns: []string{
			`(?i)[?&](?:cmd|exec|execute|command|run|shell|system|ping|query|q|code|eval|call|load|func|function|method|action|do|process|payload|module|plugin|debug)=`,
			`(?i)=[^&\s]*(?:;\s*|\$\(|\|\||%7c%7c|\bwhoami\b|\buname\b|\bcurl\b|\bwget\b)`,
		},
	},
	{
		Name: "debug_logic",
		Desc: "debug/admin toggles and boolean flags",
		Patterns: []string{
			`(?i)[?&](?:debug|test|testing|admin|dev|preview|stage|staging|internal|verbose|trace|log|source|show|display|dump|print|echo|true|false)=`,
			`(?i)=(?:true|false|yes|no|on|off|debug|test|admin)(?:&|$)`,
		},
	},
	{
		Name: "upload_fields",
		Desc: "upload-related field names and executable file extensions",
		Patterns: []string{
			`(?i)[?&](?:file|upload|attachment|attach|image|img|photo|avatar|document|doc|media|asset|blob|content|data|filename|file_name|filetype|type|ext|name)=`,
			`(?i)\.(?:php|phtml|aspx?|jsp|cgi|pl|py|rb)(?:\?|&|$)`,
		},
	},
	{
		Name: "idor",
		Desc: "object-reference identifiers and tenant-scoped keys",
		Patterns: []string{
			`(?i)[?&](?:id|uid|user_id|userid|account|account_id|acct|order|order_id|invoice|invoice_id|cart|item|item_id|product|product_id|profile|profile_id|member|member_id|customer|customer_id|tenant|tenant_id|file|file_id|doc|doc_id|pid|sid|rid|uuid|guid)=`,
		},
	},
	{
		Name: "interestingparams",
		Desc: "credential, token, and secret-shaped parameter names",
		Patterns: []string{
			`(?i)[?&](?:token|api_key|apikey|key|secret|password|passwd|pwd|auth|authorization|session|sessionid|jwt|access_token|refresh_token|client_id|client_secret|signature|sig|hash|cookie|csrf|xsrf|nonce)=`,
		},
	},
	{
		Name: "php_source",
		Desc: "PHP endpoints and source-disclosure shaped parameters",
		Patterns: []string{
			`(?i)\.(?:php|phtml|php3|php4|php5|phps)(?:\?|&|$|/)`,
			`(?i)[?&](?:source|src|file|path|page|view|template|include|doc|show|display|download|read|load|content|cat)=`,
		},
	},
	{
		Name: "graphql",
		Desc: "GraphQL endpoints and operation parameters",
		Patterns: []string{
			`(?i)(?:/graphql|/gql)(?:\?|&|$|/)`,
			`(?i)[?&](?:query|mutation|operationName|variables)=`,
		},
	},
}

var rules = compile(defs)

func compile(in []Rule) []compiledRule {
	out := make([]compiledRule, 0, len(in))
	for _, r := range in {
		cr := compiledRule{Rule: r}
		for _, p := range r.Patterns {
			if re, err := regexp.Compile(p); err == nil {
				cr.res = append(cr.res, re)
			}
		}
		out = append(out, cr)
	}
	return out
}

// Match returns the sorted names of every rule whose pattern matches raw.
func Match(raw string) []string {
	if raw == "" {
		return nil
	}
	var names []string
	for _, r := range rules {
		for _, re := range r.res {
			if re.MatchString(raw) {
				names = append(names, r.Name)
				break
			}
		}
	}
	sort.Strings(names)
	return names
}

// MatchAny returns the subset of want that matches raw. When want is empty it
// is equivalent to Match (tag, do not filter).
func MatchAny(raw string, want []string) []string {
	got := Match(raw)
	if len(want) == 0 {
		return got
	}
	wantSet := map[string]bool{}
	for _, w := range want {
		wantSet[strings.ToLower(w)] = true
	}
	var out []string
	for _, g := range got {
		if wantSet[g] {
			out = append(out, g)
		}
	}
	return out
}

// Names returns every available rule name, sorted.
func Names() []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Name)
	}
	sort.Strings(out)
	return out
}

// Describe returns the human-readable catalogue for -gf list.
func Describe() []Rule {
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Rule)
	}
	return out
}

// ParseNames splits a comma/space/semicolon separated list into lowercase rule
// names, de-duplicated and order-preserving.
func ParseNames(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	}) {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}

// Known reports whether name is a defined rule.
func Known(name string) bool {
	for _, r := range rules {
		if r.Name == strings.ToLower(name) {
			return true
		}
	}
	return false
}
