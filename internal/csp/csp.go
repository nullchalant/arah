// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

// Package csp analyses Content-Security-Policy headers for weaknesses that make
// the policy bypassable when an HTML-injection/XSS exists. It is passive: no
// request is made here.
package csp

import "strings"

// Issue is one weakness in a policy.
type Issue struct {
	Directive string `json:"directive"`
	Problem   string `json:"problem"`
	Bypass    string `json:"bypass,omitempty"`
}

// Analysis is the result for one header value (possibly several policies).
type Analysis struct {
	Present    bool    `json:"present"`
	Policy     string  `json:"policy,omitempty"`
	Issues     []Issue `json:"issues,omitempty"`
	Strong     bool    `json:"strong"`      // script policy blocks inline/eval/wildcards
	ScriptWeak bool    `json:"script_weak"` // the script policy itself is bypassable
}

// Analyze inspects a Content-Security-Policy header value. Multiple policies
// (comma-separated) are each parsed; a policy mitigates XSS if at least one of
// them is strong (browsers enforce the intersection).
func Analyze(header string) Analysis {
	a := Analysis{Policy: strings.TrimSpace(header)}
	if a.Policy == "" {
		return a
	}
	a.Present = true
	seen := map[string]bool{}
	parsedAny := false
	for _, policy := range strings.Split(a.Policy, ",") {
		p := parse(policy)
		if len(p.directives) == 0 {
			continue
		}
		parsedAny = true
		if p.strong() {
			a.Strong = true
		}
		for _, issue := range p.issues() {
			key := issue.Directive + "|" + issue.Problem
			if seen[key] {
				continue
			}
			seen[key] = true
			a.Issues = append(a.Issues, issue)
		}
	}
	// Multiple policies intersect: one strong policy mitigates even if another
	// is weak. ScriptWeak reflects the effective result.
	a.ScriptWeak = parsedAny && !a.Strong
	return a
}

// Mitigates reports whether the header contains at least one policy strong
// enough to block inline/eval/wildcard-style execution.
func Mitigates(header string) bool { return Analyze(header).Strong }

type parsed struct {
	directives map[string][]string
	order      []string
}

func parse(policy string) parsed {
	p := parsed{directives: map[string][]string{}}
	for _, part := range strings.Split(policy, ";") {
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if _, ok := p.directives[name]; !ok {
			p.order = append(p.order, name)
		}
		p.directives[name] = append(p.directives[name], fields[1:]...)
	}
	return p
}

// script returns the effective script policy: script-src, else default-src.
func (p parsed) script() (string, []string) {
	if toks, ok := p.directives["script-src-elem"]; ok && len(toks) > 0 {
		return "script-src-elem", toks
	}
	if toks, ok := p.directives["script-src"]; ok && len(toks) > 0 {
		return "script-src", toks
	}
	if toks, ok := p.directives["default-src"]; ok && len(toks) > 0 {
		return "default-src", toks
	}
	return "", nil
}

// scriptWeak reports whether the effective script policy allows an injected
// inline payload (unsafe-inline), string evaluation (unsafe-eval), or a broad
// source (wildcard / bare scheme / data: / blob:). A host allowlist such as
// 'self' is treated as a mitigating policy (medium, not high).
func (p parsed) scriptWeak() bool {
	name, toks := p.script()
	if name == "" || len(toks) == 0 {
		return true
	}
	strict := false
	for _, t := range toks {
		if strings.EqualFold(t, "'strict-dynamic'") {
			strict = true
		}
	}
	return hasWeakScriptToken(toks, strict)
}

func (p parsed) strong() bool { return !p.scriptWeak() }

func hasWeakScriptToken(toks []string, strict bool) bool {
	for _, t := range toks {
		lt := strings.ToLower(t)
		switch lt {
		case "'unsafe-eval'":
			return true
		case "'unsafe-inline'":
			// Ignored by browsers when a nonce/hash or strict-dynamic is present.
			if !strict && !hasNonceOrHash(toks) {
				return true
			}
		case "*", "http:", "https:", "data:", "blob:":
			// Host allowlists and schemes are ignored under strict-dynamic.
			if !strict {
				return true
			}
		}
	}
	return false
}

func hasNonceOrHash(toks []string) bool {
	for _, t := range toks {
		lt := strings.ToLower(t)
		if strings.HasPrefix(lt, "'nonce-") || strings.HasPrefix(lt, "'sha256-") ||
			strings.HasPrefix(lt, "'sha384-") || strings.HasPrefix(lt, "'sha512-") {
			return true
		}
	}
	return false
}

func (p parsed) issues() []Issue {
	var out []Issue
	name, toks := p.script()
	if name == "" {
		out = append(out, Issue{
			Directive: "script-src",
			Problem:   "no script-src/default-src directive (scripts unrestricted)",
			Bypass:    "inline and remote script",
		})
	} else {
		strict := false
		for _, t := range toks {
			if strings.EqualFold(t, "'strict-dynamic'") {
				strict = true
			}
		}
		nonce := hasNonceOrHash(toks)
		for _, t := range toks {
			lt := strings.ToLower(t)
			switch lt {
			case "'unsafe-inline'":
				if !nonce && !strict {
					out = append(out, Issue{
						Directive: name,
						Problem:   "'unsafe-inline' allows inline scripts",
						Bypass:    "<script>, event handlers, javascript: URLs",
					})
				}
			case "'unsafe-eval'":
				out = append(out, Issue{
					Directive: name,
					Problem:   "'unsafe-eval' allows string-to-code evaluation",
					Bypass:    "eval(), new Function(), timer strings",
				})
			case "*":
				if !strict {
					out = append(out, Issue{Directive: name, Problem: "wildcard script source", Bypass: "any host"})
				}
			case "http:", "https:":
				if !strict {
					out = append(out, Issue{Directive: name, Problem: "broad scheme source " + lt, Bypass: "any " + lt + " host"})
				}
			case "data:", "blob:":
				if !strict {
					out = append(out, Issue{Directive: name, Problem: lt + " script source allowed", Bypass: "inline data/blob URL"})
				}
			}
		}
	}
	if obj, ok := p.directives["object-src"]; !ok || !lenIsNone(obj) {
		out = append(out, Issue{
			Directive: "object-src",
			Problem:   "object-src is not 'none'",
			Bypass:    "legacy plugin content (defense-in-depth)",
		})
	}
	if !hasBaseURI(p.directives) {
		out = append(out, Issue{
			Directive: "base-uri",
			Problem:   "base-uri not restricted",
			Bypass:    "injected <base> can redirect relative script URLs",
		})
	}
	return out
}

func lenIsNone(toks []string) bool {
	for _, t := range toks {
		if strings.EqualFold(strings.TrimSpace(t), "'none'") {
			return true
		}
	}
	return false
}

func hasBaseURI(d map[string][]string) bool {
	toks, ok := d["base-uri"]
	return ok && len(toks) > 0
}
