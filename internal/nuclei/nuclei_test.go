// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package nuclei

import (
	"strings"
	"testing"

	"github.com/nullchalant/arah/internal/model"
)

const statsLine = `{"duration":"0:00:02","errors":"0","hosts":"1","matched":"0","percent":"0","requests":"18","rps":"7","startedAt":"2026-11-30T07:45:34+08:00","templates":"2436","total":"3344"}`

const findingLine = `{"template-id":"exposed-env","matcher-name":"env","matched-at":"http://x/.env","host":"http://x","info":{"name":"Exposed .env","severity":"high","description":"d","tags":["exposure"]}}`

func TestBuildArgsForwardsHeaders(t *testing.T) {
	o := Options{
		UA: "Mozilla/5.0 test",
		Headers: map[string]string{
			"X-Bug-Bounty": "hunter",
			"User-Agent":   "duplicate-must-be-skipped",
			"X-Bad":        "a\nInjected: yes",
		},
	}
	joined := strings.Join(buildArgs("https://t.example", nil, o), " ")
	if !strings.Contains(joined, "-H X-Bug-Bounty: hunter") {
		t.Errorf("bug-bounty header not forwarded to nuclei: %s", joined)
	}
	if strings.Count(joined, "User-Agent:") != 1 {
		t.Errorf("User-Agent header duplicated: %s", joined)
	}
	if strings.Contains(joined, "X-Bad") || strings.Contains(joined, "Injected") {
		t.Errorf("newline-bearing header was forwarded: %s", joined)
	}

	// With no explicit UA, a UA supplied via -header must still reach nuclei.
	o2 := Options{Headers: map[string]string{"User-Agent": "bb-UA"}}
	joined2 := strings.Join(buildArgs("https://t.example", nil, o2), " ")
	if !strings.Contains(joined2, "-H User-Agent: bb-UA") {
		t.Errorf("header UA not forwarded when -ua is unset: %s", joined2)
	}
}

// nuclei emits stats JSON on stdout alongside -jsonl findings; it must never
// become a finding entry.
func TestParseStatsIsNotAFinding(t *testing.T) {
	if _, ok := parseFinding(statsLine, "http://x"); ok {
		t.Fatal("stats line was parsed as a finding")
	}
	cur, total, matched, ok := parseStats(statsLine)
	if !ok || cur != 18 || total != 3344 || matched != "0" {
		t.Fatalf("parseStats = %d, %d, %q, %v", cur, total, matched, ok)
	}
}

func TestParseFinding(t *testing.T) {
	f, ok := parseFinding(findingLine, "http://x")
	if !ok {
		t.Fatal("finding line was not parsed")
	}
	if f.ID != "nuclei-exposed-env" || f.Severity != model.SevHigh || f.URL != "http://x/.env" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if _, _, _, ok := parseStats(findingLine); ok {
		t.Fatal("finding line was parsed as stats")
	}
}

func TestParseMalformed(t *testing.T) {
	if _, ok := parseFinding("{not json", "http://x"); ok {
		t.Fatal("malformed line was parsed")
	}
	if _, _, _, ok := parseStats(`{"requests":"3"}`); ok {
		t.Fatal("stats without a total was accepted")
	}
}
