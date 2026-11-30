// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package ui

import (
	"regexp"
	"testing"
	"unicode/utf8"
)

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func TestClip(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"short", 10, "short"},
		{"exactly10!", 10, "exactly10!"},
		{"truncate me", 5, "trun…"},
		{"abc", 1, "…"},
		{"abc", 0, ""},
	}
	for _, c := range cases {
		if got := clip(c.in, c.max); got != c.want {
			t.Errorf("clip(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}

func TestRenderTruncatesANSI(t *testing.T) {
	u := &UI{enabled: true, color: true}
	segs := []seg{
		{text: "abcdef", color: colorCyan, style: "1"},
		{text: "ghij", color: 0},
	}
	got := ansiRe.ReplaceAllString(u.render(segs, 5), "")
	if n := utf8.RuneCountInString(got); n > 5 {
		t.Fatalf("rendered %d runes, want <= 5 (%q)", n, got)
	}
	if got == "" {
		t.Fatal("render returned empty string")
	}
}

func TestRenderPlainHasNoANSI(t *testing.T) {
	u := &UI{enabled: true, color: false}
	got := u.render([]seg{{text: "plain", color: colorCyan, style: "1"}}, 100)
	if got != "plain" {
		t.Fatalf("plain render = %q", got)
	}
	if m := ansiRe.MatchString(got); m {
		t.Fatal("plain render contains ANSI escapes")
	}
}

func TestGradColorRange(t *testing.T) {
	for _, v := range []float64{-1, 0, 0.25, 0.5, 0.75, 1, 2} {
		c := gradColor(v)
		if c < 16 || c > 231 {
			t.Fatalf("gradColor(%v) = %d outside xterm cube range", v, c)
		}
	}
}

func TestPlainBarWidth(t *testing.T) {
	for _, p := range []int{-5, 0, 50, 100, 150} {
		bar := plainBar(p)
		if n := utf8.RuneCountInString(bar); n != 22 {
			t.Fatalf("plainBar(%d) width = %d, want 22", p, n)
		}
	}
}
