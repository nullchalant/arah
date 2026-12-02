// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package journal

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAddDedupeAndCount(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "journal.json"), 100)
	if !s.Add("tech-unmatched", "Server: Foo/1.0", "root headers", "fingerprint", "t.example") {
		t.Fatal("first add should be new")
	}
	if s.Add("tech-unmatched", "Server: Foo/1.0", "root headers", "fingerprint", "t.example") {
		t.Fatal("duplicate should not be new")
	}
	if len(s.Entries) != 1 || s.Entries[0].Count != 2 || s.New != 1 {
		t.Fatalf("dedupe/count wrong: %+v new=%d", s.Entries, s.New)
	}
	if s.Entries[0].Suggestion == "" {
		t.Fatal("suggestion missing")
	}
}

func TestSaveLoadMarkdown(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "journal.json")
	s := New(path, 100)
	s.Add("unclassified-finding", "foo | Bar finding", "https://t/x", "report", "t.example")
	s.Add("interesting-header", "x-debug-token", "", "recon", "t.example")
	md, err := s.Save()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(md)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# ARAH journal", "unclassified-finding", "interesting-header", "suggestion"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("markdown missing %q", want)
		}
	}

	loaded, err := Load(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Entries) != 2 || loaded.index["interesting-header|x-debug-token"] == nil {
		t.Fatalf("load failed: %+v", loaded.Entries)
	}
}

func TestMaxOverflow(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "j.json"), 10)
	for i := 0; i < 15; i++ {
		s.Add("tech-unmatched", strings.Repeat("x", i+1), "", "", "")
	}
	if len(s.Entries) != 10 || s.Overflow != 5 {
		t.Fatalf("cap wrong: entries=%d overflow=%d", len(s.Entries), s.Overflow)
	}
}

func TestEmptyMarkdown(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "j.json"), 10)
	if !strings.Contains(s.Markdown(), "No unfamiliar observations") {
		t.Fatal("empty journal markdown")
	}
}
