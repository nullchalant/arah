// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package wordlists

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullchalant/arah/internal/model"
)

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadFile(t *testing.T) {
	p := writeTemp(t, `# comment
/admin
api/v1/users
admin

https://evil.example/x
../etc/passwd
//proto-relative.example
/with space
/.well-known/security.txt
`)
	got, err := LoadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/admin", "/api/v1/users", "/.well-known/security.txt"}
	if len(got) != len(want) {
		t.Fatalf("LoadFile = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("LoadFile[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestLoadFileMissing(t *testing.T) {
	if _, err := LoadFile(filepath.Join(t.TempDir(), "nope.txt")); err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadLines(t *testing.T) {
	p := writeTemp(t, `# raw URL list (gau-style)
https://target.example/blog?q=1

https://target.example/blog?q=1
https://target.example/search?s=abc
q
search
`)
	got, err := LoadLines(p, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("LoadLines = %v, want 4 deduped entries", got)
	}
	if got[0] != "https://target.example/blog?q=1" || got[3] != "search" {
		t.Errorf("unexpected order/content: %v", got)
	}

	capped, err := LoadLines(p, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(capped) != 2 {
		t.Errorf("cap not enforced: %v", capped)
	}

	if _, err := LoadLines(filepath.Join(t.TempDir(), "missing.txt"), 10); err == nil {
		t.Error("expected error for missing file")
	}
}

func TestForTechFrameworkLists(t *testing.T) {
	got := ForTech([]model.TechResult{{Name: "Spring Boot"}, {Name: "Laravel"}, {Name: "Flask"}})
	joined := strings.Join(got, ",")
	for _, want := range []string{"/actuator/env", "/telescope", "/console"} {
		if !strings.Contains(joined, want) {
			t.Errorf("ForTech missing %q", want)
		}
	}
	seen := map[string]bool{}
	for _, p := range got {
		if seen[p] {
			t.Fatalf("duplicate path %q", p)
		}
		seen[p] = true
	}
}
