// Copyright (c) 2026 nullchalant - ARAH (https://github.com/nullchalant/arah)
// SPDX-License-Identifier: MIT

package httpx

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadUAFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "uas.txt")
	content := "# comment\n\nMozilla/5.0 (X11; Linux x86_64) Test/1.0\ncurl/8.5.0\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadUAFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "Mozilla/5.0 (X11; Linux x86_64) Test/1.0" || got[1] != "curl/8.5.0" {
		t.Fatalf("LoadUAFile = %v", got)
	}
	if v := RandomFrom(got); v == "" {
		t.Fatal("RandomFrom returned empty for non-empty list")
	}
	if v := RandomFrom(nil); v != "" {
		t.Fatalf("RandomFrom(nil) = %q, want empty", v)
	}
}
