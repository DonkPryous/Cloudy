package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestForbidPatterns(t *testing.T) {
	dir := t.TempDir()
	clean := filepath.Join(dir, "clean")
	ascii := filepath.Join(dir, "ascii")
	wide := filepath.Join(dir, "wide")
	os.WriteFile(clean, []byte("ELF engine without drivers"), 0o644)
	os.WriteFile(ascii, []byte("xxWinDivert64.sysxx"), 0o644)
	os.WriteFile(wide, []byte("W\x00i\x00n\x00D\x00i\x00v\x00e\x00r\x00t\x00"), 0o644)
	for f, want := range map[string]bool{clean: false, ascii: true, wide: true} {
		h, err := forbidPatterns(f, []string{"windivert"})
		if err != nil || (len(h) > 0) != want {
			t.Errorf("%s: hits=%v err=%v want=%v", filepath.Base(f), h, err, want)
		}
	}
	if err := cmdForbid([]string{"-pattern", "WinDivert", ascii}); err != errGateFailed {
		t.Fatalf("hit must fail the gate: %v", err)
	}
	if err := cmdForbid([]string{"-pattern", "WinDivert", clean}); err != nil {
		t.Fatal(err)
	}
}
