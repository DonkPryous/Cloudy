package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"
)

// forbidPatterns reports which of the patterns (ASCII, case-insensitive; the
// UTF-16LE spelling is searched too) occur in the file. It reads the bytes only.
func forbidPatterns(path string, patterns []string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lower := bytes.ToLower(b)
	var hits []string
	for _, p := range patterns {
		p = strings.ToLower(p)
		u16 := make([]byte, 0, 2*len(p))
		for i := 0; i < len(p); i++ {
			u16 = append(u16, p[i], 0)
		}
		if bytes.Contains(lower, []byte(p)) || bytes.Contains(lower, u16) {
			hits = append(hits, p)
		}
	}
	return hits, nil
}

// cmdForbid fails when a shipped binary embeds an asset it must not carry
// (for example the WinDivert driver in non-Windows engine builds).
func cmdForbid(args []string) error {
	var pats, files []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-pattern" && i+1 < len(args) {
			pats = append(pats, args[i+1])
			i++
			continue
		}
		if args[i] == "-repo" && i+1 < len(args) { // appended by the PowerShell wrapper
			i++
			continue
		}
		files = append(files, args[i])
	}
	if len(pats) == 0 || len(files) == 0 {
		return fmt.Errorf("usage: supplychain forbid -pattern TEXT [-pattern TEXT] file...")
	}
	bad := false
	for _, f := range files {
		hits, err := forbidPatterns(f, pats)
		if err != nil {
			return err
		}
		if len(hits) > 0 {
			fmt.Printf("FAIL   %s embeds forbidden content: %s\n", f, strings.Join(hits, ", "))
			bad = true
		} else {
			fmt.Printf("ok     %s: none of %s\n", f, strings.Join(pats, ", "))
		}
	}
	if bad {
		return errGateFailed
	}
	return nil
}
