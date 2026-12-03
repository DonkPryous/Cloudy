// Package licenseid is a best-effort license identifier for module source
// trees. It matches distinctive phrases in LICENSE/COPYING/NOTICE files. It is
// an inventory aid, not legal advice: anything it cannot match is reported as
// "unknown" and must be reviewed by a person.
package licenseid

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Unknown is reported when no license file exists or nothing matched.
const Unknown = "unknown"

var fileName = regexp.MustCompile(`(?i)^(licen[sc]e|copying|unlicense|notice|copyright)([._-].*)?$`)

// EscapePath implements the module cache's case-encoding of module paths.
func EscapePath(p string) string {
	var b strings.Builder
	for _, r := range p {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// File is a license-like file found in a module root.
type File struct {
	Name string
	Text string
	ID   string
}

// Find returns license-like regular files directly under dir, sorted by name.
// NOTICE files are returned too but identified as "NOTICE" (they carry
// attributions, not a license grant).
func Find(dir string) ([]File, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []File
	for _, e := range entries {
		if !e.Type().IsRegular() || !fileName.MatchString(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || len(b) > 1<<20 {
			continue
		}
		f := File{Name: e.Name(), Text: string(b)}
		if strings.HasPrefix(strings.ToLower(e.Name()), "notice") {
			f.ID = "NOTICE"
		} else {
			f.ID = Detect(f.Text)
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Combine collapses per-file identifiers into one expression. Distinct
// identifiers are joined with " AND " (the conservative reading: a module with
// several license files must be treated as subject to all of them).
func Combine(files []File) string {
	seen := map[string]bool{}
	var ids []string
	for _, f := range files {
		if f.ID == "NOTICE" || seen[f.ID] {
			continue
		}
		seen[f.ID] = true
		ids = append(ids, f.ID)
	}
	if len(ids) == 0 {
		return Unknown
	}
	sort.Strings(ids)
	return strings.Join(ids, " AND ")
}

func norm(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

// Detect identifies one license text.
func Detect(text string) string {
	t := norm(text)
	has := func(s string) bool { return strings.Contains(t, norm(s)) }
	switch {
	case has("no derivative work may use the name or imply association with this application"):
		// SagerNet family: GPL-3.0-or-later plus a naming condition.
		return "GPL-3.0-or-later WITH SagerNet-naming-condition"
	case has("gnu affero general public license"):
		return "AGPL-3.0"
	case has("gnu lesser general public license") && has("version 3"):
		return "LGPL-3.0"
	case has("gnu lesser general public license") && has("version 2.1"):
		return "LGPL-2.1"
	case has("redistribute it and/or modify it under the terms of the gnu general public license") && has("either version 3 of the license"):
		// Short-form GPL-3.0-or-later notice (SagerNet family and similar).
		return "GPL-3.0-or-later"
	case has("gnu general public license") && has("version 3, 29 june 2007"):
		return "GPL-3.0"
	case has("gnu general public license") && has("version 2, june 1991"):
		return "GPL-2.0"
	case has("apache license") && has("version 2.0"):
		return "Apache-2.0"
	case has("mozilla public license") && (has("version 2.0") || has("v. 2.0")):
		return "MPL-2.0"
	case has("this is free and unencumbered software released into the public domain"):
		return "Unlicense"
	case has("cc0 1.0 universal"):
		return "CC0-1.0"
	case has("permission to use, copy, modify, and/or distribute this software for any purpose with or without fee"):
		return "ISC"
	case has("permission to use, copy, modify, and distribute this software for any purpose with or without fee"):
		return "ISC"
	case has("permission is hereby granted, free of charge, to any person obtaining a copy"):
		return "MIT"
	case has("redistributions of source code must retain the above copyright notice") &&
		has("redistributions in binary form must reproduce"):
		if has("neither the name") || has("may be used to endorse or promote products") {
			return "BSD-3-Clause"
		}
		return "BSD-2-Clause"
	case has("zero-clause bsd") || has("0bsd"):
		return "0BSD"
	case has("eclipse public license"):
		return "EPL"
	}
	return Unknown
}
