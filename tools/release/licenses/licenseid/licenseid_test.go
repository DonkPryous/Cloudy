package licenseid

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetect(t *testing.T) {
	cases := map[string]string{
		"MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software": "MIT",
		"Apache License\nVersion 2.0, January 2004": "Apache-2.0",
		"Redistributions of source code must retain the above copyright notice\nRedistributions in binary form must reproduce\nNeither the name of Google": "BSD-3-Clause",
		"Redistributions of source code must retain the above copyright notice\nRedistributions in binary form must reproduce the above":                   "BSD-2-Clause",
		"Mozilla Public License, version 2.0": "MPL-2.0",
		"Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee":                                                                                                                                            "ISC",
		"This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.": "GPL-3.0-or-later",
		"... In addition, no derivative work may use the name or imply association with this application without prior consent.":                                                                                                                          "GPL-3.0-or-later WITH SagerNet-naming-condition",
		"unrelated text": Unknown,
	}
	for text, want := range cases {
		if got := Detect(text); got != want {
			t.Errorf("Detect(%.40q) = %q, want %q", text, got, want)
		}
	}
}

func TestEscapePath(t *testing.T) {
	if got := EscapePath("github.com/BurntSushi/toml"); got != "github.com/!burnt!sushi/toml" {
		t.Fatal(got)
	}
}

func TestFindAndCombine(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "LICENSE"), []byte("Permission is hereby granted, free of charge, to any person obtaining a copy"), 0o644)
	os.WriteFile(filepath.Join(d, "NOTICE"), []byte("notice"), 0o644)
	os.WriteFile(filepath.Join(d, "main.go"), []byte("package x"), 0o644)
	files, err := Find(d)
	if err != nil || len(files) != 2 {
		t.Fatalf("%v %v", files, err)
	}
	if got := Combine(files); got != "MIT" {
		t.Fatal(got)
	}
	if Combine(nil) != Unknown {
		t.Fatal("empty must be unknown")
	}
}
