// Package runtime defines the private on-device installation layout.
package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// ResolveRelease never accepts a symlink or a path supplied by an untrusted
// pointer file. Release identifiers are one directory component only.
func ResolveRelease(root, pointer string) (string, error) {
	if pointer != "CURRENT" && pointer != "PREVIOUS" {
		return "", errors.New("invalid pointer")
	}
	b, err := os.ReadFile(filepath.Join(root, pointer))
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(b))
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\:\x00") {
		return "", errors.New("invalid release identifier")
	}
	p := filepath.Join(root, "releases", id)
	st, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("release is not a real directory")
	}
	return p, nil
}
