//go:build !linux && !android

package supervisor

import (
	"context"
	"time"
)

// Production parent-death and ownership recovery are qualified on Linux/Android.
func reconcileOwned(dir string) error { return nil }
func trackEngine(ctx context.Context, dir string, p *execProcess, ready time.Duration) error {
	return nil
}
func journalExists(dir string) bool { return true }
