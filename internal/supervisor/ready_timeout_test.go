package supervisor

import (
	"testing"
	"time"
)

func TestReadyTimeoutIsBounded(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{
		0:                 DefaultReadyTimeout,
		5 * time.Second:   DefaultReadyTimeout,
		240 * time.Second: 240 * time.Second,
		MaxReadyTimeout:   MaxReadyTimeout,
		301 * time.Second: DefaultReadyTimeout,
		-1 * time.Second:  DefaultReadyTimeout,
	} {
		if got := (ExecBackend{ReadyTimeout: in}).readyTimeout(); got != want {
			t.Fatalf("%v -> %v, want %v", in, got, want)
		}
	}
}
