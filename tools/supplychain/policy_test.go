package main

import (
	"strings"
	"testing"
	"time"
)

func TestCooldown(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ex := &Exceptions{Exceptions: []Exception{{ID: "E1", Kind: "cooldown", Match: []string{"toolchain-archive:go@go1.27.4"}, Advisories: []string{"GO-2026-6859"}, Reason: "x", Approver: "owner", Approved: "2026-11-24"}}}
	if err := ex.validate(); err != nil {
		t.Fatal(err)
	}
	mk := func(id, pub string) Artifact { return Artifact{ID: id, Kind: KindGoModule, Published: pub} }
	if c := cooldownCheck(mk("m@1", "2026-11-24T12:00:00Z"), now, ex); c.Status != "ok" {
		t.Fatalf("exactly 7 days must pass: %+v", c)
	}
	if c := cooldownCheck(mk("m@1", "2026-11-24T12:00:01Z"), now, ex); c.Status != "violation" {
		t.Fatalf("7 days minus a second must fail: %+v", c)
	}
	if c := cooldownCheck(mk("toolchain-archive:go@go1.27.4", "2026-11-28T00:00:00Z"), now, ex); c.Status != "exception" || c.Exception != "E1" {
		t.Fatalf("exception: %+v", c)
	}
	if c := cooldownCheck(mk("m@1", ""), now, ex); c.Status != "unknown" {
		t.Fatalf("unknown publish time must not pass: %+v", c)
	}
	if c := cooldownCheck(Artifact{Kind: KindPrivate}, now, ex); c.Status != "not-applicable" {
		t.Fatal("private builds have no cooldown")
	}
	// expired exception no longer applies
	ex.Exceptions[0].Expires = "2026-11-30"
	if c := cooldownCheck(mk("toolchain-archive:go@go1.27.4", "2026-11-28T00:00:00Z"), now, ex); c.Status != "violation" {
		t.Fatalf("expired exception must not apply: %+v", c)
	}
}

func TestExceptionValidation(t *testing.T) {
	bad := []Exception{
		{ID: "a", Kind: "cooldown", Match: []string{"x"}, Reason: "r", Approver: "owner", Approved: "2026-01-01"},                             // no advisory
		{ID: "b", Kind: "cooldown", Match: []string{"x"}, Advisories: []string{"GO-1"}, Reason: "r", Approver: "bot", Approved: "2026-01-01"}, // approver
		{ID: "c", Kind: "major", Reason: "r", Approver: "owner", Approved: "2026-01-01"},                                                      // family
		{ID: "d", Kind: "vt", SHA256: "zz", Reason: "r", Approver: "owner", Approved: "2026-01-01"},                                           // sha
		{ID: "e", Kind: "cooldown", Match: []string{"x"}, Advisories: []string{"GO-1"}, Approver: "owner", Approved: "2026-01-01"},            // reason
	}
	for _, x := range bad {
		if err := (&Exceptions{Exceptions: []Exception{x}}).validate(); err == nil {
			t.Errorf("exception %s should be invalid", x.ID)
		}
	}
}

func TestMajorChanges(t *testing.T) {
	prev := map[string]map[int]bool{"github.com/a/b": {1: true}, "github.com/c/d": {0: true}}
	next := map[string]map[int]bool{"github.com/a/b": {1: true, 2: true}, "github.com/c/d": {0: true}, "github.com/new/mod": {3: true}}
	got := majorChanges(prev, next, &Exceptions{}, time.Now())
	if len(got) != 1 || !strings.Contains(got[0], "github.com/a/b") {
		t.Fatalf("got %v", got)
	}
	ex := &Exceptions{Exceptions: []Exception{{ID: "M", Kind: "major", Family: "github.com/a/b", ToMajor: 2, Reason: "r", Approver: "owner", Approved: "2026-12-01"}}}
	if got := majorChanges(prev, next, ex, time.Now()); len(got) != 0 {
		t.Fatalf("exception should allow: %v", got)
	}
}
