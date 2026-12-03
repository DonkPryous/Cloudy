package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

const cooldownDays = 7

type Exception struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`                    // cooldown | major | vt
	Match        []string `json:"match,omitempty"`         // artifact ids; a trailing * matches a prefix
	Family       string   `json:"family,omitempty"`        // major exceptions
	ToMajor      int      `json:"to_major,omitempty"`      // major exceptions
	SHA256       string   `json:"sha256,omitempty"`        // vt exceptions
	Engine       string   `json:"engine,omitempty"`        // vt: the only engine allowed to flag the file
	Result       string   `json:"result,omitempty"`        // vt: the only detection name allowed
	MaxMalicious int      `json:"max_malicious,omitempty"` // vt: detections tolerated (default 1)
	Advisories   []string `json:"advisories,omitempty"`    // CVE/GO ids (required for cooldown exceptions)
	Reason       string   `json:"reason"`
	Approver     string   `json:"approver"`
	Approved     string   `json:"approved"`
	Expires      string   `json:"expires,omitempty"`
}

type Exceptions struct {
	Schema     int         `json:"schema"`
	Exceptions []Exception `json:"exceptions"`
}

func loadExceptions(path string) (*Exceptions, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Exceptions{Schema: 1}, nil
	}
	if err != nil {
		return nil, err
	}
	var e Exceptions
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &e, e.validate()
}

var advisoryPrefixes = []string{"CVE-", "GO-", "GHSA-"}

func (e *Exceptions) validate() error {
	seen := map[string]bool{}
	for _, x := range e.Exceptions {
		if x.ID == "" || seen[x.ID] {
			return fmt.Errorf("exception id %q empty or duplicated", x.ID)
		}
		seen[x.ID] = true
		if x.Approver != "owner" {
			return fmt.Errorf("exception %s: approver must be \"owner\"", x.ID)
		}
		if strings.TrimSpace(x.Reason) == "" || x.Approved == "" {
			return fmt.Errorf("exception %s: reason and approved date are required", x.ID)
		}
		switch x.Kind {
		case "cooldown":
			if len(x.Match) == 0 {
				return fmt.Errorf("exception %s: cooldown exceptions need match ids", x.ID)
			}
			ok := false
			for _, a := range x.Advisories {
				for _, p := range advisoryPrefixes {
					if strings.HasPrefix(a, p) {
						ok = true
					}
				}
			}
			if !ok {
				return fmt.Errorf("exception %s: cooldown exceptions must cite a CVE/GO/GHSA advisory (critical security fix)", x.ID)
			}
		case "major":
			if x.Family == "" || x.ToMajor == 0 {
				return fmt.Errorf("exception %s: major exceptions need family and to_major", x.ID)
			}
		case "vt":
			if !isHex64(x.SHA256) || x.Engine == "" || x.Result == "" {
				return fmt.Errorf("exception %s: vt exceptions need a sha256, the one engine and the one detection name they cover", x.ID)
			}
			if x.MaxMalicious < 0 || x.MaxMalicious > 1 {
				return fmt.Errorf("exception %s: a vt exception may tolerate at most one detection", x.ID)
			}
		default:
			return fmt.Errorf("exception %s: unknown kind %q", x.ID, x.Kind)
		}
		if x.Expires != "" {
			if _, err := time.Parse("2006-01-02", x.Expires); err != nil {
				return fmt.Errorf("exception %s: bad expires date", x.ID)
			}
		}
	}
	return nil
}

func (x Exception) active(now time.Time) bool {
	if x.Expires == "" {
		return true
	}
	t, err := time.Parse("2006-01-02", x.Expires)
	return err == nil && now.Before(t.Add(24*time.Hour))
}

func matchID(pattern, id string) bool {
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(id, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == id
}

func (e *Exceptions) cooldownFor(id string, now time.Time) *Exception {
	for i := range e.Exceptions {
		x := &e.Exceptions[i]
		if x.Kind != "cooldown" || !x.active(now) {
			continue
		}
		for _, m := range x.Match {
			if matchID(m, id) {
				return x
			}
		}
	}
	return nil
}

func (e *Exceptions) majorFor(family string, to int, now time.Time) *Exception {
	for i := range e.Exceptions {
		x := &e.Exceptions[i]
		if x.Kind == "major" && x.Family == family && x.ToMajor == to && x.active(now) {
			return x
		}
	}
	return nil
}

// vtFor returns the exception that accepts exactly this verdict for this file: same
// sha256, no suspicious result, and every malicious result is the one engine and
// detection name the owner reviewed. A second engine flagging the file, a different
// detection name or any other hash is not covered.
func (e *Exceptions) vtFor(sha string, v VT, now time.Time) *Exception {
	if v.Stats == nil || v.Stats.Suspicious != 0 || v.Stats.Malicious == 0 || len(v.Flagged) != v.Stats.Malicious {
		return nil
	}
	for i := range e.Exceptions {
		x := &e.Exceptions[i]
		if x.Kind != "vt" || x.SHA256 != sha || !x.active(now) {
			continue
		}
		limit := x.MaxMalicious
		if limit == 0 {
			limit = 1
		}
		if v.Stats.Malicious > limit {
			continue
		}
		ok := true
		for _, f := range v.Flagged {
			if f.Engine != x.Engine || f.Result != x.Result || f.Category != "malicious" {
				ok = false
			}
		}
		if ok {
			return x
		}
	}
	return nil
}

// cooldownCheck evaluates the one-week rule for an artifact. Artifacts that
// are not third-party releases (private builds, installed lab tools, apt
// packages) are not applicable.
func cooldownCheck(a Artifact, now time.Time, ex *Exceptions) Cooldown {
	switch a.Kind {
	case KindPrivate, KindInstalled, KindAptPackage:
		return Cooldown{Status: "not-applicable"}
	}
	if a.Published == "" {
		return Cooldown{Status: "unknown"}
	}
	t, err := time.Parse(time.RFC3339, a.Published)
	if err != nil {
		return Cooldown{Status: "unknown"}
	}
	age := now.Sub(t)
	days := float64(int(age.Hours()/24*10)) / 10
	if age >= cooldownDays*24*time.Hour {
		return Cooldown{Status: "ok", AgeDays: days}
	}
	if x := ex.cooldownFor(a.ID, now); x != nil {
		return Cooldown{Status: "exception", AgeDays: days, Exception: x.ID}
	}
	return Cooldown{Status: "violation", AgeDays: days}
}

// majorChanges lists families whose major version appears in next but not in
// prev (for a family that existed in prev). prev/next map family -> majors.
func majorChanges(prev, next map[string]map[int]bool, ex *Exceptions, now time.Time) []string {
	var out []string
	for fam, ns := range next {
		ps, ok := prev[fam]
		if !ok || len(ps) == 0 {
			continue
		}
		for n := range ns {
			if ps[n] {
				continue
			}
			if ex != nil && ex.majorFor(fam, n, now) != nil {
				continue
			}
			var pl []int
			for p := range ps {
				pl = append(pl, p)
			}
			sort.Ints(pl)
			out = append(out, fmt.Sprintf("%s: major %v -> %d without exception", fam, pl, n))
		}
	}
	sort.Strings(out)
	return out
}

func familyMajors(arts []Artifact) map[string]map[int]bool {
	m := map[string]map[int]bool{}
	for _, a := range arts {
		if a.Family.Name == "" {
			continue
		}
		if m[a.Family.Name] == nil {
			m[a.Family.Name] = map[int]bool{}
		}
		m[a.Family.Name][a.Family.Major] = true
	}
	return m
}
