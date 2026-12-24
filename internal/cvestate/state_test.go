// SPDX-License-Identifier: AGPL-3.0-or-later

package cvestate

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/EpicMorg/enodia/internal/cve"
	"github.com/EpicMorg/enodia/internal/evaluate"
	"github.com/EpicMorg/enodia/internal/render"
)

func day(n int) time.Time { return time.Date(2026, 12, n, 0, 0, 0, 0, time.UTC) }

func up(n int, ids ...string) evaluate.Assessment {
	a := evaluate.Assessment{ID: "h", Product: "debian", LastSuccess: day(n), CVEScopes: []string{cve.ScopePackage}}
	for _, id := range ids {
		a.OpenCVEs = append(a.OpenCVEs, cve.OpenCVE{ID: id, Scope: cve.ScopePackage, Severity: "high", Fix: "available"})
	}
	return a
}

func down() evaluate.Assessment {
	return evaluate.Assessment{ID: "h", Product: "debian", Reason: evaluate.ReasonProbeFailed}
}

// run applies one assessment on day n through a freshly opened state, the
// way separate cron runs do.
func run(t *testing.T, path string, n int, a evaluate.Assessment) evaluate.Assessment {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	r := render.Report{AsOf: day(n), Assessments: []evaluate.Assessment{a}}
	if err := s.Apply(&r); err != nil {
		t.Fatal(err)
	}
	return r.Assessments[0]
}

func seen(a evaluate.Assessment) map[string]int {
	out := map[string]int{}
	for _, c := range a.OpenCVEs {
		out[c.ID] = c.FirstSeen.Day()
	}
	return out
}

func check(t *testing.T, what string, a evaluate.Assessment, want map[string]int) {
	t.Helper()
	got := seen(a)
	if len(got) != len(want) {
		t.Fatalf("%s: got %v, want %v", what, got, want)
	}
	for id, d := range want {
		if got[id] != d {
			t.Fatalf("%s: got %v, want %v", what, got, want)
		}
	}
}

func TestFirstSeenAcrossRuns(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	check(t, "first run", run(t, p, 1, up(1, "CVE-2024-1")), map[string]int{"CVE-2024-1": 1})
	check(t, "a new one", run(t, p, 2, up(2, "CVE-2024-1", "CVE-2024-2")), map[string]int{"CVE-2024-1": 1, "CVE-2024-2": 2})

	a := run(t, p, 3, down())
	check(t, "not answering", a, map[string]int{"CVE-2024-1": 1, "CVE-2024-2": 2})
	if !a.LastSuccess.Equal(day(2)) || len(a.CVEScopes) != 1 {
		t.Fatalf("got last success %v, scopes %v", a.LastSuccess, a.CVEScopes)
	}

	check(t, "one fixed", run(t, p, 4, up(4, "CVE-2024-2")), map[string]int{"CVE-2024-2": 2})
	check(t, "back again", run(t, p, 5, up(5, "CVE-2024-1", "CVE-2024-2")), map[string]int{"CVE-2024-1": 5, "CVE-2024-2": 2})
}

// Losing the CVE data for a run hides the target's CVEs but keeps their dates.
func TestDatesSurviveARunWithoutData(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	run(t, p, 1, up(1, "CVE-2024-1"))
	noData := up(2)
	noData.CVEScopes = nil
	check(t, "no data", run(t, p, 2, noData), nil)
	if a := run(t, p, 3, down()); len(a.CVEScopes) != 0 {
		t.Fatalf("reported scopes %v it wasn't checked in", a.CVEScopes)
	}
	check(t, "data back", run(t, p, 4, up(4, "CVE-2024-1")), map[string]int{"CVE-2024-1": 1})
}

func TestAnotherProductUnderTheSameIDStartsOver(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	run(t, p, 1, up(1, "CVE-2024-1"))
	other := up(2, "CVE-2024-1")
	other.Product = "ubuntu"
	check(t, "other product", run(t, p, 2, other), map[string]int{"CVE-2024-1": 2})
}

func TestOlderInventoryIsRefused(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	run(t, p, 5, up(5, "CVE-2024-1"))
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(&render.Report{AsOf: day(4)}); err == nil {
		t.Fatal("expected an error")
	}
	check(t, "same inventory again", run(t, p, 5, up(5, "CVE-2024-1")), map[string]int{"CVE-2024-1": 5})
}

func TestOpenRefusesWhatItWouldLose(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"corrupt": "{", "newer": `{"schemaVersion":2}`} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(p); err == nil {
			t.Errorf("%s: expected an error", name)
		}
		if got, _ := os.ReadFile(p); string(got) != content {
			t.Errorf("%s: the file was overwritten", name)
		}
	}
	if _, err := Open(filepath.Join(dir, "missing", "state.json")); err == nil {
		t.Error("expected an error for a missing directory")
	}
}

func TestVersionOfATargetThatStoppedAnswering(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	a := up(1)
	a.Version, a.LatestInCycle, a.MatchedCycle = "10.3.26", "10.3.29", "10.3"
	run(t, p, 1, a)
	run(t, p, 2, down())
	got := run(t, p, 3, down())
	if got.Version != "10.3.26" || got.LatestInCycle != "10.3.29" || got.MatchedCycle != "10.3" {
		t.Fatalf("got %q, %q, %q", got.Version, got.LatestInCycle, got.MatchedCycle)
	}
}
