// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cvestate remembers, between runs, when each target was first
// seen with each open CVE, and what was open on it, and which version it
// had, when it last answered.
//
// Neither can be told from one inventory: how long a CVE has been open
// needs a start date, and a target that doesn't answer must not look like
// one whose CVEs were fixed.
package cvestate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/EpicMorg/enodia/internal/cve"
	"github.com/EpicMorg/enodia/internal/evaluate"
	"github.com/EpicMorg/enodia/internal/render"
)

const schemaVersion = 1

// State is the state file's content. Not safe for concurrent use.
type State struct {
	path string
	data file
}

type file struct {
	SchemaVersion int                `json:"schemaVersion"`
	AsOf          time.Time          `json:"asOf"` // the newest inventory applied
	Targets       map[string]*target `json:"targets"`
}

type target struct {
	Product     string             `json:"product"`
	LastSuccess time.Time          `json:"lastSuccess,omitzero"`
	Scopes      map[string]*scoped `json:"scopes,omitempty"`

	// The version and the branch it was compared with.
	Version string `json:"version,omitempty"`
	Latest  string `json:"latest,omitempty"`
	Cycle   string `json:"cycle,omitempty"`
}

// scoped is one cve scope of one target. Checked is false when the last
// successful run had no data to check it against: its dates are kept, in
// case the data comes back, but it is not reported.
type scoped struct {
	Checked bool               `json:"checked"`
	CVEs    map[string]openCVE `json:"cves"`
}

type openCVE struct {
	FirstSeen time.Time `json:"firstSeen"`
	Severity  string    `json:"severity"`
	Fix       string    `json:"fix"`
}

// Open reads path, or starts empty when it doesn't exist. It also writes
// the file back, so that an unwritable path is an error now rather than a
// lost history later. A file it can't read is an error too: starting over
// would silently reset every date.
func Open(path string) (*State, error) {
	s := &State{path: path, data: file{SchemaVersion: schemaVersion, Targets: map[string]*target{}}}
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("reading state: %w", err)
	default:
		var f file
		if err := json.Unmarshal(raw, &f); err != nil {
			return nil, fmt.Errorf("parsing state %s: %w", path, err)
		}
		if f.SchemaVersion != schemaVersion {
			return nil, fmt.Errorf("state %s: schemaVersion %d is not supported (want %d)", path, f.SchemaVersion, schemaVersion)
		}
		if f.Targets == nil {
			f.Targets = map[string]*target{}
		}
		s.data = f
	}
	if err := s.save(); err != nil {
		return nil, err
	}
	return s, nil
}

// Apply records r, fills in its assessments' FirstSeen dates and, for the
// targets that didn't answer, their last known version and CVEs, then saves. r is
// complete even when saving fails.
//
// Targets missing from r are forgotten. An inventory older than the last
// one applied is refused: it would undo what is known since.
func (s *State) Apply(r *render.Report) error {
	if r.AsOf.Before(s.data.AsOf) {
		return fmt.Errorf("state %s is newer (%s) than this inventory (%s)",
			s.path, s.data.AsOf.Format(time.RFC3339), r.AsOf.Format(time.RFC3339))
	}
	targets := make(map[string]*target, len(r.Assessments))
	for i := range r.Assessments {
		a := &r.Assessments[i]
		prev := s.data.Targets[a.ID]
		if prev != nil && prev.Product != a.Product {
			prev = nil // the id was given to something else
		}
		switch a.Reason {
		case evaluate.ReasonProbeFailed:
			if prev != nil {
				prev.restore(a)
				targets[a.ID] = prev
			}
		case evaluate.ReasonSkipped:
			if prev != nil {
				targets[a.ID] = prev
			}
		default:
			targets[a.ID] = record(a, prev, r.AsOf)
		}
	}
	s.data.AsOf, s.data.Targets = r.AsOf, targets
	return s.save()
}

// record dates a's CVEs and returns the target's new state.
func record(a *evaluate.Assessment, prev *target, asOf time.Time) *target {
	t := &target{Product: a.Product, LastSuccess: a.LastSuccess, Scopes: map[string]*scoped{},
		Version: a.Version, Latest: a.LatestInCycle, Cycle: a.MatchedCycle}
	for _, scope := range a.CVEScopes {
		t.Scopes[scope] = &scoped{Checked: true, CVEs: map[string]openCVE{}}
	}
	for i := range a.OpenCVEs {
		c := &a.OpenCVEs[i]
		now := t.Scopes[c.Scope]
		if now == nil {
			continue // never reported without its scope
		}
		c.FirstSeen = asOf
		if prev != nil && prev.Scopes[c.Scope] != nil {
			if was, ok := prev.Scopes[c.Scope].CVEs[c.ID]; ok {
				c.FirstSeen = was.FirstSeen
			}
		}
		now.CVEs[c.ID] = openCVE{FirstSeen: c.FirstSeen, Severity: c.Severity, Fix: c.Fix}
	}
	if prev != nil {
		for scope, was := range prev.Scopes {
			if t.Scopes[scope] == nil {
				was.Checked = false
				t.Scopes[scope] = was
			}
		}
	}
	return t
}

// restore gives a, which didn't answer, what was last known about it.
func (t *target) restore(a *evaluate.Assessment) {
	a.LastSuccess = t.LastSuccess
	a.Version, a.LatestInCycle, a.MatchedCycle = t.Version, t.Latest, t.Cycle
	a.OpenCVEs, a.CVEScopes = nil, nil
	for _, scope := range []string{cve.ScopePackage, cve.ScopeService} {
		known := t.Scopes[scope]
		if known == nil || !known.Checked {
			continue
		}
		a.CVEScopes = append(a.CVEScopes, scope)
		for id, c := range known.CVEs {
			a.OpenCVEs = append(a.OpenCVEs, cve.OpenCVE{
				ID: id, Scope: scope, Severity: c.Severity, Fix: c.Fix, FirstSeen: c.FirstSeen,
			})
		}
	}
	slices.SortFunc(a.OpenCVEs, func(x, y cve.OpenCVE) int {
		return x.FirstSeen.Compare(y.FirstSeen)
	})
}

// save replaces the file in one step: a crash half way leaves the old one.
func (s *State) save() error {
	raw, err := json.Marshal(s.data)
	if err != nil {
		return fmt.Errorf("encoding state: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), filepath.Base(s.path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("writing state: %w", err)
	}
	defer os.Remove(tmp.Name()) // nothing left to remove once renamed
	_, err = tmp.Write(raw)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), s.path)
	}
	if err != nil {
		return fmt.Errorf("writing state: %w", err)
	}
	return nil
}
