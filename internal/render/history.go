// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/EpicMorg/enodia/internal/evaluate"
)

// Change is how a target's version differs from the last one known.
type Change string

const (
	ChangeNone     Change = ""
	ChangeUpgrade  Change = "upgrade"
	ChangeRollback Change = "rollback"
	ChangeOther    Change = "changed" // different, but which is newer can't be told
)

// PackageRollback is one installed package that went back to an older
// version.
type PackageRollback struct {
	Package string `json:"package"`
	From    string `json:"from"`
	To      string `json:"to"`
}

// TimelinePoint is one dated inventory's assessment for a single target.
type TimelinePoint struct {
	AsOf       time.Time           `json:"asOf"`
	Version    string              `json:"version,omitempty"`
	Assessment evaluate.Assessment `json:"assessment"`

	// Change compares Version with PreviousVersion, the target's last known
	// one: snapshots where the probe failed are skipped over.
	Change           Change            `json:"change,omitempty"`
	PreviousVersion  string            `json:"previousVersion,omitempty"`
	PackageRollbacks []PackageRollback `json:"packageRollbacks,omitempty"`
}

// Timeline is one target's history across a directory of dated
// inventories, oldest point first.
type Timeline struct {
	ID      string          `json:"id"`
	Product string          `json:"product,omitempty"`
	Points  []TimelinePoint `json:"points"`
}

// HistoryReport bundles every target's timeline — docs/ROADMAP.md's
// "historical tracking": internal/history builds this from a directory of
// dated inventories (D5's format already gives you that directory for
// free); this package only formats it.
type HistoryReport struct {
	GeneratedAt time.Time  `json:"generatedAt"`
	Tool        string     `json:"tool,omitempty"`
	Timelines   []Timeline `json:"timelines"`
}

// HistoryTable writes one row per (target, snapshot) pair, oldest first
// within each target, so scanning down the table shows exactly when
// something changed.
func HistoryTable(w io.Writer, r HistoryReport) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join([]string{"ID", "DATE", "VERSION", "PATCH", "LIFECYCLE", "BRANCH", "SEVERITY", "CHANGE"}, "\t"))
	for _, tl := range r.Timelines {
		for _, p := range tl.Points {
			row := []string{
				tl.ID,
				p.AsOf.Format("2006-01-02"),
				firstNonEmpty(p.Version, "-"),
				string(p.Assessment.Patch),
				string(p.Assessment.Lifecycle),
				string(p.Assessment.Branch),
				string(p.Assessment.OverallSeverity()),
				changeCell(p),
			}
			fmt.Fprintln(tw, strings.Join(row, "\t"))
		}
	}
	return tw.Flush()
}

// maxShownRollbacks is how many packages changeCell names; the JSON has all.
const maxShownRollbacks = 3

// changeCell is the CHANGE column: "rollback from 10.3.2", "upgrade", and
// any packages that went back.
func changeCell(p TimelinePoint) string {
	var parts []string
	switch p.Change {
	case ChangeNone:
	case ChangeUpgrade:
		parts = append(parts, string(p.Change))
	default:
		parts = append(parts, string(p.Change)+" from "+p.PreviousVersion)
	}
	if n := len(p.PackageRollbacks); n > 0 {
		var names []string
		for _, r := range p.PackageRollbacks[:min(n, maxShownRollbacks)] {
			names = append(names, r.Package+" "+r.From+" -> "+r.To)
		}
		cell := "packages rolled back: " + strings.Join(names, ", ")
		if n > maxShownRollbacks {
			cell += fmt.Sprintf(", +%d more", n-maxShownRollbacks)
		}
		parts = append(parts, cell)
	}
	return firstNonEmpty(strings.Join(parts, "; "), "-")
}

// HistoryJSON writes the full report as indented JSON.
func HistoryJSON(w io.Writer, r HistoryReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
