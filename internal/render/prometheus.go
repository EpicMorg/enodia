// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/EpicMorg/enodia/internal/cve"
	"github.com/EpicMorg/enodia/internal/evaluate"
)

// Prometheus writes the report as a Prometheus textfile-collector
// exposition (https://prometheus.io/docs/instrumenting/exposition_formats/).
// Each D6 axis is exposed as an "info"-style gauge — value 1, the state as
// a label — so PromQL can select or count by state; OverallSeverity is also
// exposed as a plain number for threshold alerting, and eol/support dates
// as Unix timestamps for "days until" alerts.
//
// A metric is only written for targets where it applies: there is no
// enodia_eol_timestamp_seconds series at all for a target with no known EOL
// date, rather than a misleading 0 (which would read as 1970).
func Prometheus(w io.Writer, r Report) error {
	ew := &errWriter{w: w}

	metricHeader(ew, "enodia_target_info", "Static metadata about one probed target.")
	for _, a := range r.Assessments {
		ew.printf("enodia_target_info{id=%s,product=%s,owner=%s} 1\n", label(a.ID), label(a.Product), label(a.Owner))
	}

	metricHeader(ew, "enodia_version_info", "The target's version and the latest release of its branch, empty if unknown.")
	for _, a := range r.Assessments {
		if a.Version != "" {
			ew.printf("enodia_version_info{id=%s,product=%s,owner=%s,version=%s,latest=%s,cycle=%s} 1\n",
				label(a.ID), label(a.Product), label(a.Owner), label(a.Version), label(a.LatestInCycle), label(a.MatchedCycle))
		}
	}

	metricHeader(ew, "enodia_patch_status", "Patch axis (D6); 1 marks the target's current state.")
	for _, a := range r.Assessments {
		ew.printf("enodia_patch_status{id=%s,status=%s} 1\n", label(a.ID), label(string(a.Patch)))
	}

	metricHeader(ew, "enodia_lifecycle_status", "Lifecycle axis (D6); 1 marks the target's current state.")
	for _, a := range r.Assessments {
		ew.printf("enodia_lifecycle_status{id=%s,status=%s} 1\n", label(a.ID), label(string(a.Lifecycle)))
	}

	metricHeader(ew, "enodia_branch_status", "Newer-branch axis (D6); 1 marks the target's current state.")
	for _, a := range r.Assessments {
		ew.printf("enodia_branch_status{id=%s,status=%s} 1\n", label(a.ID), label(string(a.Branch)))
	}

	metricHeader(ew, "enodia_severity", "Worst-case severity: 0 none, 1 info, 2 warn, 3 fail.")
	for _, a := range r.Assessments {
		ew.printf("enodia_severity{id=%s} %d\n", label(a.ID), severityNumber(a.OverallSeverity()))
	}

	metricHeader(ew, "enodia_eol_timestamp_seconds", "Unix time the matched cycle reaches end of life, if known.")
	for _, a := range r.Assessments {
		if a.EOLDate != nil {
			ew.printf("enodia_eol_timestamp_seconds{id=%s} %d\n", label(a.ID), a.EOLDate.Unix())
		}
	}

	metricHeader(ew, "enodia_support_end_timestamp_seconds", "Unix time active support ends for the matched cycle, if known.")
	for _, a := range r.Assessments {
		if a.SupportEnds != nil {
			ew.printf("enodia_support_end_timestamp_seconds{id=%s} %d\n", label(a.ID), a.SupportEnds.Unix())
		}
	}

	metricHeader(ew, "enodia_probe_success", "Whether the target answered the last collection.")
	for _, a := range r.Assessments {
		switch a.Reason {
		case evaluate.ReasonSkipped: // no credentials for it here: never tried
		case evaluate.ReasonProbeFailed:
			ew.printf("enodia_probe_success{id=%s} 0\n", label(a.ID))
		default:
			ew.printf("enodia_probe_success{id=%s} 1\n", label(a.ID))
		}
	}

	metricHeader(ew, "enodia_last_success_timestamp_seconds", "Unix time the target last answered, if known.")
	for _, a := range r.Assessments {
		if !a.LastSuccess.IsZero() {
			ew.printf("enodia_last_success_timestamp_seconds{id=%s} %d\n", label(a.ID), a.LastSuccess.Unix())
		}
	}

	prometheusCVEs(ew, r.Assessments)
	return ew.err
}

// prometheusCVEs writes how many CVEs are open on each target and since
// when. Every combination a target can have is written, zeros included, so
// that a fixed CVE is a 0 and not a vanished series; a scope there is no
// data to check in is left out, as its 0 would read as "clean".
func prometheusCVEs(ew *errWriter, assessments []evaluate.Assessment) {
	type key struct{ scope, severity, fix string }
	type group struct {
		labels string
		count  int
		oldest time.Time
	}
	var groups []group
	for _, a := range assessments {
		found := map[key]group{}
		for _, c := range a.OpenCVEs {
			k := key{c.Scope, c.Severity, c.Fix}
			g := found[k]
			g.count++
			if g.oldest.IsZero() || c.FirstSeen.Before(g.oldest) {
				g.oldest = c.FirstSeen
			}
			found[k] = g
		}
		for _, scope := range a.CVEScopes {
			for _, severity := range cve.Levels {
				for _, fix := range cve.FixStates(a.Product, scope) {
					g := found[key{scope, severity, fix}]
					g.labels = fmt.Sprintf("id=%s,owner=%s,scope=%s,severity=%s,fix=%s",
						label(a.ID), label(a.Owner), label(scope), label(severity), label(fix))
					groups = append(groups, g)
				}
			}
		}
	}

	metricHeader(ew, "enodia_cves", "Distinct CVEs open on the target.")
	for _, g := range groups {
		ew.printf("enodia_cves{%s} %d\n", g.labels, g.count)
	}
	metricHeader(ew, "enodia_cve_oldest_seen_timestamp_seconds",
		"Unix time the longest-open of these CVEs was first seen; needs --state.")
	for _, g := range groups {
		if g.count > 0 && !g.oldest.IsZero() {
			ew.printf("enodia_cve_oldest_seen_timestamp_seconds{%s} %d\n", g.labels, g.oldest.Unix())
		}
	}
}

func metricHeader(ew *errWriter, name, help string) {
	ew.printf("# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
}

func severityNumber(s evaluate.Severity) int {
	switch s {
	case evaluate.SeverityFail:
		return 3
	case evaluate.SeverityWarn:
		return 2
	case evaluate.SeverityInfo:
		return 1
	default:
		return 0
	}
}

// label quotes and escapes a Prometheus label value per the exposition
// format: backslash, double quote and newline are the only characters that
// need it.
func label(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
