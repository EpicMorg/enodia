// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"bytes"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EpicMorg/enodia/internal/cve"
	"github.com/EpicMorg/enodia/internal/evaluate"
)

func TestPrometheusHasHelpAndTypeForEveryMetric(t *testing.T) {
	var buf bytes.Buffer
	if err := Prometheus(&buf, sampleReport()); err != nil {
		t.Fatalf("Prometheus: %v", err)
	}
	out := buf.String()
	for _, name := range []string{
		"enodia_target_info", "enodia_patch_status", "enodia_lifecycle_status",
		"enodia_branch_status", "enodia_severity",
	} {
		if !strings.Contains(out, "# HELP "+name+" ") {
			t.Errorf("missing HELP line for %s", name)
		}
		if !strings.Contains(out, "# TYPE "+name+" gauge") {
			t.Errorf("missing TYPE line for %s", name)
		}
	}
}

func TestPrometheusStatusIsInfoStyle(t *testing.T) {
	var buf bytes.Buffer
	if err := Prometheus(&buf, sampleReport()); err != nil {
		t.Fatalf("Prometheus: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, `enodia_lifecycle_status{id="jira-a",status="security"} 1`) {
		t.Fatalf("missing expected lifecycle_status line:\n%s", out)
	}
}

func TestPrometheusOmitsEOLTimestampWhenUnknown(t *testing.T) {
	var buf bytes.Buffer
	if err := Prometheus(&buf, sampleReport()); err != nil {
		t.Fatalf("Prometheus: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, `enodia_eol_timestamp_seconds{id="confluence-a"}`) {
		t.Fatalf("confluence-a has no EOLDate; must not get a timestamp series:\n%s", out)
	}
	if !strings.Contains(out, `enodia_eol_timestamp_seconds{id="jira-a"}`) {
		t.Fatalf("jira-a has an EOLDate; expected a timestamp series:\n%s", out)
	}
}

func TestPrometheusEOLTimestampValue(t *testing.T) {
	var buf bytes.Buffer
	if err := Prometheus(&buf, sampleReport()); err != nil {
		t.Fatalf("Prometheus: %v", err)
	}
	// 2026-03-01T00:00:00Z
	if !strings.Contains(buf.String(), `enodia_eol_timestamp_seconds{id="jira-a"} 1772323200`) {
		t.Fatalf("unexpected eol timestamp value:\n%s", buf.String())
	}
}

func TestSeverityNumberOrdering(t *testing.T) {
	cases := []struct {
		s    evaluate.Severity
		want int
	}{
		{evaluate.SeverityNone, 0},
		{evaluate.SeverityInfo, 1},
		{evaluate.SeverityWarn, 2},
		{evaluate.SeverityFail, 3},
	}
	for _, c := range cases {
		if got := severityNumber(c.s); got != c.want {
			t.Errorf("severityNumber(%v) = %d, want %d", c.s, got, c.want)
		}
	}
}

func TestLabelEscaping(t *testing.T) {
	cases := []struct{ in, want string }{
		{`plain`, `"plain"`},
		{`with"quote`, `"with\"quote"`},
		{`with\backslash`, `"with\\backslash"`},
		{"with\nnewline", `"with\nnewline"`},
	}
	for _, c := range cases {
		if got := label(c.in); got != c.want {
			t.Errorf("label(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestPrometheusCVEs(t *testing.T) {
	seen := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	open := func(id, severity, fix string, at time.Time) cve.OpenCVE {
		return cve.OpenCVE{ID: id, Scope: cve.ScopePackage, Severity: severity, Fix: fix, FirstSeen: at}
	}
	r := Report{Assessments: []evaluate.Assessment{
		{ID: "u", Product: "ubuntu", Owner: "billing", CVEScopes: []string{cve.ScopePackage}, LastSuccess: seen, OpenCVEs: []cve.OpenCVE{
			open("CVE-2024-1", cve.LevelHigh, cve.FixAvailable, seen.Add(time.Hour)),
			open("CVE-2024-2", cve.LevelHigh, cve.FixAvailable, seen),
			open("CVE-2024-3", cve.LevelLow, cve.FixSubscription, time.Time{}),
		}},
		{ID: "nodata", Product: "generic"},
		{ID: "down", Product: "redis", Reason: evaluate.ReasonProbeFailed},
		{ID: "skipped", Product: "redis", Reason: evaluate.ReasonSkipped},
	}}
	var buf bytes.Buffer
	if err := Prometheus(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	high := `{id="u",owner="billing",scope="package",severity="high",fix="available"} `
	for _, want := range []string{
		`enodia_target_info{id="u",product="ubuntu",owner="billing"} 1`,
		`enodia_cves` + high + "2\n",
		`enodia_cves{id="u",owner="billing",scope="package",severity="critical",fix="available"} 0`,
		`enodia_cves{id="u",owner="billing",scope="package",severity="low",fix="subscription"} 1`,
		`enodia_cve_oldest_seen_timestamp_seconds` + high + strconv.FormatInt(seen.Unix(), 10),
		`enodia_probe_success{id="u"} 1`, `enodia_probe_success{id="down"} 0`,
		`enodia_last_success_timestamp_seconds{id="u"} ` + strconv.FormatInt(seen.Unix(), 10),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{
		`enodia_cves{id="nodata"`, `enodia_cves{id="down"`, `enodia_probe_success{id="skipped"`,
		`enodia_last_success_timestamp_seconds{id="down"`,
	} {
		if strings.Contains(out, unwanted) {
			t.Errorf("unexpected %q", unwanted)
		}
	}
	if n := strings.Count(out, "\nenodia_cve_oldest_seen_timestamp_seconds{"); n != 1 {
		t.Errorf("got %d oldest-seen series, want 1: none for zero counts or unknown dates", n)
	}
}

func TestPrometheusVersionInfo(t *testing.T) {
	var buf bytes.Buffer
	if err := Prometheus(&buf, Report{Assessments: []evaluate.Assessment{
		{ID: "jira", Product: "jira", Owner: "it", Version: "10.3.26", LatestInCycle: "10.3.29", MatchedCycle: "10.3"},
		{ID: "own", Product: "generic", Version: "1.2"},
		{ID: "never", Product: "redis", Reason: evaluate.ReasonProbeFailed},
	}}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`enodia_version_info{id="jira",product="jira",owner="it",version="10.3.26",latest="10.3.29",cycle="10.3"} 1`,
		`enodia_version_info{id="own",product="generic",owner="",version="1.2",latest="",cycle=""} 1`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(out, `enodia_version_info{id="never"`) {
		t.Error("a target without a known version has a series")
	}
}
