// SPDX-License-Identifier: AGPL-3.0-or-later

package history

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/EpicMorg/enodia/internal/evaluate"
	"github.com/EpicMorg/enodia/internal/inventory"
	"github.com/EpicMorg/enodia/internal/probe"
	"github.com/EpicMorg/enodia/internal/render"
	"github.com/EpicMorg/enodia/internal/resolver"
)

func TestVersionChange(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		want     render.Change
	}{
		{"10.3.2", "10.3.2", render.ChangeNone},
		{"10.3.2", "10.3.10", render.ChangeUpgrade},
		{"10.3.10", "10.3.9", render.ChangeRollback},
		{"19.2.2-ee", "19.1.4-ee", render.ChangeRollback},
		{"RELEASE.2025-10-15T17-29-55Z", "RELEASE.2025-09-07T16-13-09Z", render.ChangeRollback},
		{"OpenSSH_9.9p1", "OpenSSH_9.6p1", render.ChangeRollback},
		{"OpenSSH_9.6p1", "OpenSSH_9.6p2", render.ChangeOther},
		{"dropbear_2022.83", "OpenSSH_9.6p1", render.ChangeOther},
		{"9f1c2ab34de5", "1a2b3c4d5e6f", render.ChangeOther},
		{"13.6", "13", render.ChangeOther},
		{"13", "13.6", render.ChangeUpgrade},
		{"13", "12", render.ChangeRollback},
		{"unknown", "1.2", render.ChangeOther},
	} {
		if got := versionChange(tc.from, tc.to); got != tc.want {
			t.Errorf("%s -> %s: got %q, want %q", tc.from, tc.to, got, tc.want)
		}
	}
}

func buildPoints(t *testing.T, obs ...probe.Observation) []render.TimelinePoint {
	t.Helper()
	var files []*inventory.File
	for i, o := range obs {
		o.ID = "x"
		files = append(files, &inventory.File{
			Header:       inventory.Header{CollectedAt: time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC)},
			Observations: []probe.Observation{o},
		})
	}
	return Build(context.Background(), files, &resolver.Resolver{Sources: map[string]resolver.Source{"endoflife": fakeSource{}}}, evaluate.Policy{})[0].Points
}

func TestBuildSeesRollbackAcrossAFailedProbe(t *testing.T) {
	p := buildPoints(t,
		probe.Observation{Product: "jira", Version: "10.3.2"},
		probe.Observation{Product: "jira", Error: "refused", ErrorKind: "unreachable"},
		probe.Observation{Product: "jira", Version: "10.3.1"},
		probe.Observation{Product: "jira", Version: "10.3.1"},
		probe.Observation{Product: "confluence", Version: "9.0.0"},
	)
	if p[2].Change != render.ChangeRollback || p[2].PreviousVersion != "10.3.2" {
		t.Errorf("rollback: %+v", p[2])
	}
	for _, i := range []int{0, 1, 3, 4} { // the last is another product under the same id
		if p[i].Change != render.ChangeNone || p[i].PreviousVersion != "" {
			t.Errorf("point %d: got change %q from %q", i, p[i].Change, p[i].PreviousVersion)
		}
	}
}

func TestBuildPackageRollbacks(t *testing.T) {
	host := func(ver, kernel string, pkgs map[string]string) probe.Observation {
		return probe.Observation{Product: "debian", Version: ver, Packages: pkgs, Extra: map[string]string{"kernel": kernel}}
	}
	p := buildPoints(t,
		host("13.6", "6.12.111-1", map[string]string{"openssl": "3.5.7-1", "curl": "8.14.1-2", "linux": "6.12.111-1", "gone": "2"}),
		// openssl back, curl up, and old kernel headers installed while the
		// running kernel stays.
		host("13.6", "6.12.111-1", map[string]string{"openssl": "3.5.7-1~deb13u3", "curl": "8.14.1-10", "linux": "6.12.74-2", "new": "1"}),
		// Booted into the older kernel.
		host("13.6", "6.12.74-2", map[string]string{"openssl": "3.5.7-1~deb13u3", "curl": "8.14.1-10", "linux": "6.12.74-2"}),
		// Reinstalled with the previous release.
		host("12.15", "6.1.1-1", map[string]string{"openssl": "3.0.1-1", "curl": "7.88.1-1"}),
	)
	want := [][]render.PackageRollback{
		nil,
		{{Package: "openssl", From: "3.5.7-1", To: "3.5.7-1~deb13u3"}},
		{{Package: "linux", From: "6.12.111-1", To: "6.12.74-2"}},
		nil,
	}
	for i := range want {
		if !reflect.DeepEqual(p[i].PackageRollbacks, want[i]) {
			t.Errorf("point %d: got %v, want %v", i, p[i].PackageRollbacks, want[i])
		}
	}
	if p[3].Change != render.ChangeRollback {
		t.Errorf("release rollback: got %q", p[3].Change)
	}
}
