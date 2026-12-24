// SPDX-License-Identifier: AGPL-3.0-or-later

package history

import (
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/EpicMorg/enodia/internal/probe"
	"github.com/EpicMorg/enodia/internal/render"
	"github.com/EpicMorg/enodia/internal/version"
)

// reCommit is a git commit used as a version (posthog): digits in it have
// no order.
var reCommit = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)

// versionChange says how a target went from one observed version to the
// next. Anything it can't order is ChangeOther, never a rollback: a false
// "somebody rolled this back" costs more than a vague "changed".
func versionChange(from, to string) render.Change {
	if from == to {
		return render.ChangeNone
	}
	if reCommit.MatchString(from) || reCommit.MatchString(to) || namePrefix(from) != namePrefix(to) {
		return render.ChangeOther
	}
	c, ok := version.Compare(from, to)
	switch {
	case !ok || c == 0: // "9.6p1" and "9.6p2" have one numeric spine
		return render.ChangeOther
	case c < 0:
		return render.ChangeUpgrade
	case version.InCycle(from, to):
		// "13.6" then "13": the same release read less precisely (Debian's
		// point release comes from a second file), as likely as a rollback.
		return render.ChangeOther
	}
	return render.ChangeRollback
}

// namePrefix is what precedes the number: "openssh_" against "dropbear_"
// is another program, not another version.
func namePrefix(v string) string {
	v = version.Clean(v)
	if i := strings.IndexAny(v, "0123456789"); i >= 0 {
		v = v[:i]
	}
	return strings.ToLower(v)
}

// packageComparator is the package manager's own version order for an OS
// product.
func packageComparator(product string) func(a, b string) int {
	switch product {
	case "debian", "ubuntu", "linuxmint", "astra-linux":
		return version.CompareDebian
	case "alpine-linux":
		return version.CompareAPK
	}
	return version.CompareRPM
}

// packageRollbacks is every package installed in both observations of one
// host whose version went backwards.
func packageRollbacks(from, to probe.Observation) []render.PackageRollback {
	cmp := packageComparator(to.Product)
	before, after := comparablePackages(from), comparablePackages(to)
	var out []render.PackageRollback
	for _, pkg := range slices.Sorted(maps.Keys(after)) {
		if had, ok := before[pkg]; ok && cmp(after[pkg], had) < 0 {
			out = append(out, render.PackageRollback{Package: pkg, From: had, To: after[pkg]})
		}
	}
	return out
}

// comparablePackages is o's packages, with Debian's "linux" replaced by the
// running kernel: the installed one is the oldest of whatever linux-*
// packages are left on the host (see cve's lookupDebian).
func comparablePackages(o probe.Observation) map[string]string {
	if o.Product != "debian" {
		return o.Packages
	}
	pkgs := maps.Clone(o.Packages)
	delete(pkgs, "linux")
	if k := o.Extra["kernel"]; k != "" && pkgs != nil {
		pkgs["linux"] = k
	}
	return pkgs
}

// tracker remembers, per target, the last observations worth comparing
// with, so a failed collection in between doesn't hide a change.
type tracker struct {
	version, packages map[string]probe.Observation
}

func newTracker() tracker {
	return tracker{version: map[string]probe.Observation{}, packages: map[string]probe.Observation{}}
}

// compare fills p's change fields from o and the target's last known
// state. A target whose product changed starts over.
func (t tracker) compare(p *render.TimelinePoint, o probe.Observation) {
	if !o.OK() {
		return
	}
	if prev, ok := t.version[o.ID]; ok && prev.Product == o.Product {
		from := shownVersion(prev)
		if p.Change = versionChange(from, p.Version); p.Change != render.ChangeNone {
			p.PreviousVersion = from
		}
	}
	t.version[o.ID] = o

	if len(o.Packages) == 0 {
		return
	}
	// An OS moved to an older release brings all of its packages back with
	// it; that is one rollback, already reported.
	if prev, ok := t.packages[o.ID]; ok && prev.Product == o.Product && p.Change != render.ChangeRollback {
		p.PackageRollbacks = packageRollbacks(prev, o)
	}
	t.packages[o.ID] = o
}

func shownVersion(o probe.Observation) string {
	if o.Normalized != "" {
		return o.Normalized
	}
	return o.Version
}
