// SPDX-License-Identifier: AGPL-3.0-or-later

package cve

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/EpicMorg/enodia/internal/version"
)

// Scopes an OpenCVE is found in: the host's packages against its
// distribution's own data, or the service's version against BDU, NVD and
// its vendor. They are counted apart because the second doesn't know about
// a distribution's backported fixes.
const (
	ScopePackage = "package"
	ScopeService = "service"
)

// Severity levels of an OpenCVE.
const (
	LevelCritical = "critical"
	LevelHigh     = "high"
	LevelMedium   = "medium"
	LevelLow      = "low"
	LevelUnknown  = "unknown"
)

// Levels is every severity level, most severe first.
var Levels = []string{LevelCritical, LevelHigh, LevelMedium, LevelLow, LevelUnknown}

// Whether an OpenCVE can be fixed now. The service scope's sources don't
// say so reliably, so there it is always FixUnknown.
const (
	FixAvailable    = "available"
	FixSubscription = "subscription" // published only under a paid subscription, see Finding.Subscription
	FixUnknown      = "unknown"
)

// OpenCVE is one CVE open on one target, whatever number of findings and
// packages it came from: the unit to count and to date.
type OpenCVE struct {
	ID       string // the CVE id, or the source's advisory id when it cites none
	Scope    string
	Severity string
	Fix      string
	// FirstSeen is when this target was first observed with it; zero when
	// nobody keeps track (see package cvestate).
	FirstSeen time.Time
}

// FixStates returns the Fix values an OpenCVE of scope on product can have.
func FixStates(product, scope string) []string {
	switch {
	case scope == ScopeService:
		return []string{FixUnknown}
	case product == "ubuntu" || product == "linuxmint":
		return []string{FixAvailable, FixSubscription}
	}
	return []string{FixAvailable}
}

// packageCVE is what a package-level Finding knows about one of its CVEs.
type packageCVE struct {
	severity string // the most severe level the distribution gives it, or ""
	free     bool   // some package fix for it needs no subscription
}

// OpenCVEs reduces one target's findings to its distinct open CVEs, sorted
// by scope and id.
//
// A package CVE's severity is the distribution's own, except Debian's: its
// tracker leaves 88% of fixed CVEs unrated and has no "critical", so NVD's
// is used there first. NVD also fills in for any other source without one.
func (idx *Index) OpenCVEs(findings []Finding) []OpenCVE {
	type key struct{ scope, id string }
	open := map[key]*OpenCVE{}
	fromNVD := map[key]bool{}
	at := func(scope, id, fix string) *OpenCVE {
		k := key{scope, id}
		if open[k] == nil {
			open[k] = &OpenCVE{ID: id, Scope: scope, Severity: LevelUnknown, Fix: fix}
		}
		return open[k]
	}

	for _, f := range findings {
		if f.InstalledVersion == "" { // a product-level finding
			id := f.AdvisoryID
			if len(f.CVEIDs) > 0 {
				id = f.CVEIDs[0]
			}
			c := at(ScopeService, id, FixUnknown)
			level := severityLevel(f.CVSS.Severity)
			if level == "" {
				level = severityLevel(f.Severity)
			}
			// Same choice as the HTML report: NVD's rating, else the first.
			k := key{ScopeService, id}
			if level != "" && (c.Severity == LevelUnknown || f.Source == "nvd" && !fromNVD[k]) {
				c.Severity = level
				fromNVD[k] = f.Source == "nvd"
			}
			continue
		}
		for _, id := range f.CVEIDs {
			c := at(ScopePackage, id, FixSubscription)
			d := f.perCVE[id]
			if d.free {
				c.Fix = FixAvailable
			}
			level := d.severity
			if f.Source == "debian" || level == "" {
				if nvd := idx.ratings.level(id); nvd != "" {
					level = nvd
				}
			}
			if level != "" && levelRank(level) > levelRank(c.Severity) {
				c.Severity = level
			}
		}
	}

	out := make([]OpenCVE, 0, len(open))
	for _, c := range open {
		if c.Severity == LevelUnknown {
			if nvd := idx.ratings.level(c.ID); nvd != "" {
				c.Severity = nvd
			}
		}
		out = append(out, *c)
	}
	slices.SortFunc(out, func(a, b OpenCVE) int {
		if c := strings.Compare(a.Scope, b.Scope); c != 0 {
			return c
		}
		return compareCVEID(a.ID, b.ID)
	})
	return out
}

// CoveredScopes returns the scopes the loaded data can judge a target in,
// so that "no CVEs" can be told from "nothing to check against". product
// and probed are what Subject returned, "" when it found no CVE product.
func (idx *Index) CoveredScopes(product, probed string, q PackageQuery) []string {
	if idx == nil {
		return nil
	}
	var out []string
	if len(q.Packages) > 0 && idx.coversPackages(q) {
		out = append(out, ScopePackage)
	}
	if product != "" && len(idx.byProduct[product]) > 0 {
		if _, ok := cleanVersionParts(version.Core(probed)); ok {
			out = append(out, ScopeService)
		}
	}
	return out
}

func (idx *Index) coversPackages(q PackageQuery) bool {
	switch q.Product {
	case "debian":
		return idx.debian[q.Extra["codename"]] != nil
	case "alpine-linux":
		return idx.alpine[alpineBranch(q.Version)] != nil
	}
	product, release, _ := ovalTarget(q)
	return idx.oval[ovalReleaseKey(product, release)] != nil
}

// severityLevel maps a source's severity word to a level, or "" when it
// isn't one: CVSS's, the OVAL vendors' (see vendorSeverityRank), Debian's
// urgencies and nginx.org's "major".
func severityLevel(word string) string {
	switch strings.ToLower(strings.TrimSpace(word)) {
	case "critical":
		return LevelCritical
	case "high", "important", "major":
		return LevelHigh
	case "medium", "moderate":
		return LevelMedium
	case "low", "minor", "negligible", "unimportant", "none":
		return LevelLow
	}
	return ""
}

// levelRank orders levels; unknown and "" rank lowest.
func levelRank(level string) int {
	i := slices.Index(Levels, level)
	if i < 0 {
		return 0
	}
	return len(Levels) - 1 - i
}

// ratings is every CVE's NVD severity level, known product or not: a
// sorted list of year, number and level packed into one integer each, as
// there are some 350,000 of them.
type ratings []uint64

const ratingLevelBits = 3

func ratingKey(id string) (uint64, bool) {
	year, num := splitCVE(id)
	if year <= 0 || num <= 0 || uint64(num) >= 1<<32 {
		return 0, false
	}
	return uint64(year)<<32 | uint64(num), true
}

// ratingSet collects ratings while loading; a CVE met again replaces the
// earlier rating.
type ratingSet map[uint64]uint64

func (s ratingSet) add(id, severity string) {
	key, ok := ratingKey(id)
	level := severityLevel(severity)
	if !ok || level == "" {
		return
	}
	s[key] = uint64(slices.Index(Levels, level)) //nolint:gosec // an index into Levels, never negative here
}

func (s ratingSet) sorted() ratings {
	out := make(ratings, 0, len(s))
	for _, key := range slices.Sorted(maps.Keys(s)) {
		out = append(out, key<<ratingLevelBits|s[key])
	}
	return out
}

func (r ratings) level(id string) string {
	key, ok := ratingKey(id)
	if !ok {
		return ""
	}
	i, _ := slices.BinarySearch(r, key<<ratingLevelBits)
	if i == len(r) || r[i]>>ratingLevelBits != key {
		return ""
	}
	if n := r[i] & (1<<ratingLevelBits - 1); n < uint64(len(Levels)) {
		return Levels[n]
	}
	return ""
}
