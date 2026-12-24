// SPDX-License-Identifier: AGPL-3.0-or-later

package cve

import (
	"maps"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func rated(pairs ...string) ratings {
	s := ratingSet{}
	for i := 0; i < len(pairs); i += 2 {
		s.add(pairs[i], pairs[i+1])
	}
	return s.sorted()
}

func TestRatingsLookup(t *testing.T) {
	r := rated("CVE-2024-10", "HIGH", "CVE-2023-99999", "LOW", "CVE-2024-9", "MEDIUM", "CVE-2024-9", "CRITICAL", "CVE-2024-11", "")
	for id, want := range map[string]string{
		"CVE-2024-10": LevelHigh, "CVE-2023-99999": LevelLow, "CVE-2024-9": LevelCritical,
		"CVE-2024-11": "", "CVE-2030-1": "", "BDU:2024-10": "", "": "",
	} {
		if got := r.level(id); got != want {
			t.Errorf("level(%q) = %q, want %q", id, got, want)
		}
	}
}

// NVD rates CVEs of products enodia doesn't map too, cached or not.
func TestNVDRatingsSurviveTheCache(t *testing.T) {
	dir := t.TempDir()
	plain, err := LoadNVD("testdata/sample_nvd.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(plain.ratings) == 0 {
		t.Fatal("no ratings loaded")
	}
	for range 2 { // written to the cache, then read from it
		cached, err := LoadNVDCached("testdata/sample_nvd.json", dir, func(s string) { t.Error(s) })
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(plain.ratings, cached.ratings) {
			t.Fatalf("got %v, want %v", cached.ratings, plain.ratings)
		}
	}
	if merged := MergeIndex(&Index{byProduct: map[string][]Finding{}}, plain); len(merged.ratings) != len(plain.ratings) {
		t.Fatal("MergeIndex dropped the ratings")
	}
}

func TestOpenCVEsPackageSeverityAndFix(t *testing.T) {
	idx := &Index{ratings: rated("CVE-2024-1", "CRITICAL", "CVE-2024-2", "LOW", "CVE-2024-3", "HIGH")}
	pkg := func(source string, cves map[string]packageCVE) Finding {
		f := Finding{Source: source, InstalledVersion: "1", perCVE: cves}
		for id := range cves {
			f.CVEIDs = append(f.CVEIDs, id)
		}
		return f
	}
	severities := func(fs ...Finding) map[string]string {
		out := map[string]string{}
		for _, c := range idx.OpenCVEs(fs) {
			if c.Scope != ScopePackage {
				t.Errorf("%s: scope %q", c.ID, c.Scope)
			}
			out[c.ID] = c.Severity + " " + c.Fix
		}
		return out
	}

	// Debian: NVD first, its own urgency when NVD has none.
	got := severities(pkg("debian", map[string]packageCVE{
		"CVE-2024-1": {free: true}, "CVE-2024-2": {severity: LevelHigh, free: true},
		"CVE-2024-8": {severity: LevelMedium, free: true}, "CVE-2024-9": {free: true},
	}))
	want := map[string]string{
		"CVE-2024-1": "critical available", "CVE-2024-2": "low available",
		"CVE-2024-8": "medium available", "CVE-2024-9": "unknown available",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("debian: got %v, want %v", got, want)
	}

	// OVAL: the vendor first. One package's free fix makes the CVE fixable.
	got = severities(
		pkg("oval", map[string]packageCVE{"CVE-2024-1": {severity: LevelMedium}, "CVE-2024-3": {}}),
		pkg("oval", map[string]packageCVE{"CVE-2024-1": {severity: LevelLow, free: true}}),
	)
	want = map[string]string{"CVE-2024-1": "medium available", "CVE-2024-3": "high subscription"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("oval: got %v, want %v", got, want)
	}
}

// One CVE reported by several sources counts once, rated by NVD.
func TestOpenCVEsServiceMergesSources(t *testing.T) {
	idx := &Index{}
	got := idx.OpenCVEs([]Finding{
		{Source: "bdu", AdvisoryID: "BDU:1", CVEIDs: []string{"CVE-2024-1"}, CVSS: CVSS{Severity: "HIGH"}},
		{Source: "nvd", AdvisoryID: "CVE-2024-1", CVEIDs: []string{"CVE-2024-1"}, CVSS: CVSS{Severity: "MEDIUM"}},
		{Source: "bdu", AdvisoryID: "BDU:2", CVSS: CVSS{Severity: "LOW"}},
		{Source: "nginx", CVEIDs: []string{"CVE-2024-3"}, Severity: "major"},
	})
	want := []OpenCVE{
		{ID: "BDU:2", Scope: ScopeService, Severity: LevelLow, Fix: FixUnknown},
		{ID: "CVE-2024-1", Scope: ScopeService, Severity: LevelMedium, Fix: FixUnknown},
		{ID: "CVE-2024-3", Scope: ScopeService, Severity: LevelHigh, Fix: FixUnknown},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestOpenCVEsRealUbuntuFixture(t *testing.T) {
	idx := loadOVALFixture(t, "oval_ubuntu_focal.xml")
	fixes := map[string]int{}
	for _, c := range idx.OpenCVEs(idx.LookupPackages(PackageQuery{Product: "ubuntu", Version: "20.04",
		Packages: map[string]string{"openjdk-11-jre": "11.0.11+9-0ubuntu2~20.04"},
		Extra:    map[string]string{"codename": "focal"}})) {
		fixes[c.Fix]++
	}
	if fixes[FixSubscription] == 0 || fixes[FixAvailable] != 0 {
		t.Errorf("got %v, want only subscription fixes", fixes)
	}
}

func TestCoveredScopes(t *testing.T) {
	idx := loadTrackerSample(t)
	idx.byProduct = map[string][]Finding{"nginx": {{}}}
	pkgs := map[string]string{"bash": "5"}
	for name, c := range map[string]struct {
		product, version string
		q                PackageQuery
		want             []string
	}{
		"known release":        {"debian", "13.1", PackageQuery{Product: "debian", Packages: pkgs, Extra: map[string]string{"codename": "trixie"}}, []string{ScopePackage}},
		"unknown release":      {"debian", "99", PackageQuery{Product: "debian", Packages: pkgs, Extra: map[string]string{"codename": "nope"}}, nil},
		"no package list":      {"debian", "13.1", PackageQuery{Product: "debian", Extra: map[string]string{"codename": "trixie"}}, nil},
		"service":              {"nginx", "1.27.0", PackageQuery{Product: "nginx"}, []string{ScopeService}},
		"unreadable version":   {"nginx", "", PackageQuery{Product: "nginx"}, nil},
		"product without data": {"redis", "7.0", PackageQuery{Product: "redis"}, nil},
	} {
		if got := idx.CoveredScopes(c.product, c.version, c.q); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
	if got := (*Index)(nil).CoveredScopes("nginx", "1", PackageQuery{}); got != nil {
		t.Errorf("no data loaded: got %v", got)
	}
}

// Feeds rate the notice and, mostly, each CVE in it. The two differ: a
// kernel notice takes the rating of its worst CVE.
func TestOVALRatesEachCVE(t *testing.T) {
	want := map[string]map[string]string{
		"oval_ubuntu_focal.xml": {"CVE-2024-53168": LevelHigh, "CVE-2021-47211": LevelMedium, "CVE-2022-49636": LevelLow},
		"oval_rhel9.xml":        {"CVE-2024-6119": LevelMedium},
		"oval_alma9.xml":        {"CVE-2024-6119": LevelMedium},
		"oval_oracle9.xml":      {"CVE-2025-15467": LevelCritical, "CVE-2025-15468": LevelMedium, "CVE-2026-14456": LevelHigh},
	}
	for file, levels := range want {
		dir := t.TempDir()
		for _, pass := range []string{"parsed", "cached"} {
			idx, err := LoadOVALCached(filepath.Join("testdata", file), dir, nil)
			if err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			got := map[string]string{}
			for _, rel := range idx.oval {
				advs := []*ovalAdvisory{}
				for _, fixes := range rel.fixes {
					for _, f := range fixes {
						advs = append(advs, f.adv)
					}
				}
				for _, k := range rel.kernels {
					advs = append(advs, k.adv)
				}
				for _, adv := range advs {
					for _, id := range adv.CVEs {
						got[id] = adv.level(id)
					}
				}
			}
			for id, level := range levels {
				if got[id] != level {
					t.Errorf("%s, %s: %s is %q, want %q", file, pass, id, got[id], level)
				}
			}
		}
	}
}

func TestOVALNoticeSeverityIsNotSpread(t *testing.T) {
	many := &ovalAdvisory{ID: "X-1", Severity: "critical", CVEs: []string{"CVE-2024-1", "CVE-2024-2"}, Levels: map[string]string{"CVE-2024-1": LevelLow}}
	one := &ovalAdvisory{ID: "X-2", Severity: "important", CVEs: []string{"CVE-2024-3"}}
	agg := packageAggregate{cmp: strings.Compare, rank: vendorSeverityRank}
	agg.addOVAL("2", false, many)
	agg.addOVAL("2", false, one)
	f, _ := agg.finding("ubuntu", "p", "1")
	got := map[string]string{}
	for _, c := range (&Index{ratings: rated("CVE-2024-2", "medium")}).OpenCVEs([]Finding{f}) {
		got[c.ID] = c.Severity
	}
	want := map[string]string{"CVE-2024-1": LevelLow, "CVE-2024-2": LevelMedium, "CVE-2024-3": LevelHigh}
	if !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
