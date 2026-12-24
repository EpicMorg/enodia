// SPDX-License-Identifier: AGPL-3.0-or-later

package cve

import (
	"slices"
	"testing"
)

func TestThirdPartyPackagesAreUncoveredNotMatched(t *testing.T) {
	adv := &ovalAdvisory{ID: "RHSA-1", CVEs: []string{"CVE-2024-1"}}
	idx := &Index{
		debian: debianTracker{"bookworm": {"nginx": {{CVE: "CVE-2024-1", Fixed: "1.22.1-9+deb12u1"}}}},
		oval:   map[string]*ovalRelease{"rhel:9": {fixes: map[string][]ovalFix{"nginx": {{Package: "nginx", Fixed: "1:1.20.1-20.el9", adv: adv}}}}},
	}
	for _, q := range []PackageQuery{
		{Product: "debian", Version: "12.15", Packages: map[string]string{"nginx": "1.20.0-1~bookworm"}, Extra: map[string]string{"codename": "bookworm"}},
		{Product: "rocky-linux", Version: "9.3", Packages: map[string]string{"nginx": "0:1.20.0-1.el9.ngx"}},
	} {
		if got := idx.LookupPackages(q); len(got) != 1 {
			t.Errorf("%s: distribution package: got %d findings, want 1", q.Product, len(got))
		}
		if got := idx.UncoveredPackages(q); got != nil {
			t.Errorf("%s: distribution package: uncovered %v", q.Product, got)
		}
		q.Origins = map[string]string{"nginx": "nginx"}
		if got := idx.LookupPackages(q); got != nil {
			t.Errorf("%s: third-party package was matched: %v", q.Product, got)
		}
		want := []UncoveredPackage{{Package: "nginx", Version: q.Packages["nginx"], Origin: "nginx"}}
		if got := idx.UncoveredPackages(q); !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", q.Product, got, want)
		}
		if got := (&Index{}).UncoveredPackages(q); got != nil {
			t.Errorf("%s: no data loaded: got %v, want nil", q.Product, got)
		}
		if got := (*Index)(nil).UncoveredPackages(q); got != nil {
			t.Errorf("%s: nil index: got %v", q.Product, got)
		}
	}
}
