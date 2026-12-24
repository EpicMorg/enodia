// SPDX-License-Identifier: AGPL-3.0-or-later

package cve

import (
	"reflect"
	"testing"
)

// oval_ubuntu_focal.xml is three definitions cut from Canonical's real
// file: USN-7544-1 (setuptools free, python-setuptools ESM), USN-7674-1
// (openjdk-lts, ESM with an ordinary version), USN-7585-1 (kernels fixed
// after focal's standard support ended).
func TestUbuntuProOnlyFixes(t *testing.T) {
	idx := loadOVALFixture(t, "oval_ubuntu_focal.xml")
	cacheDir := t.TempDir()
	for range 2 { // written to the cache, then read from it
		cached, err := LoadOVALCached("testdata/oval_ubuntu_focal.xml", cacheDir, func(s string) { t.Error(s) })
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(proFixes(idx), proFixes(cached)) {
			t.Fatal("the cache doesn't keep Pro")
		}
	}

	got := map[string]string{}
	for _, f := range idx.LookupPackages(PackageQuery{Product: "ubuntu", Version: "20.04",
		Packages: map[string]string{"python3-setuptools": "45.2.0-1", "python-setuptools": "44.0.0-2", "openjdk-11-jre": "11.0.11+9-0ubuntu2~20.04"},
		Extra:    map[string]string{"codename": "focal", "kernelRelease": "5.4.0-100-generic", "kernelVersion": "#113-Ubuntu SMP"}}) {
		got[f.MatchedName] = f.Subscription
	}
	want := map[string]string{
		"python3-setuptools": "", "python-setuptools": "Ubuntu Pro", "openjdk-11-jre": "Ubuntu Pro",
		"kernel linux (5.4.0-100-generic)": "Ubuntu Pro",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func proFixes(idx *Index) map[string]bool {
	out := map[string]bool{}
	for key, rel := range idx.oval {
		for name, fixes := range rel.fixes {
			for _, f := range fixes {
				out[key+" "+name+" "+f.Fixed] = f.Pro
			}
		}
		for _, k := range rel.kernels {
			out[key+" "+k.Flavour+" "+k.Fixed] = k.Pro
		}
	}
	return out
}

func TestUbuntuProFindingKeepsTheFreeFix(t *testing.T) {
	adv := &ovalAdvisory{ID: "USN-1", CVEs: []string{"CVE-2024-1"}}
	lookup := func(have string, fixes ...ovalFix) Finding {
		t.Helper()
		for i := range fixes {
			fixes[i].adv = adv
		}
		idx := &Index{oval: map[string]*ovalRelease{"ubuntu:focal": {fixes: map[string][]ovalFix{"git": fixes}}}}
		got := idx.LookupPackages(PackageQuery{Product: "ubuntu", Packages: map[string]string{"git": have}, Extra: map[string]string{"codename": "focal"}})
		if len(got) != 1 {
			t.Fatalf("got %d findings, want 1", len(got))
		}
		return got[0]
	}
	free, pro := ovalFix{Fixed: "1.0-1ubuntu3"}, ovalFix{Fixed: "1.0-1ubuntu3+esm2", Pro: true}

	if f := lookup("1.0-1", free, pro); f.FixedVersion != pro.Fixed || f.Subscription != "Ubuntu Pro" || f.FreeFixedVersion != free.Fixed {
		t.Errorf("both missing: %+v", f)
	}
	if f := lookup("1.0-1ubuntu3", free, pro); f.Subscription != "Ubuntu Pro" || f.FreeFixedVersion != "" {
		t.Errorf("free one installed: %+v", f)
	}
	// An ordinary update newer than the ESM one closes everything.
	if f := lookup("1.0-1", pro, ovalFix{Fixed: "1.0-1ubuntu4"}); f.Subscription != "" || f.FreeFixedVersion != "" {
		t.Errorf("newer free fix: %+v", f)
	}
}

func TestUbuntuNeedsProSigns(t *testing.T) {
	for _, tc := range []struct {
		comment, fixed string
		want           bool
	}{
		{"openjdk-lts source package in esm-infra/focal, is affected", "11.0.28+6-1ubuntu1~20.04.1", true},
		{"wpa source package in bionic, is affected", "2:2.6-15ubuntu2.8+esm1", true},
		{"sigil source package in bionic, is affected", "0.9.9+dfsg-1ubuntu0.1~esm1", true},
		{"bash source package in focal, is affected", "5.0-6ubuntu1.2", false},
	} {
		if got := ubuntuFixNeedsPro(tc.comment, tc.fixed); got != tc.want {
			t.Errorf("%s %s: got %v", tc.comment, tc.fixed, got)
		}
	}
	const pro = "linux-image - 5.4 Available with Ubuntu Pro (Infra-only): https://ubuntu.com/pro"
	if !ubuntuKernelNeedsPro(pro) || ubuntuKernelNeedsPro("x - 1 No subscription required "+pro) || ubuntuKernelNeedsPro("") {
		t.Error("ubuntuKernelNeedsPro")
	}
}
