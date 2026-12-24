// SPDX-License-Identifier: AGPL-3.0-or-later

package render

import (
	"strings"
	"testing"

	"github.com/EpicMorg/enodia/internal/cve"
	"github.com/EpicMorg/enodia/internal/evaluate"
)

func TestUncoveredPackagesAreShown(t *testing.T) {
	a := evaluate.Assessment{UncoveredPackages: []cve.UncoveredPackage{{Package: "nginx", Version: "1.26.2-1~bookworm", Origin: "a<b"}}}
	if got := cveCount(a); got != "- (1 not covered)" {
		t.Errorf("without CVEs: %q", got)
	}
	a.CVEs = []cve.Finding{{Source: "nvd", CVEIDs: []string{"CVE-2024-1"}}}
	if got := cveCount(a); got != "1 (1 not covered)" {
		t.Errorf("with CVEs: %q", got)
	}
	var b strings.Builder
	writeCVEModalOverlay(&b, "x", "host", nil, a.UncoveredPackages)
	if !strings.Contains(b.String(), "<strong>nginx</strong> 1.26.2-1~bookworm") || !strings.Contains(b.String(), "(a&lt;b)") {
		t.Errorf("modal: %s", b.String())
	}
}
