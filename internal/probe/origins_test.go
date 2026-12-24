// SPDX-License-Identifier: AGPL-3.0-or-later

package probe

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"
)

// <product>_<version>_origins.txt are the probe commands' full output, run
// as an unprivileged user in debian:bookworm and ubuntu:24.04 with
// nginx.org's repository added and nginx held at 1.26.2, and in
// almalinux:9 with EPEL, Remi and nginx.org.
func TestDebianProbeReadsOrigins(t *testing.T) {
	addr, fp := sshTestServer(t, "probeuser", "probepass", nil, map[string]string{
		debianProbeCommand: loadDebianFixture(t, "debian_bookworm_origins.txt"),
	})
	obs, err := debianProbe{}.Probe(context.Background(), debianTestTarget(addr, fp))
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if want := map[string]string{"nginx": "nginx"}; !maps.Equal(obs.Origins, want) {
		t.Errorf("Origins = %v, want %v", obs.Origins, want)
	}
	if obs.Packages["nginx"] != "1.26.2-1~bookworm" {
		t.Errorf("nginx = %q", obs.Packages["nginx"])
	}
}

func TestUbuntuProbeReadsOrigins(t *testing.T) {
	raw := loadUbuntuFixture(t, "ubuntu_24.04_origins.txt")
	// The image's dpkg is an update behind, so no repository lists its
	// version: it must stay the distribution's.
	if !strings.Contains(raw, "dpkg:\n *** 1.22.6ubuntu6.6 100\n        100 /var/lib/dpkg/status\n") {
		t.Fatal("fixture no longer has a package without a repository")
	}
	addr, fp := sshTestServer(t, "probeuser", "probepass", nil, map[string]string{ubuntuProbeCommand: raw})
	obs, err := ubuntuProbe{}.Probe(context.Background(), ubuntuTestTarget(addr, fp))
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if want := map[string]string{"nginx": "nginx"}; !maps.Equal(obs.Origins, want) {
		t.Errorf("Origins = %v, want %v", obs.Origins, want)
	}
}

func TestRPMProbeReadsOrigins(t *testing.T) {
	p := osReleaseFamilyProbe{product: "almalinux", match: osReleaseIDEquals("almalinux"), packages: packagesRPM}
	addr, fp := sshTestServer(t, "probeuser", "probepass", nil, map[string]string{
		"cat /etc/os-release 2>/dev/null" + packagesCommand(packagesRPM): loadOSReleaseFixture(t, "almalinux_9_origins.txt"),
	})
	obs, err := p.Probe(context.Background(), Target{
		ID: "x", Product: "almalinux", Address: addr,
		Creds: Credentials{Username: "probeuser", Password: "probepass"},
		TLS:   TLSSettings{PinSHA256: []string{fp}}, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	for pkg, want := range map[string]string{
		"htop": "Fedora Project", "nginx": "NGINX Packaging", "php83": "Remi's RPM repository",
		"glibc": "", "epel-release": "", // built by AlmaLinux itself
	} {
		if got := obs.Origins[pkg]; got != want {
			t.Errorf("Origins[%q] = %q, want %q", pkg, got, want)
		}
	}
	if len(obs.Origins) != 7 {
		t.Errorf("got %d third-party packages, want 7: %v", len(obs.Origins), obs.Origins)
	}
}

func TestParseAptOriginsMirrorsAndUnknown(t *testing.T) {
	const files = "Package files:\n" +
		" 100 /var/lib/dpkg/status\n     release a=now\n" +
		" 500 http://mirror.example/debian trixie/main amd64 Packages\n     release o=corp-mirror,a=stable\n     origin mirror.example\n" +
		" 500 http://flat.example/apt ./ Packages\n     release c=\n     origin flat.example\n" +
		"Pinned packages:\n"
	const pkgs = "bash:\n *** 5.2 500\n        500 http://mirror.example/debian trixie/main amd64 Packages\n" +
		"tool:\n *** 1.0 500\n        500 http://flat.example/apt ./ Packages\n        100 /var/lib/dpkg/status\n" +
		"both:\n *** 1.0 500\n        500 http://flat.example/apt ./ Packages\n        500 http://mirror.example/debian trixie/main amd64 Packages\n" +
		"local:\n *** 1.0 100\n        100 /var/lib/dpkg/status\n"
	// Only a newer libc6 than the installed one is in the mirror.
	const libc = "libc6:\n     2.42 500\n        500 http://mirror.example/debian trixie/main amd64 Packages\n *** 2.41 100\n        100 /var/lib/dpkg/status\n"

	if got, want := parseAptOrigins(files+pkgs+libc), map[string]string{"tool": "flat.example"}; !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := parseAptOrigins(files + pkgs); got != nil {
		t.Errorf("without a repository offering libc6 got %v, want nil", got)
	}
	if got := parseAptOrigins(""); got != nil {
		t.Errorf("empty output: got %v", got)
	}
}

func TestThirdPartyRPMsUnknownDistribution(t *testing.T) {
	if got := thirdPartyRPMs(map[string]string{"glibc": "Some Vendor", "nginx": "NGINX Packaging"}); got != nil {
		t.Errorf("got %v, want nil", got)
	}
	// A host migrated from CentOS keeps some of its packages.
	if got := thirdPartyRPMs(map[string]string{"glibc": "AlmaLinux", "zlib": "CentOS"}); got != nil {
		t.Errorf("got %v, want nil", got)
	}
}

// One source package's binaries can come from both sides.
func TestParseDpkgSourcePackagesMixedOrigins(t *testing.T) {
	third := map[string]string{"libpq5": "apt.postgresql.org", "pg-a": "apt.postgresql.org", "pg-b": "apt.postgresql.org"}
	for _, out := range []string{
		"ii \tpg\t15.1\tlibpq5\nii \tpg\t16.0\tpg-doc\n",
		"ii \tpg\t16.0\tpg-doc\nii \tpg\t15.1\tlibpq5\n",
	} {
		pkgs, origins := parseDpkgSourcePackages(out, third)
		if pkgs["pg"] != "16.0" || len(origins) != 0 {
			t.Errorf("mixed: got %v, %v", pkgs, origins)
		}
	}
	pkgs, origins := parseDpkgSourcePackages("ii \tpg\t18.1\tpg-a\nii \tpg\t17.1\tpg-b\n", third)
	if pkgs["pg"] != "17.1" || origins["pg"] != "apt.postgresql.org" {
		t.Errorf("third-party: got %v, %v", pkgs, origins)
	}
}
