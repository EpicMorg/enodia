// SPDX-License-Identifier: AGPL-3.0-or-later

package probe

import (
	"slices"
	"strings"
)

const aptOriginsMarker = "===ENODIA-APT-ORIGINS==="

// aptOriginsCommand is appended after a dpkg package list: which
// repository each installed version comes from. It needs no root.
//
//   - LC_ALL=C: apt translates these labels.
//   - timeout: about 1s for 2000 packages, but the whole SSH session shares
//     the target's one deadline, and losing the origins must never cost
//     the version. Cut-off output only leaves packages without an origin.
//   - awk drops every version that isn't installed (nginx.org alone lists
//     twenty), except libc6's, which parseAptOrigins needs.
const aptOriginsCommand = "; echo '" + aptOriginsMarker + "'" +
	"; { LC_ALL=C timeout 2 apt-cache policy; LC_ALL=C timeout 4 apt-cache policy $(dpkg-query -W -f='${Package}\\n' | sort -u); } 2>/dev/null" +
	` | awk '/^[^ ]/{p=$1;k=0;print;next} p=="Package"||p=="libc6:"{print;next} /^ \*\*\*/{k=1;print;next} /^     [^ ]/{k=0} k' 2>/dev/null || true`

// aptDistroOrigins is the Release file Origin of the distributions' own
// archives.
var aptDistroOrigins = []string{"Debian", "Debian Backports", "Ubuntu", "UbuntuESM", "UbuntuESMApps"}

// parseAptOrigins reads aptOriginsCommand's output into binary package ->
// repository Origin, for packages installed from somewhere other than the
// distribution only.
//
// A package whose installed version no configured repository lists is left
// out: confirmed live, that is what an outdated distribution package looks
// like (Ubuntu's archive keeps only the newest update), so "unknown" must
// not be read as "third-party".
//
// An internal mirror may carry its own Origin. Whatever repository offers
// libc6 is therefore the distribution too, and when none does there is
// nothing to tell a mirror from a third party by, so nothing is reported.
func parseAptOrigins(out string) map[string]string {
	origins := map[string]string{} // "<uri> <suite>/<component> <arch> Packages" -> Origin
	installed := map[string][]string{}
	distro := slices.Clone(aptDistroOrigins)
	anchored := false

	var pkg, file string
	inInstalled := false
	for line := range strings.Lines(out) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		if line[0] != ' ' {
			pkg, file, inInstalled = strings.TrimSuffix(line, ":"), "", false
			continue
		}
		fields := strings.Fields(line)
		if pkg == "Package files" {
			switch {
			case len(fields) < 2:
			case fields[0] == "release":
				for kv := range strings.SplitSeq(strings.TrimSpace(line)[len("release "):], ",") {
					if o, ok := strings.CutPrefix(kv, "o="); ok && o != "" {
						origins[file] = o
					}
				}
			case fields[0] == "origin":
				if origins[file] == "" { // a repository without an Origin: its host name
					origins[file] = fields[1]
				}
			default:
				file = strings.Join(fields[1:], " ")
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, " *** "):
			inInstalled = true
		case strings.HasPrefix(line, "        "): // a repository offering the version above
			o := origins[strings.Join(fields[1:], " ")]
			if o == "" {
				continue
			}
			if pkg == "libc6" {
				anchored = true
				distro = append(distro, o)
			}
			if inInstalled {
				installed[pkg] = append(installed[pkg], o)
			}
		default:
			inInstalled = false
		}
	}
	if !anchored {
		return nil
	}

	var third map[string]string
	for name, from := range installed {
		if slices.ContainsFunc(from, func(o string) bool { return slices.Contains(distro, o) }) {
			continue
		}
		if third == nil {
			third = map[string]string{}
		}
		third[name] = from[0]
	}
	return third
}

// rpmDistroVendors is the rpm VENDOR tag of the RHEL family, confirmed
// live on each one's own image. They are one set, not one per product: a
// host migrated between them keeps the old one's packages, which are
// rebuilds with the same versions.
var rpmDistroVendors = []string{"Red Hat, Inc.", "AlmaLinux", "Rocky Enterprise Software Foundation", "Oracle America", "CentOS"}

// thirdPartyRPMs keeps, out of package -> VENDOR, the packages some other
// party built: EPEL ("Fedora Project"), Remi, nginx.org. A package without
// a vendor is left out. On a distribution whose own glibc isn't from
// rpmDistroVendors (RED OS) nothing is known about its vendor tags, so
// nothing is reported.
func thirdPartyRPMs(vendors map[string]string) map[string]string {
	if !slices.Contains(rpmDistroVendors, vendors["glibc"]) {
		return nil
	}
	var third map[string]string
	for name, v := range vendors {
		if slices.Contains(rpmDistroVendors, v) {
			continue
		}
		if third == nil {
			third = map[string]string{}
		}
		// Remi's tag goes on: "Remi's RPM repository <https://...> #...".
		v, _, _ = strings.Cut(v, " <")
		third[name] = v
	}
	return third
}
