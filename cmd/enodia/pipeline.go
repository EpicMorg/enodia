// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/EpicMorg/enodia/internal/collect"
	"github.com/EpicMorg/enodia/internal/config"
	"github.com/EpicMorg/enodia/internal/cve"
	"github.com/EpicMorg/enodia/internal/cvestate"
	"github.com/EpicMorg/enodia/internal/evaluate"
	"github.com/EpicMorg/enodia/internal/inventory"
	"github.com/EpicMorg/enodia/internal/probe"
	"github.com/EpicMorg/enodia/internal/render"
	"github.com/EpicMorg/enodia/internal/resolver"
)

// warnPrinter adapts the Warn(string) callback shape used across
// internal/config, internal/resolver and (via targetWarnPrinter)
// internal/collect to one command's stderr.
func warnPrinter(cmd *cobra.Command) func(string) {
	return func(msg string) { fmt.Fprintln(cmd.ErrOrStderr(), "warning:", msg) }
}

func targetWarnPrinter(cmd *cobra.Command) func(probe.Target, string) {
	w := warnPrinter(cmd)
	return func(t probe.Target, msg string) { w(t.ID + ": " + msg) }
}

// collectObservations loads the config from --config and probes every
// target. Shared by `collect` (which just writes the result) and
// loadInventory (which wraps it in an inventory.File for `check`/`export`).
func collectObservations(ctx context.Context, cmd *cobra.Command) (*config.Config, []probe.Observation, error) {
	path, err := config.Locate(configFlag)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, nil, err
	}
	targets, err := cfg.Build(warnPrinter(cmd))
	if err != nil {
		return nil, nil, err
	}

	observations := collect.Run(ctx, targets, collect.Options{
		Concurrency: cfg.Defaults.Concurrency,
		Retries:     cfg.Defaults.Retries,
		Backoff:     time.Duration(cfg.Defaults.Backoff),
		Warn:        targetWarnPrinter(cmd),
	})
	return cfg, observations, nil
}

// loadInventory returns the inventory to assess: read from fromPath if set,
// otherwise a fresh collect run. Per D4, the no-`--from` path is the same
// two phases (collect, then evaluate) composed in one process, not a second
// code path.
func loadInventory(ctx context.Context, cmd *cobra.Command, fromPath string) (*inventory.File, error) {
	if fromPath != "" {
		f, err := os.Open(fromPath)
		if err != nil {
			return nil, fmt.Errorf("opening %s: %w", fromPath, err)
		}
		defer f.Close()
		return inventory.Read(f)
	}

	_, observations, err := collectObservations(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return &inventory.File{
		Header: inventory.Header{
			Kind:          "inventory",
			SchemaVersion: inventory.SchemaVersion,
			CollectedAt:   time.Now().UTC(),
			Tool:          "enodia/" + buildVersion,
		},
		Observations: observations,
	}, nil
}

// newLiveResolver builds the resolver check/export use against the real
// lifecycle data sources, with an on-disk cache when one is available.
//
// check and export call through the buildResolver variable rather than this
// function directly, so tests can substitute a resolver wired to a fake
// Source instead of the real endoflife.date/GitHub endpoints.
var buildResolver = newLiveResolver

func newLiveResolver(cmd *cobra.Command) *resolver.Resolver {
	var cache *resolver.Cache
	if dir, err := resolver.DefaultCacheDir(); err == nil {
		cache = &resolver.Cache{Dir: dir, TTL: 24 * time.Hour}
	} else {
		warnPrinter(cmd)(fmt.Sprintf("lifecycle cache disabled: %v", err))
	}
	// GITHUB_TOKEN follows the same convention gh/goreleaser/Actions itself
	// use — an optional bump from GitHub's unauthenticated 60/hour cap to
	// 5000/hour, not a new credential concept of enodia's own.
	res := resolver.New(cache, os.Getenv("GITHUB_TOKEN"))
	res.Warn = warnPrinter(cmd)
	return res
}

// assess evaluates every observation in inv against its product's lifecycle
// calendar (via res), per policy, as of inv's own collection time — D8
// forbids reaching for time.Now() here. cveIndex may be nil (no
// cve.bdu.path configured, or --config wasn't passed at all — see
// loadCVEIndex), in which case every Assessment's CVEs stays empty, the
// same "fact simply not available" shape ReasonNoResolver already uses for
// lifecycle data.
func assess(ctx context.Context, inv *inventory.File, policy evaluate.Policy, res *resolver.Resolver, cveIndex *cve.Index) []evaluate.Assessment {
	asOf := inv.Header.CollectedAt
	out := make([]evaluate.Assessment, 0, len(inv.Observations))
	for _, o := range inv.Observations {
		ref := probe.ResolverFor(o)
		var cycles []resolver.Cycle
		var resolveErr error
		if ref.Type != "" {
			cycles, resolveErr = res.Resolve(ctx, ref)
			// Evaluate only sees ReasonResolverError, not why — the actual
			// error (rate limit, DNS, a corrupt calendar) would otherwise be
			// invisible to whoever is staring at "resolver_error" in the
			// table with no way to tell those apart.
			if resolveErr != nil && res.Warn != nil {
				res.Warn(fmt.Sprintf("resolving lifecycle for %s (%s:%s): %v", o.Product, ref.Type, ref.ID, resolveErr))
			}
		}

		var findings []cve.Finding
		cveProduct, cveVersion, edition, ok := cve.Subject(o.Product, o.Version, o.Extra)
		if ok {
			findings = cveIndex.Lookup(cveProduct, cveVersion, edition)
		}
		pkgQuery := cve.PackageQuery{
			Product: o.Product, Version: o.Version, Packages: o.Packages, Modules: o.Modules, Origins: o.Origins, Extra: o.Extra,
		}
		findings = append(findings, cveIndex.LookupPackages(pkgQuery)...)

		out = append(out, evaluate.Evaluate(evaluate.Input{
			Observation: o,
			Resolver:    ref,
			Cycles:      cycles,
			ResolveErr:  resolveErr,
			CVEFindings: findings,

			UncoveredPackages: cveIndex.UncoveredPackages(pkgQuery),

			OpenCVEs:  cveIndex.OpenCVEs(findings),
			CVEScopes: cveIndex.CoveredScopes(cveProduct, cveVersion, pkgQuery),
		}, asOf, policy))
	}
	return out
}

// loadCVEIndex returns the merged BDU/NVD/Debian/OVAL/Alpine and vendor vulnerability index
// the active config's cve.*.path entries name, or nil if none is
// configured — the normal case for most installs. "The active
// config" is the same file collection itself uses (config.Locate:
// --config, $ENODIA_CONFIG, then the default search paths), not only an
// explicit --config. D30 first required the flag, and in practice that silently
// dropped the cve block of the very file the run's targets came from —
// every auto-located or $ENODIA_CONFIG setup (serve under systemd or
// Docker, /etc/enodia) showed no CVEs with no hint why (see
// docs/DECISIONS.md D34). No config found at all is not an error here:
// `check --from` legitimately runs without one.
func loadCVEIndex(cmd *cobra.Command) (*cve.Index, error) {
	path, err := config.Locate(configFlag)
	if errors.Is(err, config.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}

	warn := warnPrinter(cmd)
	cacheDir, cacheErr := cve.DefaultCacheDir()
	if cacheErr != nil {
		warn(fmt.Sprintf("cve cache disabled: %v", cacheErr))
	}

	var idx *cve.Index
	if bduPath, ok := cfg.BDUPath(); ok {
		bduIdx, err := loadOneCVESource(bduPath, cacheDir, cacheErr, cve.LoadBDU, cve.LoadBDUCached, warn)
		if err != nil {
			return nil, err
		}
		idx = cve.MergeIndex(idx, bduIdx)
	}
	if nvdPath, ok := cfg.NVDPath(); ok {
		nvdIdx, err := loadOneCVESource(nvdPath, cacheDir, cacheErr, cve.LoadNVD, cve.LoadNVDCached, warn)
		if err != nil {
			return nil, err
		}
		idx = cve.MergeIndex(idx, nvdIdx)
	}
	if debianPath, ok := cfg.DebianPath(); ok {
		debianIdx, err := cve.LoadDebianTracker(debianPath)
		if err != nil {
			return nil, err
		}
		idx = cve.MergeIndex(idx, debianIdx)
	}
	if ovalPath, ok := cfg.OVALPath(); ok {
		ovalIdx, err := loadOneCVESource(ovalPath, cacheDir, cacheErr, cve.LoadOVAL, cve.LoadOVALCached, warn)
		if err != nil {
			return nil, err
		}
		idx = cve.MergeIndex(idx, ovalIdx)
	}
	if alpinePath, ok := cfg.AlpinePath(); ok {
		alpineIdx, err := cve.LoadAlpineSecdb(alpinePath)
		if err != nil {
			return nil, err
		}
		idx = cve.MergeIndex(idx, alpineIdx)
	}
	for _, vendor := range []struct {
		path func() (string, bool)
		load func(string) (*cve.Index, error)
	}{
		{cfg.MariaDBPath, cve.LoadMariaDB},
		{cfg.AtlassianPath, cve.LoadAtlassian},
		{cfg.PostgreSQLPath, cve.LoadPostgreSQL},
		{cfg.NginxPath, cve.LoadNginx},
	} {
		if p, ok := vendor.path(); ok {
			vendorIdx, err := vendor.load(p)
			if err != nil {
				return nil, err
			}
			idx = cve.MergeIndex(idx, vendorIdx)
		}
	}
	return idx, nil
}

// loadOneCVESource loads a single configured source (BDU or NVD), going
// through its own on-disk cache unless DefaultCacheDir itself failed
// (cacheErr non-nil, already warned about by the caller).
func loadOneCVESource(
	sourcePath, cacheDir string, cacheErr error,
	load func(string) (*cve.Index, error),
	loadCached func(string, string, func(string)) (*cve.Index, error),
	warn func(string),
) (*cve.Index, error) {
	if cacheErr != nil {
		return load(sourcePath)
	}
	return loadCached(sourcePath, cacheDir, warn)
}

const stateFlagUsage = "file remembering when each CVE was first seen and what was last known about a target that doesn't answer"

// openState opens the --state file, or returns nil when none was given.
func openState(path string) (*cvestate.State, error) {
	if path == "" {
		return nil, nil
	}
	return cvestate.Open(path)
}

// worstSeverity is the max OverallSeverity across every assessment.
func worstSeverity(assessments []evaluate.Assessment) evaluate.Severity {
	worst := evaluate.SeverityNone
	for _, a := range assessments {
		worst = evaluate.Max(worst, a.OverallSeverity())
	}
	return worst
}

// buildReport wraps an evaluated inventory as the input every internal/render
// output function shares.
func buildReport(inv *inventory.File, assessments []evaluate.Assessment) render.Report {
	return render.Report{
		GeneratedAt:  time.Now().UTC(),
		AsOf:         inv.Header.CollectedAt,
		Tool:         "enodia/" + buildVersion,
		Observations: inv.Observations,
		Assessments:  assessments,
	}
}

// severityExitCode maps a worst-case severity onto the exit codes
// docs/ROADMAP.md reserves for policy findings ("3+"), kept clear of 1
// (internal error) and 2 (bad arguments).
func severityExitCode(s evaluate.Severity) int {
	switch s {
	case evaluate.SeverityFail:
		return 4
	case evaluate.SeverityWarn, evaluate.SeverityInfo:
		return 3
	default:
		return 0
	}
}
