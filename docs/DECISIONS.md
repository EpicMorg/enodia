# Architecture decisions

Settled decisions and the reasoning behind them. Written down so they do not
have to be re-argued, and so that reopening one is a deliberate act rather than
an accident.

Format: what was decided, why, and what it rules out.

---

## D1 — Go, not Python or C#

**Decided.** Go 1.26.

Distribution drives this. The target audience runs infrastructure inside closed
networks: copying one static binary to a jump host is the difference between
"can deploy" and "cannot". A container from `scratch` is ~15 MB against ~150 MB
for a Python image. Cross-compiling for Windows is one environment variable.

A tool carrying admin tokens to Vault and vCenter also benefits from a small
dependency tree.

**Rules out:** dynamic plugin loading, rich reflection-based config binding.
Both were considered and neither is needed — see D2.

**Cost accepted:** slower to write than Python for the author; YAML and JSON
handling is more verbose.

---

## D2 — Probes are compiled-in Go types, not a YAML DSL

**Decided.** One product, one Go file, explicit registration in `registry.go`.

Every vendor API differs. The declarative vocabulary in the original prototype
only looked general because it had been fitted to the fifty services that
happened to be on hand; the first vendor outside that set breaks it.

Encoding vendor knowledge in code means an `if` is just an `if`, readable and
debuggable, instead of a conditional expressed in YAML.

Registration is explicit rather than `init()`-based so `registry.go` reads as a
table of contents and a pull request adding a product shows up in the diff.

**Rules out:** users adding products without a release. Mitigated by D3.

**Cost accepted:** fixing a probe requires a release. Mitigated by a fast
release pipeline and by the generic probe as a stopgap.

---

## D3 — The generic probe exists and is frozen

**Decided.** `product: generic` accepts a parser spec from user config:
`json` / `xml` / `header` / `plaintext` / `regex`, plus `clean_regex`.

Every organisation has an in-house system that will never get a dedicated
probe. Without an escape hatch those users are blocked on a maintainer.

**The vocabulary does not grow.** No conditionals, no loops, no chained
requests, no variable capture, no templating. A target needing any of those
needs Go code.

This is the boundary that keeps the project from becoming an interpreter
implemented in YAML — the failure mode of Ansible-style tooling, and the reason
the escape hatch is deliberately second-class rather than the main mechanism.

---

## D4 — Collection and evaluation are separate phases

**Decided.** `collect` → `inventory.jsonl` → `evaluate` → assessment → render.

The host that can reach Jira, Vault and vCenter usually has no internet access.
The lifecycle calendars are on the internet. A single-phase design is stuck.

```
enodia collect -c config.yaml -o inventory.jsonl   # inside, no internet
enodia check --from inventory.jsonl                # outside, no access to services
```

`check` without `--from` is just the two phases composed in one process — not a
second code path. Duplicated logic between them means the split is wrong.

**Consequence:** the inventory is a first-class artefact with a schema and a
version, not an in-memory intermediate.

---

## D5 — Inventory format is JSON Lines

**Decided.** One JSON object per line: a header, then observations.

`cat contour-a.jsonl contour-b.jsonl` produces a valid third file. Estates split
across isolated networks need exactly this. Streams without loading everything
into memory; `jq` and `grep` work line-wise.

Extra headers are tolerated on read; the earliest collection time wins, because
a merged inventory is only as fresh as its oldest part.

`schemaVersion` is checked on read. A future version is refused with advice to
upgrade rather than parsed optimistically.

**Cost accepted:** metadata has to live in a header line rather than a wrapping
object. Mildly ugly, worth it.

---

## D6 — Three orthogonal verdict axes, not one status

**Decided.**

| Axis | Values |
|---|---|
| Patch | `current` `behind` `ahead` `unknown` |
| Lifecycle | `active` `security` `eol` `unknown` |
| Newer branch | `latest` `newer` `newer_lts` `unknown` |

The motivating case: Confluence 10 LTS is current within its branch, actively
supported, and a newer major exists. Three independent facts, none derivable
from the others. Collapsing them loses the information the tool exists to
surface.

`ahead` is not exotic — release candidates and calendar lag produce it
routinely.

---

## D7 — Facts and judgement are separate types

**Decided.** `Observation` holds what was seen. `Assessment` holds what we
think about it. Severity is computed by a policy engine over facts.

JSON export therefore emits facts, and a consumer can apply their own policy.
Baking severity into the observation makes that impossible and forces everyone
into post-processing.

---

## D8 — Time is a parameter

**Decided.** Evaluation takes `asOf time.Time`. Nothing in the evaluation path
calls `time.Now()`.

Tests stay deterministic instead of turning red on their own a year from now.
There is no `--as-of` CLI flag today — `asOf` is always sourced internally,
never typed by a user — but taking it as a plain parameter here means adding
one later (e.g. "what dies before next budget year") would just be plumbing
a value through, not restructuring how time enters the evaluation path.

`check --from` takes `asOf` from the inventory header, so a month-old file is
not silently judged against today.

---

## D9 — Product is declared explicitly, probe verifies

**Decided.** `product: jira` in config selects the probe. The probe checks the
vendor's own identity field and fails with `ErrNotSupported` on mismatch.

Guessing the product from the response was rejected: an explicit config is
reviewable by eye, and pointing a Confluence URL at a Jira entry is a real typo
that should be caught rather than recorded as a wrong fact.

Atlassian products share one manifest endpoint, so one implementation is
registered once per product with a different expected `typeId`. Bitbucket still
reports `stash`.

Probes may fall back to self-identification when `product` is omitted.

---

## D10 — Transport belongs to the probe

**Decided.** `Probe(ctx context.Context, t Target) (Observation, error)`.
`Target` carries a raw address string; each probe parses it.

Redis reports its version through `INFO server`, PostgreSQL through
`SHOW server_version`, MySQL in the handshake packet *before* authentication,
SSH and SMTP in their banners. None of these are HTTP. An interface built
around `*http.Response` would need rewriting on the first one.

A shared `*http.Client` lives on `Target` as a deliberate concession — 90% of
probes are HTTP and connection pooling matters. Non-HTTP probes ignore it.

`context.Context` is mandatory because it is the only mechanism that cancels a
blocked TCP connection.

---

## D11 — Typed errors, retry in the runner

**Decided.** Sentinels: `ErrUnreachable`, `ErrAuth`, `ErrNotSupported`,
`ErrUnparseable`, `ErrSkipped`, `ErrInsecure`. Wrapped with `%w`.

Only `ErrUnreachable` is retried. A rejected token does not improve on the
second attempt, and repeating the request hammers production for nothing.

The distinction also tells the user whose problem it is: `ErrAuth` is their
token, `ErrUnparseable` is our bug — the vendor changed shape and an issue
should be filed.

Retry lives in `internal/collect` so every probe retries identically and no
probe can forget.

---

## D12 — HTTPS first, credentials never on plaintext by default

**Decided.**

Scheme resolution: explicit scheme wins. Absent, try `https` first, fall back to
`http`, warn either way. **Never probe `http` first** — the first request would
carry the credential in the clear, and the later redirect does not un-send it.

An `http://` target with credentials is an error unless
`allow_insecure_transport: true` is set on that service.

Redirects from `https` to `http` are refused: the credential is already on the
request by then.

Scheme discovery is a separate `config resolve` command, not something that runs
every time. It runs without credentials.

---

## D13 — TLS is a structure, not a boolean

**Decided.** Three levels, in descending order of correctness:

1. `ca_file` — a corporate CA bundle. Common and correct; most closed estates
   run their own PKI.
2. `pin_sha256` — pinned leaf fingerprint. Verification without trusting a CA.
3. `insecure: true` — last resort.

`insecure` warns on every run, not only during validation, because it has a
habit of being added "temporarily" and living for years. The flag travels into
the observation, so reports double as a fleet-wide TLS audit.

There is no global `--insecure`. Per service only.

---

## D14 — No built-in web server in the MVP

**Decided.** `export --format html` writes one self-contained file. nginx serves
it; cron or a systemd timer regenerates it.

A refresh button that polls the whole fleet on every click is a self-inflicted
denial of service against your own production. Collection runs on a schedule;
HTTP only ever reads a finished snapshot.

If `serve` is added later, the same rule holds: a ticker goroutine collects, and
handlers read a snapshot pointer. No polling on request, ever.

**Also ruled out:** hosted SaaS. Custody of other organisations' infrastructure
credentials is an unacceptable liability for a one-person project, and the
agent-in-the-network variant is a supply-chain vector any competent security
reviewer would reject.

---

## D15 — Containers run per invocation, not as daemons

**Decided.** `docker run --rm ... check --output /out/index.html`.

`docker exec` into a long-lived container requires a `sleep infinity` process
that does nothing 23 hours a day, and silently stops producing output if the
container dies.

Entry point is the binary, so `docker run` arguments reach the CLI directly.
Runs as a non-root user. Output is written to a temporary file and renamed, so
nginx never serves a half-written page.

---

## D16 — AGPL-3.0-or-later plus a CLA

**Decided.**

AGPL §13 covers the network case, which matters because the tool is intended to
serve HTML over a domain. `-or-later` avoids locking the project into v3
permanently.

The CLA grants the right to relicense under any terms, including proprietary —
without that clause dual licensing is impossible and a commercial licence cannot
be offered. A DCO does not do this.

**This has a deadline.** Once an external contribution is merged without a CLA,
the right is gone and cannot be recovered retroactively.

Known cost: some contributors consider AGPL+CLA asymmetric, and it costs a few
of them. The alternative — pure AGPL, no CLA — permanently forecloses
commercial licensing. There is no third option.

BSL and Elastic License were rejected: not OSI-approved, therefore blocked by
some corporate policies and absent from distribution repositories, which matters
for a tool meant to be installed *inside* corporate networks.

---

## D17 — Cosign keyless signing, install script on raw GitHub (container publishing later moved out entirely — see "Revisited" below)

**Decided.** `.goreleaser.yaml` (v2 schema, verified against
`goreleaser.com/static/schema.json` and goreleaser's own production config
rather than assumed).

**Signing is cosign keyless (Sigstore), not a GPG key.** The CI job's GitHub
OIDC token *is* the signing identity — nothing is generated, stored as a
repository secret, or can leak. Verification is
`cosign verify-blob --certificate-identity-regexp` against the public
transparency log, not a key someone has to fetch and trust first. The
checksums file is signed once rather than every archive individually; the
pushed container is signed the same way, against its digest.

**Container multi-arch build is `dockers_v2`, not `dockers` + `docker_manifests`.**
Upstream marks `dockers_v2`'s name provisional — it becomes plain `dockers`
in goreleaser v3 — but it is the actively maintained path (goreleaser
releases itself with it) and needs one block instead of one per architecture
plus a manifest-merge step. `dockerfile.md`'s own build-context contract
(`$TARGETPLATFORM/<binary>`) is why `Dockerfile` looks the way it does: a
`scratch` image that only copies a CA bundle and the pre-built binary,
never a Go build — goreleaser already cross-compiled every target, and
compiling again in the container would silently make cross-compilation
pointless and slow every release down.

**The GitHub Action wrapper (`action.yml`) is a second, separate Dockerfile**
(`action.Dockerfile`) that *does* build from source and keeps a shell.
`Dockerfile` has neither, on purpose (D15's non-daemon, minimal-surface
container), and `action.yml`'s entrypoint needs `sh -c` to turn its single
`args` string input into argv. Reusing the release image would need a
version-synced `image:` pin updated on every tag; building from source on
each Action run is slower per-invocation but has no moving parts to get out
of sync.

**The install script needs no dedicated host.** `curl -sSL
https://raw.githubusercontent.com/EpicMorg/enodia/master/install.sh | sh`
already satisfies "served from a path, never the site root, never
User-Agent-dependent": raw.githubusercontent.com serves the literal file
identically to every client, with no server-side logic at all. All OS/arch
decisions happen inside the script via `uname`, not on a server.

**Rules out:** GPG-based release signing (a private key to generate, rotate,
and protect becomes part of the project's own attack surface — precisely
what D12/D13's TLS handling and D16's licensing already went out of their
way to avoid taking on elsewhere). A dedicated install domain (one more
thing to register, host, keep TLS current on, and go stale if forgotten).

**Cost accepted:** `dockers_v2` is explicitly provisional upstream and its
name will change; the config will need a rename (not a redesign) when
goreleaser v3 ships. The GitHub Action rebuilds enodia from source on every
invocation rather than reusing a published image.

**Revisited:** `release.yml`'s job now runs inside the user's own
`ghcr.io/epicmorg/debian:trixie-develop` image via `jobs.<id>.container:`, not bare
`ubuntu-latest` with `apt-get install mingw-w64`. That image already
carries Go, mingw-w64 (windows/amd64 and windows/386's resource icons —
see ROADMAP.md's Windows resource embedding entry), and llvm-mingw
(windows/arm64's, which Debian's own mingw-w64 package cannot produce at
all), so this is what actually gets real tagged releases the arm64 icon,
not just local/manual runs. It is a sibling-container setup, not
docker-in-docker: the job's container bind-mounts the runner's existing
`/var/run/docker.sock` and talks to it directly, the same daemon the
runner itself would have used — confirmed live, no `--privileged` needed,
because the image already runs as root by default. The image ships no
`docker` CLI or buildx plugin at all, so those get `apt-get install`ed as
an explicit step; everything else (`docker/setup-qemu-action`,
`setup-buildx-action`, `sigstore/cosign-installer`, `docker/login-action`,
`goreleaser-action`) is unchanged, since JS actions running inside a
`container:` job is itself a well-supported, ordinary GitHub Actions
feature, not something specific to this setup.

Release now fires only for a tag actually reachable from `origin/master`
(`git merge-base --is-ancestor`), not merely one shaped like a release tag
pushed from anywhere — the `on.push.tags` glob alone can express the
tag's shape but not where it came from.

Tags became `MAJOR.MINOR.PATCH+BUILD` with no `v` prefix (e.g. `1.2.3+4`),
not the originally-requested `MAJOR.MINOR.PATCH.BUILD`: confirmed live
that goreleaser hard-fails release ("invalid semantic version") on a
literal four-dot tag unless `--skip=validate` is passed — and that flag
also disables goreleaser's dirty-worktree check, which is not something to
run permanently in a release pipeline just to tolerate one tag's shape.
`+BUILD` is valid semver build metadata and parses cleanly with no skip
flags at all; `.Version` renders as the full `1.2.3+4` string, which
Makefile's `VERSION_CSV` now parses into all four FILEVERSION components
(a three-part tag, or none at all, still falls back the way it always
did). The one place this "+" needed handling rather than just working: an
OCI/Docker tag reference flatly disallows the character (confirmed:
`docker tag foo:1.2.3+4` — "invalid reference format"), so
`dockers_v2.tags` renders it through goreleaser's `replace` template
function first; the `org.opencontainers.image.version` annotation keeps
the raw `+4` since annotations carry no such restriction and losing it
there would be a pointless loss of information.

**Verified, and what wasn't:** the docker-socket mount, installing
`docker.io`/`docker-buildx` inside the image, goreleaser accepting
`1.2.3+4` tags (both with and without a `v` prefix) with no skip flags,
`VERSION_CSV`'s four-part extraction, and the `replace` template function
itself (via a real local archive-name build) were all exercised directly.
An actual push to `ghcr.io/epicmorg/enodia` or a real GitHub Release
creation were not — reproducing those locally needs real credentials
against the project's live infrastructure, which is not something to fake
one's way into just to finish testing a workflow file.

**Revisited: the same image also pushes to Docker Hub and Quay,** not
GHCR alone. Unlike GHCR, neither piggybacks on `GITHUB_TOKEN` — both need
real, separately-minted credentials, which live as org-level (not
repo-level) GitHub secrets (`DOCKER_SERVER_LOGIN`/`DOCKER_SERVER_KEY`,
`QUAY_SERVER_LOGIN`/`QUAY_SERVER_KEY`/`QUAY_SERVER_URL`) this repo
consumes but doesn't mint or rotate. `QUAY_SERVER_URL` is templated into
`dockers_v2.images` via `{{ .Env.QUAY_SERVER_URL }}` (passed through from
the secret in `release.yml`'s `goreleaser-action` step) rather than a
literal `quay.io`, since that org-level value, not this repo, is the
source of truth for which Quay host is actually in use. Verified live
(without pushing): a real local multi-arch `docker buildx` build via
`goreleaser release --snapshot --skip=sign` (snapshot mode already implies
`--skip=publish`) produced correctly tagged `amd64`/`arm64` manifests for
all three registries, confirming the template resolves before ever
touching real registry credentials.

**Revisited: the release image (`ghcr.io/epicmorg/enodia`) moved off
`scratch` onto the user's own house image, dropped arm64, and runs as
root.** Decided by direct instruction, not a technical failure of the
scratch approach — D15's non-daemon, minimal-attack-surface reasoning
still holds in general, this is a deliberate one-off preference for this
project's own published image. `Dockerfile` now builds `FROM
ghcr.io/epicmorg/debian:trixie-light`.

An intermediate version of this installed `nfpms`' own `.deb` output via
apt instead of copying the binary directly, reasoning that
`build/nfpm/preinstall.sh`'s fixed enodia uid/gid 1337 (there so
bind-mounted `/etc/enodia`/`/opt/enodia`/`/var/enodia` line up across
every image this project ships) meant reusing `build/docker/Dockerfile`'s
own `.deb`-based install path would keep that guarantee, where a raw
binary copy would need to reimplement it by hand. That version worked —
verified live, including `dockers_v2.extra_files` (confirmed against
goreleaser's own JSON schema needed to get the freshly-built local
`.deb` into the docker build context at all, since only `builds`' own
per-platform binaries are staged there automatically) getting
`dist/enodia_linux_amd64.deb` in correctly — but was reverted the same
day by direct instruction: the user wants the raw binary (`COPY
$TARGETPLATFORM/enodia /usr/bin/enodia`, the same mechanism the original
scratch-based file already used) and the container running as root, not
a dedicated non-root user. The 1337-consistency reasoning above is real,
but it's `build/docker/Dockerfile`'s own concern (it does install the
`.deb`), not this file's — the two are separate images serving different
purposes, and this one no longer needs to match the other's uid scheme.
Confirmed live again post-revert: a full local `goreleaser release
--snapshot --skip=sign,publish` run builds the image correctly, it runs
as root (`id` → `uid=0(root)`), and a real config round-trips through
it (`config validate` → `OK`) the same as before.

arm64 was dropped rather than also wired up for the house image
(`dockers_v2.platforms` is now `linux/amd64` only) — by request, to keep
this one-off change small; `release.yml`'s `docker/setup-qemu-action`
step was removed too, since cross-arch buildx emulation has nothing left
to do once the runner's own architecture (amd64) is the only platform
being built. `build/docker/Dockerfile` (the hand-built, fetch-from-a-
published-release image) is unaffected by any of this — it already used
the house image, its own uid 1337, and already only ever needed the arch
the person running `docker build` happened to be on.

**Decided the same day: container publishing moved out of this repo
entirely,** into the user's `epicmorg/docker` repo — confirmed to
already be public (been running for years, at `linux/ecosystem/apps/`
in that repo's own layout, alongside Dockerfiles for several other
products this project's own probes cover — gitlab, mattermost, teamcity,
testrail, nginx, and more), which resolves the one open concern from
the paragraph this replaces: no promise to external, non-epicmorg users
gets broken, since the image stays public, just built by a different
repo's pipeline on its own schedule instead of this one's `goreleaser
release` run. `dockers_v2`/`docker_signs` were removed from
`.goreleaser.yaml` entirely — no container pipe exists in this repo's
release process anymore at all — along with every docker-specific step
in `release.yml` (docker CLI install, buildx/qemu setup, the three
registry logins, the docker socket mount) and the now-meaningless
`--skip=docker` flag in `develop.yml`/`pr.yml`'s own snapshot builds
(confirmed live: goreleaser accepts skipping a pipe that isn't
configured at all without complaint, but there is nothing left to name
there). `permissions.packages: write` dropped from `release.yml` too —
nothing left in that job pushes anywhere but the GitHub Release itself.

`build/docker/Dockerfile` was corrected before being handed off: it
installs the raw binary from the release archive (`enodia_linux_
${TARGETARCH}.tar.gz`, extracted with `tar`) rather than the `.deb`
via apt, and runs as root rather than a dedicated user, matching the
same two corrections made to the (now-deleted) root `Dockerfile` above.
Verified live: `docker build -f build/docker/Dockerfile build/docker`
against the real, already-published `1.0.0+0` release produced a
working image, running as root (`id` → `uid=0`), with a real config
round-tripping through it correctly.

That file (along with its `docker-compose.yml`/`Makefile`) has since
been removed from this repo entirely and relocated by the user into
[`EpicMorg/docker`'s `linux/ecosystem/apps/enodia`](https://github.com/EpicMorg/docker/tree/master/linux/ecosystem/apps/enodia)
— confirmed public. The published image address doesn't change
(`epicmorg/enodia`, tags `latest`/`1`/the exact version, across GHCR,
Docker Hub, and Quay, same as before this decision) — only which repo's
pipeline builds and pushes it does. README's install section keeps its
`docker run` example, now noting the Dockerfile lives in that monorepo
rather than claiming this repo's own release pipeline keeps it current.

**Also found and fixed in the same session, unrelated to the image
change itself:** `secrets.env`'s values were shell-quoted
(`KEY="value"`), which `bash source` strips but Docker's `--env-file`
(and Compose's `env_file:`) does not — confirmed live that loading it via
`--env-file` left the literal quote characters *inside* each environment
variable's value, which then corrupted the YAML `enodia.yaml` produces
after `${VAR}` interpolation substitutes them in
(`internal/config.Interpolate` runs before `yaml.Decode`, so a
quote-poisoned substitution becomes a genuine parse error, not merely a
wrong value) — reproduced the user's exact reported error
(`yaml: line 4: did not find expected key`) this way, then confirmed the
fix (`KEY=value`, no quotes) resolves it. This was mistaken at first for
a stale, un-bind-mounted Docker volume (`build/docker/docker-compose.yml`
does have that separate, real gap too — no `volumes:` mapping for
`/etc/enodia` at all, so it runs on an anonymous volume unless one is
added — but that wasn't what actually produced this particular error).

---

## D18 — CVE correlation via OSV.dev is deferred

**Decided (for now).** Not implemented. The roadmap bullet stays on the
"Later" list, blocked pending a workable data source — reopening this needs
a new source or mapping, not just picking the work back up.

OSV.dev's documented, stable query surface (`POST /v1/query`: package +
ecosystem + version) is built for language package registries (npm, PyPI,
Go, Maven, ...) and Linux distro package managers (Debian, Alpine, ...).
Neither shape fits what enodia's probes report, checked against the live
API rather than assumed:

- Atlassian products (jira/confluence/bitbucket/bamboo) have zero coverage:
  they are not open source, so there is no ecosystem entry point at all.
  Confirmed by looking up a real, well-known CVE directly by ID —
  CVE-2023-22515, the 2023 Confluence broken-access-control RCE — which
  returns 404, not found.
- mysql/postgresql/redis/ssh (openssh) are open source, but the version a
  probe reports is the upstream one (e.g. "7.4.11"), not the
  distro-packaged version OSV's Debian/Alpine ecosystem entries key on
  (e.g. "5:7.0.15-1", carrying an epoch and a packaging revision).
  Comparing one against the other is not merely imprecise: Debian version
  ordering sorts on epoch first, so a bare upstream version (implicit epoch
  0) sorts below any entry with a nonzero epoch regardless of what the
  actual numbers are — every "fixed in this version" range would look
  unfixed. Confirmed concretely: CVE-2024-31449 (a real Redis Lua-sandbox
  RCE) exists in OSV, but its clean range data is keyed by git commit, not
  version; the only version numbers present live in a
  `database_specific.extracted_events` field that is explicitly outside
  OSV's stable schema, CPE-derived, and visibly noisy (an
  `"introduced": "7.4.0-NA"` entry among them).

**Rules out:** wiring `product + probed version` straight into `/v1/query`
as the roadmap bullet originally imagined. For every probe enodia has
today, that would either always return empty (Atlassian) or risk a wrong
verdict (the distro-ecosystem epoch mismatch) — exactly the failure mode
D6/D7 already exist to prevent, applied to a new axis: "has a known CVE" vs
"we know nothing about CVEs for this" must not collapse into each other.

**Revisited and reconfirmed** after being asked to check
`github.com/google/osv-scanner/v2/pkg/osvscanner` and cve.org as possible
ways around this:

- `osvscanner.DoScan`/`DoContainerScan` take lockfile paths, directories or
  a container image — a dependency-manifest scanner, not a
  product-plus-version lookup. The client it uses underneath,
  `osv.dev/bindings/go/osvdev`, is a typed wrapper over the same
  `POST /v1/query` already tested above; it adds no version-matching logic
  of its own, so it inherits the same problem.
- cve.org is the CNA registry a CVE ID's canonical text comes from — it
  carries no machine-checkable affected-version ranges at all. That
  matching layer is exactly what OSV/NVD exist to add on top of it, so it
  does not change the picture either.
- The epoch problem was re-verified live and turned out sharper than
  originally stated: querying OSV's `Debian` ecosystem for `redis` with an
  impossible version (`999.999.999`, chosen to be obviously unaffected by
  anything) still returned 99 findings — every single Debian-ecosystem
  Redis record OSV has. `DEBIAN-CVE-2013-0178` fixed at `2:2.6.0-1`
  illustrates why: Debian orders by epoch first, `999.999.999` carries an
  implicit epoch of 0, and `0 < 2` regardless of what follows — so *any*
  bare upstream version any enodia probe could ever report reads as
  "still affected" by that record. This is not a rare edge case in the
  data; it is how the comparison always behaves once a record's fixed
  version carries a nonzero epoch. Querying with `ecosystem: ""` is worse,
  not better: it returns results (171 of them, for the same impossible
  version) by matching on package name across every ecosystem at once,
  without applying a real version filter at all.

**Cost accepted:** the roadmap bullet stays unimplemented, and the bar to
reopen it is now confirmed higher than "use OSV's official Go client
instead of raw HTTP" — that path is closed, not merely untried. Revisiting
this needs either a per-product mapping from probed version to a queryable
distro/ecosystem identity (fragile, and still leaves Atlassian uncovered),
or a different data source entirely — NVD's CPE-based CVE API 2.0 covers
commercial software like Atlassian's, at the cost of being a second,
differently-shaped external dependency, not evaluated here.

**Also considered and closed: GitHub Security Advisories (GHSA).** Checked
live against the real API, not assumed. `GET /advisories?ecosystem=`
accepts exactly: `rubygems, npm, pip, maven, nuget, composer, go, rust,
erlang, actions, pub, other, swift` — language package-manager ecosystems
only, the same category OSV already covers and that was never enodia's
gap (enodia probes standalone server software, not libraries). There is
no distro or generic-product ecosystem at all, not even one with OSV's
epoch problem. Atlassian's CVE-2023-22515 (the same Confluence RCE used
above) does exist in GHSA's index, but as `"type": "unreviewed"` with
`"vulnerabilities": []` — an empty array, no structured affected-version
range whatsoever, just the CVE text and a link to NVD. That is strictly
less useful than OSV's own zero-results for Atlassian: it can confirm a
CVE ID exists but can never answer "is this specific version affected,"
which is the only question worth asking (D7: a fact enodia could act on,
not a maybe). And on the open-source side it is worse, not equal: the
exact Redis CVE (CVE-2024-31449) used above to demonstrate OSV's epoch
bug is entirely absent from GHSA's index — zero results, not merely
unmatchable. GHSA solves neither of D18's two original problems and adds
no new capability enodia doesn't already get from OSV; there is no
version of this worth revisiting without a genuinely different data
source, per the "Cost accepted" paragraph above.

---

## D19 — Display settings are a separate file; HTML export stays offline by default

**Decided.** A new `settings.yaml` (own resolution order mirroring
`internal/config/paths.go`: `--settings`, `$ENODIA_SETTINGS`,
`./enodia.settings.yaml`, `./.enodia.settings.yaml`,
`$XDG_CONFIG_HOME/enodia/settings.yaml`, `/etc/enodia/settings.yaml`),
not a new section in `enodia.yaml`.

`enodia.yaml` is shared, often version-controlled, prod-facing data:
targets and the credentials to reach them. Display preferences — default
`--view`, whether HTML export pulls Bootstrap from a CDN, which Bootswatch
theme — are per-operator, per-workstation choices with no bearing on what
gets probed. Folding them into one file means either document changes
every time someone changes their preferred table view, or an operator's
personal taste leaks into a file other people read to find out what
infrastructure is being monitored. A missing `settings.yaml` is not an
error, exactly like a missing `enodia.yaml` config section falls back to
built-in defaults — this file is entirely optional.

The single-file HTML export (`internal/render/html.go`) is currently
inline-CSS-only with zero external resources, so it renders identically
inside a closed network with no path to any CDN. Adding Bootstrap +
Bootswatch theming is worth doing, but only as an explicit opt-in
(`html.assets: cdn` in settings, default stays `inline`) — flipping the
default would silently break every existing closed-network deployment the
first time someone regenerates a report. When `cdn` is chosen, the
generated HTML file itself must carry a visible warning that it needs
internet access, not just a note printed to the CLI at export time, since
the file gets copied and opened somewhere else entirely.

HTML view selection reuses the existing `render.View` type
(compact/lifecycle/drift/fleet) rather than inventing a parallel
"HTML views" vocabulary — `export --format html` gains a `--view` flag the
same shape as the table renderer's, so "just the fleet table" is the
existing fleet view, not a new concept. The fleet view needs a
reachability/health column added (from `Observation` errors, per D7 —
facts, not judgement) to fully cover "table of versions + which are up",
since that case was the original motivation for touching HTML rendering
at all.

**Rules out:** a `settings:` block inside `enodia.yaml`. A refresh/live
theme-fetch mechanism — Bootswatch CSS is fetched by the browser viewing
the exported file, same as any other CDN asset in `cdn` mode; enodia never
fetches it itself (D14 still holds: no network calls outside collection).

**Cost accepted:** two optional config files to resolve and document
instead of one. `html.theme` is meaningless dead configuration whenever
`html.assets: inline` (the default), which is an acceptable amount of
"the setting only matters if you opted into the other setting" — the
alternative (nesting theme under assets in the schema) was judged not
worth the added schema depth for a single dependent field.

**Implemented** as `internal/settings` + `internal/render`'s `HTMLOptions`.
One detail worth being explicit about, since an earlier draft of this
decision got it backwards: the theme-picker script's fallback target for a
missing/unrecognised `localStorage` value is the *resolved* theme this
exact page was generated with (`settings.EffectiveTheme()` — the
operator's own `html.theme`, or Bootswatch's "default" only when they
never set one) — never a hardcoded theme independent of what the operator
configured. An operator who sets `html.theme: lumen` gets reports that
always settle back on lumen; the "default" fallback only ever shows up for
an operator who genuinely never configured a theme at all. The same
resolved value is both the page's initial `<link>` href and the script's
`BAKED` constant, so there is exactly one source of truth for it, not
two that could drift apart.

**Also implemented:** row highlighting in CDN mode, by request once the
theme picker existed — a row's `RowTone` (`ToneGood`/`ToneInfo`/`ToneWarn`/
`ToneBad`) maps to Bootstrap's own `table-success`/`-info`/`-warning`/
`-danger` classes, which every Bootswatch theme redefines consistently, so
the exact same class name reads as that theme's own red/yellow/green
instead of a color enodia would have to hardcode and re-tune per theme.
`RowTone` is deliberately its own type, not a reuse of `evaluate.Severity`:
the fleet view's tone comes from `Observation.OK()`, a fact per D7, and
giving a fact a type named "Severity" would blur exactly the line D7
exists to keep, even though both end up picking the same visual class.
`lifecycle` and `drift` tone by their own axis's severity rather than
`OverallSeverity()`, for the same reason those views show their own axis's
data rather than everything at once: a row there is red because that row's
own focus is critical, not because some other, unrelated axis was worse.

**Bug found and fixed:** the initially-pinned `bootswatchVersion` (5.3.3)
was already stale by the time this shipped — Bootswatch's "brite" theme
didn't exist in that release yet, so choosing it 404'd. Worse, `"default"`
404'd at *every* version tried, including the current one: there is no
`default` folder in bootswatch's own npm/CDN package at all (confirmed
live via jsdelivr's package file listing) — bootswatch.com's own site
lists "Default" as if it were a theme, but it's actually just a link
straight to plain Bootstrap. `ThemeDefault` now reproduces that correctly,
loading the `bootstrap` package directly instead of guessing a bootswatch
path that never existed. Both `bootswatchVersion` and the new
`bootstrapVersion` are bumped to 5.3.8 and kept as one Go constant equal to
the other, since Bootswatch tags a release for every Bootstrap release it
tracks — there is no scenario where they should legitimately diverge.

**Also added:** `ThemeNone` (no stylesheet at all — the internet-access
warning is skipped too, since it would be false) for embedding the report
into a page that already loads its own Bootstrap; and CDN racing —
`html.cdn: auto` (the default) fires a `HEAD` request at both jsdelivr and
cdnjs (identical mirrors of the same files) and upgrades to whichever
answers first via `Promise.any`, so one CDN being blocked or slow on a
given network doesn't take the report's styling down with it.
`html.cdn: jsdelivr`/`cdnjs` opts out of racing entirely, back to a plain
synchronous `<link>`. The very first paint, and any viewer with JavaScript
disabled, always gets jsdelivr's URL — racing only ever upgrades the
stylesheet after that initial render, it never blocks or changes it. This
is a `settings.yaml`-only knob, same as assets/theme: a once-per-operator
default, not a per-export flag.

**Also added:** every report (inline and CDN alike) now ends with a
`<footer>` crediting the project and linking back to
`github.com/EpicMorg/enodia`; CDN-mode reports add a second line crediting
Bootstrap and Bootswatch by name with a link to each and a note that both
are MIT licensed — this repository never bundles their code (it is only
ever loaded from a CDN, at view time, by whoever opens the report), so this
footer line is the actual point of compliance/courtesy, not the license
files of a dependency that isn't vendored. `ThemeNone` skips this credit
line too, matching the internet-access warning it already skips: neither
Bootstrap nor Bootswatch is loaded in that mode, so crediting them would be
false. See README.md's "Third-party assets" for the same reasoning aimed
at a human reader rather than at this file's usual future-maintainer
audience.

The CDN warning alert also became `alert-dismissible` with a working close
button, deliberately without pulling in `bootstrap.bundle.min.js`:
Bootstrap's own Alert component needs that whole JS bundle to dismiss
itself, and the four-line vanilla-JS click handler already living in this
report's one `<script>` tag (see `cdnModeScript`) does the same thing
without adding a second CDN fetch just for one button.

---

## D20 — Termux/Android gets its own `android_arm64` build, not a PIE hack on `linux_arm64`

**Decided.** A separate goreleaser build (`GOOS: android`, `GOARCH: arm64`
only) and archive (`enodia_android_arm64.tar.gz`), and `install.sh` picks
it over the plain `linux_arm64` one whenever `$TERMUX_VERSION` is set.

Found live, via `get.enodia.sh/unix` on a real Termux device: the
`linux_arm64` binary failed to exec at all, Bionic's dynamic linker
rejecting it with `"... has unexpected e_type: 2"`. `e_type: 2` is
`ET_EXEC` — Android has refused to exec anything but a PIE (`ET_DYN`)
binary since Lollipop, a kernel/linker-level policy, not a libc quirk.
`uname -s` still reports `Linux` on Termux (same kernel), so `install.sh`'s
existing OS detection alone can't tell a real Linux userspace apart from
an Android one.

**Why not just add `-buildmode=pie` to the existing `linux` build?**
Verified live (via `qemu-user` inside `debian:trixie`/`alpine:3.20`
containers) that this trades one platform's breakage for another's: Go's
PIE binaries for `linux/arm64` carry a hardcoded `PT_INTERP` of
`/lib/ld-linux-aarch64.so.1` — real glibc systems (Debian) happen to have
that path and load fine, but Alpine (musl, no such path at all) fails with
`No such file or directory` before the binary's own code ever runs, even
though the binary needs no actual shared library (`readelf -d` shows zero
`NEEDED` entries either way — Go's runtime is still fully static, cgo or
not). Alpine is a real shipped target here (the `.apk` package), so this
would fix Termux by breaking a platform already in production.

**The actual fix is `GOOS=android`, a distinct target Go already
supports.** Built and verified live: `CGO_ENABLED=0 GOOS=android
GOARCH=arm64 go build` produces `ET_DYN` with `PT_INTERP` set to
`/system/bin/linker64` — a real path guaranteed to exist on any Android
device (part of the base system image, entirely outside Termux's own
`$PREFIX` sandbox), so it carries none of the musl/glibc path-guessing
problem the PIE hack above has.

**Termux detection uses `$TERMUX_VERSION`, not the `$PREFIX` install.sh
already checks for its directory-writability fallback.** `$PREFIX` is
Termux's own variable too, but it's a generic enough name that other,
unrelated shells/build environments occasionally export it for their own
reasons. That ambiguity is a low-stakes risk for the writability fallback
(worst case: installs into an unexpected-but-harmless directory) but a
high-stakes one here — guessing wrong means downloading a binary this
process's real OS categorically cannot execute at all, no fallback
possible. `$TERMUX_VERSION` is Termux's own unambiguous self-identifying
variable, set in every interactive Termux shell, and not a name plausibly
reused elsewhere.

**Only `arm64`, not `amd64`/`386`/`arm` too.** Verified live: Go's
`android/arm64` is the only android `GOARCH` supporting pure internal
linking (`CGO_ENABLED=0`, no extra toolchain). `android/amd64`,
`android/386`, and `android/arm` all hard-require external (cgo) linking
against an Android NDK cross-compiler — `"requires external (cgo) linking,
but cgo is not enabled"`, not something a build flag works around. Nothing
in this project's build image (`ghcr.io/epicmorg/debian:trixie-develop`)
carries the NDK today, unlike `mingw-w64`/`llvm-mingw` for the Windows
builds. `arm64` alone covers essentially every real Android device in use
today (32-bit Android and x86 Android are both long past relevance), so
this is deferred rather than blocking — see ROADMAP.md's "Later".

**Rules out:** `-buildmode=pie` on the existing `linux` build (breaks
Alpine, see above). Detecting Termux via `$PREFIX` alone for the OS/archive
decision (too easily a false positive elsewhere, and the failure mode of a
false positive here is total, not recoverable). Building all four android
`GOARCH`es now (needs an NDK this project doesn't have access to add to
the shared build image without the user's own separate work there).

**Cost accepted:** a fifth goreleaser build id and a third archive OS to
keep straight. `install.sh` gained one more branch. android/{amd64,386,arm}
stay unsupported until the build image gains an NDK.

**Revisited: rooted devices (Magisk/KernelSU) can still fail to exec the
binary as a normal user, even though it's the right archive.** Live
report: worked fine after `su` + a full path, failed as the ordinary
Termux user with the binary's own path showing up where an argument
should be (cobra: `unknown command "<path-to-enodia>" for "enodia"`) —
confirmed this reproduces on a plain `enodia version`, not just from
inside `install.sh`, so it's not this project's shell script. Matches a
known, open, already-being-fixed upstream bug:
[termux-exec#40](https://github.com/termux/termux-exec/issues/40) —
`termux-exec`'s own C code fails to recognize "alternative entrypoint"
process contexts (Magisk, KernelSU, `run-as`, ADB) when exempting
`/system/bin/linker64` from Android's execution restrictions, and a
rooted device commonly puts even an ordinary Termux session into exactly
that kind of context. The documented upstream workaround is the same
`su`-based one that resolved it here; two PRs fixing the context
detection are open upstream but not yet merged. Nothing to change on
this side — this is `termux-exec`'s own linker-exemption logic
misidentifying the process context it's running in, not something a
downstream binary's build or `install.sh` can route around. Expected to
not reproduce at all on a non-rooted device, which never enters one of
these alternate contexts in the first place.

---

## D21 — No Kafka probe: the wire protocol has no anonymous version field at all

**Decided (for now).** Not implemented. `kafka` stays off the roadmap's
"Next" list, blocked pending a workable data source — the same shape of
decision as D18, not a "get to it eventually."

Confirmed live against a real `apache/kafka:latest` broker (logged version
4.3.1): `ApiVersionsRequest` (API key 18, the one pre-authentication
request every Kafka client sends as part of connecting) replies with
nothing but `error_code` plus an array of `(api_key, min_version,
max_version)` triples — 91 entries on this broker, none of them a software
version string. This is the wire protocol's *entire* anonymous surface;
there is no `hello`/`buildInfo`-equivalent command (contrast D10's mongodb
probe, which has exactly that). Raw hex of the reply confirmed no ASCII
version string is hiding anywhere in it either.

**Rules out:** a MongoDB/Zabbix-style "run one command, read one field"
probe — that field does not exist on the wire at all, so there is nothing
to hand-decode.

**Also rules out (for now):** inferring the release from the
`ApiVersionsResponse`'s per-API max-version numbers. Real tools do this,
but only as a best-effort range ("2.8-3.2ish"), not an exact version: a
lookup table mapping every combination of max-versions to a specific Kafka
release would need updating on every Kafka release just to keep working,
cannot distinguish patch releases at all (a bugfix release typically bumps
no API's max version), and is exactly the kind of confident-looking,
silently-stale guess docs/CLAUDE.md's "Working style" section asks not to
ship. `internal/evaluate`'s patch axis (D6) would have nothing trustworthy
to compare against.

**What would unblock this:** JMX (`kafka.server:type=app-info` exposes the
real version string as an MBean attribute) is the standard way tools like
Kafka Exporter get this — but it is a materially different protocol (RMI,
not a raw request/reply over the broker's own port), off by default, and
its own port/auth model. That is a new kind of probe transport, not a
one-file addition alongside mysql.go/redis.go/mongodb.go — deferred rather
than folded in as a variant of this decision.

---

## D22 — No Redmine probe: version needs a session-cookie login, not just credentials

**Decided (for now).** Not implemented. `redmine` stays off the roadmap's
"Next" list, blocked pending a workable auth path — same shape of decision
as D18 and D21.

Confirmed live against a real `redmine:latest` instance (actual version
7.0.1, read from `lib/redmine/version.rb`): nowhere anonymous discloses
it.

- The homepage, `/login`, and every static asset checked carry no version
  anywhere — no meta tag, no HTTP header, no footer text beyond "Powered
  by Redmine © `<year>` Jean-Philippe Lang".
- Redmine's own Atom feeds (`/issues.atom`, `/news.atom`, ...) do emit a
  `<generator uri="https://www.redmine.org/">Redmine</generator>` tag —
  contrast the `wordpress` probe's feed generator, which is exactly this
  shape but with a `version` attribute Redmine's simply doesn't carry.
- The one page that does show it, `/admin/info`, requires an
  authenticated session and redirects an anonymous request straight to
  `/login` — confirmed this happens even with a correct `Authorization:
  Basic` header (`admin`/`admin`, Redmine's own well-known default): HTTP
  Basic is not accepted on this controller action at all, only a session
  cookie obtained by actually submitting the login form.
- REST API JSON endpoints (`/issues.json`, checked anonymously) carry no
  application-version field either — this isn't only a web-UI limitation.

**Rules out:** every existing `AuthKind` (`bearer`, `token-header`,
`basic`, `password`). None of them represent "POST a login form carrying
a CSRF token read off a prior GET, then keep the session cookie for a
second request" — a fundamentally heavier flow than any probe in this
tree performs today, closer to browser automation than to
`Authorization: <scheme> <value>`. Building it as a Redmine-specific
one-off would also mean Target growing a cookie jar for exactly one
probe, which no other probe needs.

**What would unblock this:** either Redmine adding version disclosure
somewhere genuinely anonymous (unlikely — this reads as a deliberate
choice, not an oversight, the same direction WordPress's ecosystem has
been pushed by hardening guides), or a real, generalizable case for
form-login-with-CSRF support landing in this tree for its own reasons
first — not one added solely to unblock this single product.

**Revisited, and this rule held:** `synology-dsm` (`internal/probe/
synologydsm.go`) needed a login step too — `SYNO.API.Auth`'s `login`
method, session id, and (with CSRF protection on) a `SynoToken` — but it
was accepted rather than deferred like Redmine, because it turned out to
be a materially lighter case, not an exception to this rule: a plain
JSON API taking `account`/`passwd` as ordinary query parameters and
handing back the session id as an ordinary JSON field, confirmed live.
No HTML page to scrape a CSRF token out of, no cookie jar — `_sid`
travels as a query parameter on the next call. Redmine's blocker is
specifically the HTML-form-plus-cookie shape, which this still doesn't
provide a generalizable answer for; Redmine stays deferred.

---

## D23 — SSH/OS-identification probes: twenty-five made it in, three did not, for concrete reasons

**Decided.** `internal/probe/osrelease.go`'s family probe (D9: checks an
identity field, here `/etc/os-release`'s `ID`) covers debian, ubuntu,
fedora, rhel, rocky-linux, almalinux, oracle-linux, amazon-linux,
opensuse, alpine-linux, centos-stream, slackware, and freebsd (at
`/var/run/os-release` — see osrelease.go's doc comment). `macosProbe`
(`internal/probe/macos.go`, `sw_vers` instead of an os-release file) is
its own file, not part of that family, since sw_vers's output shape is
different. Every one of these was checked against a real, live system,
not assumed from documentation. This entry records exactly why the other
eleven names on the original request list are not implemented — each for
a different, confirmed-live reason, not a blanket "too hard":

- **`fortios`, `cisco-ios-xe`** — both are licensed commercial network
  appliances with no freely obtainable test image (Fortinet's FortiGate
  VM and Cisco's CSR1000v/Catalyst 8000v both require a vendor account,
  an accepted EULA, and in Cisco's case a CML/VIRL entitlement — none
  obtainable anonymously here). Both also raise a real design question
  this project has not needed to answer yet: FortiGate has a documented
  REST API (`/api/v2/monitor/system/status`) and IOS-XE has
  RESTCONF/NETCONF, either of which fits this project's existing
  HTTP-probe shape far better than screen-scraping an interactive CLI
  session over SSH (the RouterOS probe already made exactly this call —
  HTTP REST over SSH CLI — for the same reason). Shipping either without
  a real device to confirm the actual response shape would be precisely
  the "confident-looking guess about vendor API shapes" docs/CLAUDE.md's
  "Working style" section warns against, so both stay unimplemented
  rather than written blind. `fortios` was unblocked and shipped once
  real hardware access existed — see D29. `cisco-ios-xe` is still open;
  the user has the hardware now but hadn't powered it on yet as of D29.
- **`tails`** — a live, amnesic, privacy-focused OS that boots fresh from
  read-only media on every start and is deliberately designed to discard
  state and resist exactly the kind of unattended, persistent,
  credentialed remote access this probe family requires. Implementing
  this would work against what the product is for, not merely be hard to
  test. Not pursued, on principle rather than a tooling gap — the user
  confirmed this stays crossed off entirely, not merely deferred.

**Rules out:** shipping `fortios` or `cisco-ios-xe` today (a licensing/
tooling gap, still open) and `tails` at all (a principled exclusion, not
open). **Does not rule out** revisiting `fortios`/`cisco-ios-xe` once a
real device is available — that's still just "closed, pending one
concrete thing," the same shape D18/D21/D22 draw, not a permanent no the
way `tails` is.

**Revisited: `openbsd`, `netbsd`, `oracle-solaris`, and (a new request)
`opnsense` unblocked via vmactions** — this entry originally listed the
first three as blocked on the same thing, no obtainable pre-installed
image, and a fourth option turned up: [vmactions](https://vmactions.org)
publishes GitHub Actions (`openbsd-vm`, `netbsd-vm`, `solaris-vm`,
`opnsense-vm`) that boot real, pre-built QEMU VM images specifically for
CI use — a fork of `vmactions/shell-openbsd` with a small custom
`workflow_dispatch` job per OS (just `run: uname -sr` or similar) got
each identity string back in the job's own log in 1-2 minutes, no
interactive session or manual QEMU/autoinstall work needed.
`unameFamilyProbe` (`internal/probe/uname.go`) now covers `openbsd`
(`uname -sr` → "OpenBSD 7.9") and `netbsd` ("NetBSD 11.0") — neither
ships an os-release-equivalent file, so `uname -sr`'s
"\<name\> \<release\>" is the identity source instead of D9's usual
identity-field check. `oracle-solaris` (`internal/probe/solaris.go`)
reads `/etc/release` instead: `uname -sr` on Solaris only ever reports
the SunOS kernel version ("SunOS 5.11" for every Solaris 11.x release,
decoupled from the product version), while `/etc/release`'s own
"Oracle Solaris 11.4 X86" line carries the real one. vmactions'
`solaris-vm` builds and republishes Oracle's own free-to-redistribute
Solaris 11.4 CBE (Common Build Environment, meant for exactly this kind
of CI use), not something obtained by working around Oracle's OTN
license. `opnsense` (`internal/probe/opnsense.go`) — a new request,
never in the original blocked list — sits on a FreeBSD base with no
`/etc/os-release` and no single obvious identity file (its version is
split across several files under `/usr/local/opnsense/version/`), so it
runs `opnsense-version` instead, OPNsense's own wrapper that already
picks the right one and prints "OPNsense 26.7 (amd64)" in one command.
`nixos` has no vmactions equivalent (confirmed live: no matching repo in
the `vmactions` GitHub org) — it was unblocked separately, see the
"Revisited: five more products unblocked via real ISO rootfs captures"
note below — so this was a real, if unusually convenient, narrowing of
the blocker for these four products via one mechanism, not a blanket fix
for the whole list. `truenas` was considered at the same time and
initially stayed deferred for the same reasons (no vmactions coverage,
no Docker image running the actual appliance, ISO-only installer) — it
was unblocked separately, later, the same way `proxmox` was: the user
put a real TrueNAS install on a disposable test box and read
`/etc/version` off it directly. See the "Revisited" note further below
for `truenasProbe`'s own detail.

**Revisited: `macos` unblocked immediately** — this entry originally
listed it as blocked on exactly one thing, a real Mac to verify against,
and that arrived within the same day. `macosProbe` is implemented and
confirmed live against a real machine (macOS 15.4, BuildVersion 24E248,
reached over SSH). It deliberately runs `sw_vers`, not `uname -a`: Darwin
folds the machine's own hostname into `uname -a`'s output, which this
probe has no reason to see, let alone store, while `sw_vers`'s three
`ProductName`/`ProductVersion`/`BuildVersion` lines carry none of that.
This is the fastest any item on this list moved from "blocked" to
"shipped" — the blocker really was just "no target," nothing about the
mechanism itself was ever in question.

**Revisited: five more products unblocked via real ISO rootfs
captures, plus legacy CentOS added on request** — `nixos`, `steamos`,
`eurolinux`, `linuxmint`, and `postmarketos` were all listed above as
blocked on "no obtainable image, or no image that correctly reports its
own identity." The user downloaded each product's own official
installer ISO directly, extracted its rootfs/squashfs, and pasted the
real `/etc/os-release` content — a different route than every other
registration in this family (no Docker image, no vmactions, no vendor
cloud image, just the installer medium itself examined offline), but it
produces the same thing D9 needs: a genuine vendor-reported identity
field, not documentation or a guess. All five joined
`osReleaseFamilyProbe` directly:

- `nixos`: `ID=nixos`, `VERSION_ID="26.05"` — confirms the file exists
  and is well-formed; the earlier blocker (`nixos/nix` on Docker Hub
  being the wrong thing entirely) is now moot.
- `steamos`: captured from SteamOS 2 (Debian-based, codename
  "brewmaster") — `ID=steamos`, `VERSION_ID="2"`. The "wrong use case"
  reasoning this entry originally gave for SteamOS was corrected by the
  user: real, legitimate SteamOS build/test machines exist (the same
  shape of "legitimate infrastructure, not a home console" the `macos`
  target already was), so that reasoning no longer applies once such a
  target exists. SteamOS 3.x (Arch-based, the current Steam Deck OS,
  codename "holo") is expected to share the same `ID=steamos` field —
  Valve's own branding is consistent across the rewrite — but this
  hasn't been captured live, only 2.x has; `osReleaseFamilyProbe`'s
  plain `ID=steamos` match covers both without needing to special-case
  either.
- `eurolinux`: `ID="eurolinux"`, `VERSION_ID="8.10"` — the blocker was
  never the identity field, only that no Docker image existed to read it
  from; the ISO always had it.
- `linuxmint`: `ID=linuxmint`, `VERSION_ID="22.3"` — genuinely Mint's own
  identity this time, unlike the Docker Hub image examined earlier
  (`linuxmintd/mint22-amd64`, Mint's own CI build chroot, which reported
  the underlying Ubuntu base instead).
- `postmarketos`: `ID="postmarketos"`, `VERSION_ID="v26.06"` — the
  leading `v` is the vendor's own format, passed through as-is;
  `internal/version.Core` already strips a leading `v`/`V` before
  comparison (the same handling GitHub's `v1.2.3` release tags get), so
  no probe-side trimming was needed.

**Also added on request, not part of the original blocked list:**
`centos` (plain, legacy CentOS Linux — as opposed to `centos-stream`,
its still-current successor). Not part of `osReleaseFamilyProbe`:
confirmed live that CentOS 5 and 6 (`centos:5`, `centos:6` on Docker
Hub) predate the systemd os-release convention entirely — no
`/etc/os-release` at all — while `/etc/redhat-release` has existed
across the whole RHEL family since long before that
(`centosProbe`/`internal/probe/centos.go`, reading `"CentOS release
5.11 (Final)"` / `"CentOS release 6.10 (Final)"` / `"CentOS Linux
release 7.9.2009 (Core)"`). The pattern deliberately requires "CentOS
release" or "CentOS Linux release" immediately after "CentOS ", which a
real CentOS Stream 9's own `/etc/redhat-release`
("CentOS Stream release 9") does not satisfy — confirmed live, so a
Stream instance is never misidentified as legacy `centos` even though
both files exist on both product lines. The point of adding a probe for
an already-dead product: real fleets still run CentOS 5/7 regardless of
upstream's own lifecycle, and that is exactly the situation this
project exists to surface, not paper over by only tracking currently-
supported products.

**`tails` was separately, explicitly ruled out for good** ("cross it
off entirely") rather than revisited — see the "Rules out" note above.

**Revisited: `proxmox` and `truenas` both unblocked the same day,
via real disposable test infrastructure the user provided directly.**
`proxmox` — confirmed live against a real Proxmox VE 9.2.2 host: `GET
/api2/json/version` needs auth (401 without it), and the token shape is
exactly what Proxmox's own docs describe:
`Authorization: PVEAPIToken=user@realm!tokenid=secret`. This needed no
new `AuthKind` — it's a plain `Authorization` header value, and
`AuthTokenHeader` already defaults to that header when none is
specified — so `proxmoxProbe` (`internal/probe/proxmox.go`) is the
first HTTP probe among everything added in this SSH-probe push. The
alternative auth shape, a username/password ticket flow (`POST
/access/ticket` for a session cookie plus a CSRF token), is deliberately
not supported: the same heavier session-login shape D22 already rejected
for Redmine, and Proxmox's own documentation recommends the token for
unattended automation anyway.

`truenas` (`internal/probe/truenas.go`) went through two versions the
same day. First an SSH-based one reading `/etc/version` directly (a
plain `"25.10.7"`, confirmed live, with no os-release involved —
TrueNAS's own `/etc/os-release` reports the Debian 12 base underneath
it, not TrueNAS itself, the same D9 gap `astra-linux`'s messy
`VERSION_ID` had). Then, once the user repurposed the same test box for
a live TrueNAS install with a real API key, `GET /api/v2.0/system/info`
was confirmed live too: 401 without auth, 200 with `Authorization:
Bearer <api-key>` — TrueNAS's API key needs no new `AuthKind` either,
since `AuthBearer` already does exactly that. The HTTP version replaced
the SSH one outright rather than the two coexisting: this project has no
per-product dual-transport fallback mechanism (D2 — one product, one
probe, one file), so once the better-fitting shape was verified there
was no reason to keep maintaining both. Not a redesign forced by new
information, just the natural order two live targets arrived in on the
same day.

---

## D24 — GitHub resolver errors were silently swallowed; pgAdmin needed a tags-based resolver, not Releases

**Decided.** Found while debugging a real production run: `kitsu` and
`vaultwarden` both showed `resolver_error` in the table with no way to
tell why, and a separate `vcenter` target showed `unreachable` for what
turned out to be a TLS cert issue, not a network one. The vcenter case
was a config fix (`tls: insecure: true` was missing for that
self-signed-cert target — not a code bug), but the resolver case
exposed two real gaps, fixed the same day:

**`in.ResolveErr` reached `evaluate.Evaluate` and became
`ReasonResolverError`, but the actual error — rate limit, DNS, a
reshaped API — was never surfaced anywhere.** `cmd/enodia/pipeline.go`'s
`assess` now calls `res.Warn` with the real error whenever `Resolve`
fails, the same channel already used for corrupt-cache notices, so
`resolver_error` in the table now comes with a `warning: resolving
lifecycle for kitsu (github:cgwire/kitsu): ...` line on stderr instead
of forcing a source dive to find out why.

**`githubSource.Token` existed but nothing ever set it** —
`resolver.New` built it with no token at all, so every GitHub lifecycle
lookup (Releases and, as of this decision, tags too) was unauthenticated
and capped at 60 requests/hour *per source IP*, shared with anything
else on that egress, not just this process. `resolver.New` now takes a
`githubToken string` parameter and wires it into both GitHub sources;
`cmd/enodia/pipeline.go`'s `newLiveResolver` passes
`os.Getenv("GITHUB_TOKEN")` — the same env var name `gh`, goreleaser and
GitHub Actions itself already use, not a new enodia-specific credential
concept, and empty is a valid value (falls back to the unauthenticated
cap, same as today).

**pgAdmin got a real resolver.** `pgadmin-org/pgadmin4` has no GitHub
Releases at all — confirmed live, the releases endpoint returns `[]` —
only tags, shaped `REL-9_17` rather than a dotted version.
`internal/version`'s numeric-spine extraction on that raw string reads
just `9`, silently dropping the revision — this is exactly why
`pgadminProbe`'s `Meta()` deliberately left `DefaultResolver` unset
before this decision. A new `resolver.githubTagsSource` (`Type:
"github-tags"`) fetches `/repos/{owner}/{repo}/tags` instead, converts
`REL-9_17` → `9.17` (strip the non-digit prefix, `_` → `.`), and picks
the *highest-parsing* tag from the fetched page rather than trusting
list position — confirmed live that the tags endpoint documents no
ordering guarantee the way Releases' reverse-chronological order lets
`githubSource` just take the first eligible entry. `pgadminProbe` now
sets `DefaultResolver: ResolverRef{Type: "github-tags", ID:
"pgadmin-org/pgadmin4"}`. The tags endpoint carries no dates and no
draft/prerelease flags, so every `Cycle` it returns has
`ReleaseDate`/`EOL`/`Support`/`LTS` all nil — same "unknown, not false"
reasoning `githubSource` already applies.

---

## D25 — A probe can override its own lifecycle resolver per observation

**Decided.** Reported directly: a real SonarQube instance's version was
being collected fine, but the report showed a dash for it anyway.
Cause: SonarSource split "SonarQube" into two separate products at the
end of 2024 — "SonarQube Server" (the direct continuation of every
former Community/Developer/Enterprise/Data Center edition, still
calendar-versioned `2025.1`, `2026.4`, ...) and "SonarQube Community
Build" (a new, separate, always-free build with its own faster cadence,
versioned `24.12`, `25.12`, `26.9`, ... — the same calendar scheme with
a two-digit year instead of four). Confirmed live: `endoflife.date`
tracks these as two distinct pages (`sonarqube-server`,
`sonarqube-community`) with genuinely different cycle data — the
version this user's own Server instance reported matched nothing on
the `sonarqube-community` page `sonarqubeProbe` was hardcoded to, hence
`ReasonCycleUnmatched` → the dash.

Every other multi-variant product in this tree so far (`bitwarden`/
`vaultwarden`, `centos`/`centos-stream`) solves this the D9 way: two
separate `product:` values in config, each with its own fixed
`DefaultResolver`, because telling them apart genuinely needs either an
operator declaration or a different file to read. SonarQube doesn't fit
that: both variants answer the identical `/api/system/status` endpoint
as the identical product, and which lifecycle calendar applies is
reliably readable from the version string `sonarqubeProbe` already
fetches (four-digit leading year → Server, two-digit from `24` onward →
Community Build, anything smaller → a pre-split bare major, identical
on both pages) — asking the operator to declare it as a second product
would just be config busywork over a fact the probe already has in
hand.

So `probe.Observation` gained a `Resolver ResolverRef` field: zero value
(the overwhelming majority of probes) means "use `Meta().DefaultResolver`
as before"; a probe that sets it non-zero overrides that default for
this one observation only. `cmd/enodia/pipeline.go`'s `assess` checks
`o.Resolver.Type` after reading the product's static default and prefers
it when set. `sonarqubeProbe.Probe` now calls `sonarqubeResolverFor(info.
Version)` and sets `obs.Resolver` from it every time; `Meta().
DefaultResolver` still points at `sonarqube-server` as a static fallback
purely for `enodia products`' own listing, which runs with no
observation to inspect.

This is the first product needing this — not a general "every probe
should eventually set this" pattern. D9's approach remains the default
for telling variants apart; this exists for the narrower case where the
signal is only available *after* probing, not before.

---

## D26 — Debian needed its own probe, not osReleaseFamilyProbe

**Decided.** Reported directly: a real Debian 13.6 host was showing up
as version `13`, no point release. Confirmed live: Debian's own
`/etc/os-release` `VERSION_ID` never carries one — a fully patched
Debian 13 install reports bare `VERSION_ID="13"`, identical to a
day-one install, because Debian doesn't treat a point release as a
distinct `VERSION_ID` the way RHEL-family distros do. The actual point
release (`"13.6"`, `"12.15"`) lives only in `/etc/debian_version`.

That file isn't safe to read on its own, though: confirmed live that a
real Ubuntu 24.04 image also ships `/etc/debian_version`, inherited
from its build lineage, reading `"trixie/sid"` — meaningless for
Ubuntu's own version and exactly the kind of trap D9 warns about. So
this couldn't be a small tweak to `osReleaseFamilyProbe` (shared by
most of this family) — it needed its own file, `debian.go`, that reads
both files in one SSH round trip (`cat /etc/os-release; echo
'<marker>'; cat /etc/debian_version`), checks `ID=debian` first, and
only trusts `debian_version`'s content when it's a plain dotted number
— confirmed live that Debian testing (`debian:testing`) has no
`VERSION_ID` in os-release at all and its own `debian_version` reads
`"forky/sid"`, the same non-numeric shape Ubuntu's inherited copy has,
correctly rejected by the same pattern.

A real `debian:trixie` image was also found, live, to carry a
`DEBIAN_VERSION_FULL="13.6"` field directly in `/etc/os-release` —
absent from bookworm's. Deliberately not used: `/etc/debian_version`
already gives the identical value and covers every Debian release
uniformly, with no dependency on a field this project can't confirm is
stable or documented upstream (it isn't part of the systemd os-release
spec).

---

## D27 — Ubuntu has the same VERSION_ID gap Debian had; audited the rest of the family too

**Decided.** Reported directly right after D26 shipped: a real Ubuntu
22.04 host was showing `22.04`, not the actual `22.04.5`. Confirmed
live: Ubuntu's `VERSION_ID` deliberately never changes after a release
ships (`22.04` stays `22.04` for that release's entire support life,
confirmed across 14.04 through 24.10), even though Canonical keeps
shipping point releases with new install media. The point release
exists only in the `VERSION` field (and `PRETTY_NAME`) —
`VERSION="22.04.5 LTS (Jammy Jellyfish)"` next to `VERSION_ID="22.04"`
— and only for LTS releases that shipped more than one point release; a
non-LTS release's `VERSION` carries no extra segment at all (confirmed
live: `24.10`'s `VERSION="24.10 (Oracular Oriole)"`, same precision as
`VERSION_ID`). Two real historical `VERSION` shapes were confirmed
too: `"22.04.5 LTS (Jammy Jellyfish)"` and the older
`"14.04.6 LTS, Trusty Tahr"` (comma, not parens) — both handled by the
same leading-number extraction.

`ubuntu` moves off `osReleaseFamilyProbe` into its own `ubuntuProbe`,
same reasoning as D26's `debianProbe` but simpler: no second file
needed, since the more precise number is already in the *same*
`/etc/os-release` this probe already reads — just a different field.
It's only trusted when it shares `VERSION_ID`'s exact major.minor
prefix, so a malformed or unexpected `VERSION` string can't silently
substitute an unrelated number.

Given this was the second product in the same family found with this
exact gap, every other `osReleaseFamilyProbe` registration was audited
the same way — live containers where available (`almalinux:8`/`:9`,
`amazonlinux:2023`, `centos:stream9`, `fedora:41`,
`gentoo/stage3`, `kalilinux/kali-rolling`, `opensuse/leap:15.6`,
`opensuse/tumbleweed`, `oraclelinux:9`, `photon:5.0`, `rockylinux:9`,
`vbatts/slackware:14.2`, `registry.access.redhat.com/ubi9/ubi`), and
this project's own already-committed real fixtures for the rest
(`nixos`, `steamos`, `eurolinux`, `linuxmint`, `postmarketos`,
`redos`, `openeuler`). Every one of them already reports `VERSION_ID`
at full precision, matching or exceeding `VERSION`/`PRETTY_NAME` — this
gap is specific to Debian and Ubuntu's own conventions, not a pattern
across the whole family.

---

## D28 — p4d/p4p shell out to the operator's own `p4` CLI, breaking D10's rule

**Decided.** A direct request: add probes for Perforce Helix Core (`p4d`,
the server) and Perforce Proxy (`p4p`), both reached over Perforce's own
RPC wire protocol on a bare `host:port` — no HTTP, same category as
`redis`/`mysql`/`postgresql`/`mongodb` (D10).

**The protocol was fully reverse-engineered and confirmed working, but
only against a proxy.** Captured a real `p4 info` exchange live (a real
production Perforce Proxy, `tcpdump` plus the official `p4` binary — no
documentation exists for this protocol; Perforce never publishes it) and
decoded the exact framing: each RPC message is a sequence of `\x00` +
`KEY` + `\x00` + 4-byte-LE length + `VALUE` entries terminated by a
`func` field naming the RPC call, with a short opaque separator between
messages whose exact bytes turned out not to matter to the server. A
hand-built Go-equivalent client (tested first in Python, byte-for-byte
against the live capture) reproduced the entire `protocol` →
`user-discover` → `user-info` → `crypto` → `flush2` handshake and got
back the same `client-Message` stream `p4 info` itself prints,
including the line that matters: `fmt0="Server version: %id%
(%idDate%)"` with `id="P4D/LINUX26X86_64/2024.2/2726408"`. Confirmed
live too: a proxy's reply carries an *additional* `fmt0="Proxy version:
%id% (%idDate%)"` message with the proxy's own version, while a direct
server's reply has no such field at all — a clean, reliable D9 signal
for telling the two products apart from the same reply shape.

**That exact, byte-verified-correct handshake is silently dropped by
real direct p4d servers.** Confirmed against two different production
commit servers with very different usage histories (ruling out a
rate limit on one of them specifically): the connection completes, the
handshake bytes are sent, and the server just never replies — no
error, no RST, nothing to react to. Ruled out, in order: field content
(tried the operator's own real values verbatim, generic substitutes,
every `port` field variant including the resolved IP — no change),
batching (sending flights combined vs. separately — no change), and
mandatory TLS (a bare TLS ClientHello against the same port gets an
immediate `Connection reset`, not a timeout — a mandatory-TLS server
does not behave like that). The real `p4` binary connects to the exact
same addresses over plain TCP with no issue at all. Something between
this network and those specific ports treats a hand-rolled client
differently from the real one, for a reason this project has no way to
see from the client side (most likely a network-layer filter or IPS in
front of the direct commit-server ports specifically, absent in front
of the proxy path — worth the operator checking their own firewall/IPS
rules, but not something to keep guessing at blindly here).

**Rather than ship a probe that only works for half of a Perforce
fleet's topology, or maintain two different implementations for two
closely related products, both `p4d` and `p4p` shell out to the
operator's own `p4` binary** (`p4 -Ztag -p <address> info`, parsed as
`... key value` lines) via `internal/probe/p4info.go`. This is the
first probe in this tree that runs an external process instead of
speaking a wire protocol directly — a deliberate, narrow exception to
D10 and to the "single static binary, zero runtime dependencies" design
throughout the rest of this project, not a new general pattern. The
binary path is `options.binary` in config (`Target.Options`, an
existing, previously-unused extensibility field — no new config schema
needed), defaulting to `p4` resolved via `$PATH`. A missing binary is
`ErrNotSupported` with a message naming the fix; a non-zero exit or
timeout is `ErrUnreachable`. Confirmed live end-to-end against real
`p4d`/`p4p` targets on both sides of this exact split, including both
cross-rejections (`p4d` pointed at a proxy, `p4p` pointed at a direct
server) — see each probe's own file for the exact fields read.

No `DefaultResolver` for either: Perforce is proprietary, with no
`endoflife.date` page under any slug tried (confirmed 404) and no
public GitHub releases — inventory-only, the same as
`gentoo`/`kali-linux`/`openeuler`/`redos`.

**Also fixed while building this:** `probe.Observation.Resolver` (D25)
was a plain `ResolverRef`, not a pointer — Go's `encoding/json`
`omitempty` has no notion of "empty" for a struct value, so every
single observation was serialising a spurious `"resolver":{}`, not just
the one sonarqube instance that actually sets it. Changed to
`*ResolverRef`, the same reason `TLSVerified` is already `*bool`.

**Fixed the same day, reported directly:** the first version of
`runP4Info` passed `Probe`'s own `ctx` straight to `exec.CommandContext`
with no timeout applied at all — every other probe in this tree
explicitly clamps to `t.Timeout` (falling back to
`defaultTCPReadTimeout`) before touching the network
(`sshexec.go`/`tcp.go`/`http.go`), and this one didn't. A `p4` process
stuck dialing an unreachable direct server (exactly the network
behavior this same decision documents above — no response, no RST) hung
indefinitely, stalling a whole collection run. Now wrapped in
`context.WithTimeout` the same way. Caught by a real report of `enodia`
hanging in production, not by the test suite — the fix is verified
live via a regression test, but note that a *shell-script* stand-in
for the binary would have hidden the bug again: killing a shell child
process (`sh -c "sleep 5"`) doesn't also kill an orphaned grandchild,
so the test's fake binary uses `exec sleep 5` to actually become the
process being killed, matching what the real (non-shell-wrapped) `p4`
binary is.

---

## D29 — `fortios` shipped once real hardware access existed

**Decided.** D23 deferred `fortios` specifically for lack of a freely
obtainable test image — Fortinet's FortiGate VM requires a vendor
account and an accepted EULA, not obtainable anonymously. The user got
test credentials to a real FortiGate 601E appliance, closing that gap
directly rather than through a substitute image.

Confirmed live exactly what D23 predicted: `GET
/api/v2/monitor/system/status` answers with `Authorization: Bearer
<token>` — a REST API Admin's own API key, generated once in the GUI
and shown exactly once — no query-string `access_token`, no
session/CSRF dance. The same shape `AuthBearer` already sends for
every other bearer-token probe here, so no new `AuthKind` was needed.
A missing or wrong token answers HTTP 401 with an Apache-style HTML
error page, not JSON, but `FetchHTTP` already turns 401/403 into
`ErrAuth` before `fortiosProbe` ever sees the body, so there was
nothing HTML-shaped to handle.

`version` comes back as `"v7.4.12"` — stored as-is in
`Observation.Version` (not stripped here), since `internal/collect`
already runs every `Version` through `version.Clean` to fill
`Normalized`, and `Clean`'s own prefix regex already strips a leading
`v`/`V`. `DefaultResolver: ResolverRef{Type: "endoflife", ID:
"fortios"}` — confirmed live the page exists and its cycle `"7.4"`
matches. Confirmed live too: `endoflife.date`'s `fortios` page has no
`latest` field on any cycle at all (a real data-source limitation, not
a probe bug) — `check --view drift` correctly shows `LATEST: -` and
`PATCH: unknown` rather than fabricating a comparison the upstream data
doesn't support.

`cisco-ios-xe` remains open — same D23 reasoning, and the user's own
hardware for it exists but wasn't powered on yet as of this decision.
(Dropped entirely by D34.)

---

## D30 — CVE correlation via an operator-supplied БДУ ФСТЭК export

**Decided.** D18 deferred CVE correlation over OSV.dev for two reasons:
zero coverage for proprietary products (Atlassian: CVE-2023-22515 →
404), and distro-ecosystem entries keyed on packaged versions with
epochs, which would misjudge every upstream version string enodia's
probes actually report. `bdu.fstec.ru` — FSTEC's (Russia's) public
vulnerability database — closes both gaps at once, confirmed against
the real data rather than assumed:

- `https://bdu.fstec.ru/files/documents/vulxml.zip` is FSTEC's own full
  export (confirmed live: ~33MB zipped, 615MB uncompressed XML, 92,324
  `<vul>` entries). Each entry carries real CVE cross-references
  (`<identifiers><identifier type="CVE">`) and one or more
  `<vulnerable_software><soft>` ranges keyed to the *product's own*
  version numbering — not a distro package's. `BDU:2023-06364`, the
  real entry for CVE-2023-22515 (the same example D18 used to show
  OSV.dev's gap), lists three ranges for "Confluence Server" (`от 8.0.0
  до 8.3.3` / `8.4.3` / `8.5.2`, one per maintenance branch, each ending
  at that branch's real Atlassian-published fix) plus one for "Jira
  Data Center" — exactly the shape D18 needed and OSV.dev didn't have.
- A separate per-distro OVAL scanner content package also exists (e.g.
  `scanovalcontent_redos8.rpm` → package-level vulnerability scanning
  for RED OS) but was **not** used here: it's built for
  distro-packaged-version scanning, the same shape D18 already rejected
  for OSV.dev, whereas the full export's product-version ranges map
  directly onto enodia's existing "one product, one version" model.

**The operator supplies the file; enodia never polls FSTEC itself.**
Explicit requirement, not a shortcut: `bdu.fstec.ru`'s main site
blocks a bare default User-Agent (403; a plain browser UA gets 200 —
simple bot-blocking, not a geo-block), the export is large enough that
polling it on every collection cycle would be wasteful even without
that, and an operator who already has to place the file makes exactly
one decision (when to refresh it) instead of enodia making a silent
background one. Config shape (`internal/config`, D19: this is data
that affects evaluation, so it lives in `enodia.yaml`, not
`settings.yaml`):

```yaml
cve:
  bdu:
    path: ./bdu-export.zip   # .xml, .zip, or .tar.gz/.tgz; relative to enodia.yaml's own dir
```

`Config.BDUPath()` resolves a relative path against the config file's
directory, the same convention resolver/inventory paths already use
elsewhere. CVE lookup is opt-in twice over: no `cve.bdu.path` set means
no lookup at all (`loadCVEIndex` returns a nil `*cve.Index`, and
`Index.Lookup` is nil-safe — the same "fact simply not available" shape
`ReasonNoResolver` already uses for lifecycle data), and it only
activates when `--config` is explicitly passed, even for `check --from`
(which otherwise never touches a config file at all, per D4) — a config
file merely sitting in the current directory must not silently turn CVE
correlation on.

**Parsing is streaming, never a full `Unmarshal`:** `internal/cve.LoadBDU`
walks the XML with `encoding/xml.Decoder` token-by-token, calling
`DecodeElement` only once it sees a `<vul>` start element, discarding
everything else immediately. Necessary at this file's real size — a
full in-memory parse of 615MB of XML would multiply badly through Go's
DOM-shaped unmarshal. Confirmed live: the real export parses in ~19s
with ~83MB peak RSS (`/usr/bin/time -v`). Only entries naming a product
`internal/cve.productSoftNames` maps get kept (confirmed live: the full
export tracks 90,000+ entries across every vendor FSTEC watches, the
overwhelming majority irrelevant to any probe this project has).

**Product mapping starts small and deliberately incomplete.**
`productSoftNames` currently maps `confluence`, `jira`, `keycloak`,
`postgresql` to their real BDU `<soft><name>` strings — a handful of
names verified against the live export, not an attempt at exhaustive
coverage in one pass. Real BDU data has a dozen-plus more Jira name
variants alone ("Jira Software Data Center and Server", "Jira Service
Management", ...); expanding this table incrementally as more products
get verified is the intended shape, the same way `probe/registry.go`
grows one probe at a time rather than all at once.

**Version-range parsing rules, pinned against two real, independently
documented CVEs rather than guessed:**

- Bare `"до X"` (no suffix): X is the first **safe** (fixed) version —
  excluded from the vulnerable range. Confirmed: Confluence's own real
  fix version `8.3.3` must not match `от 8.0.0 до 8.3.3`.
- `"до X включительно"`: X is the last **vulnerable** build — included
  in the range. Confirmed against a kernel-style real entry (`от 4.5 до
  4.9.192 включительно`), and cross-checked against Log4Shell
  (CVE-2021-44228): the real first-safe release `2.17.0` must not match
  a bare `до 2.17.0` entry.
- `"от"` is optional on a bounded range (`"X до Y"` with the leading
  word dropped) — found live in 53 of the export's 70,878 distinct
  `<version>` strings, initially mis-rejected until
  `bduBoundedRangePattern` stopped requiring it.
- A bound must be pure digits-and-dots (`cleanVersionParts`, backed by
  `^\d+(?:\.\d+)*$` against the *entire* trimmed string) — not
  `version.Parts`/`version.Core` directly, which extract a numeric
  prefix too permissively and would silently accept garbage bounds as
  real ones (`"24.2R2-EVO"` → `24.2`; a literal date used as a bound,
  `"2015-04-01"` → `2015`). Caught by running the parser against the
  full real 70,878-string corpus before trusting it, not by inspection.
  Final acceptance: 66.4% parse cleanly; the rest is genuinely
  non-version vendor firmware text, not a parser bug.
- A bare single version with no range syntax at all is treated as an
  exact-point range (`[X, X]`, inclusive both ends).

**Known limitation, accepted rather than fixed:** a single BDU `<vul>`
can list several `<soft>` ranges for the *same* product name, one per
maintenance branch. `Index.Lookup`/`Finding.Matches` has no way to tell
which branch a range belongs to beyond its numbers, so an exact
branch-fix version can still match a numerically wider *sibling*
branch's range (confirmed against the real Confluence entry above:
`8.3.3`, safe on its own branch, still matches the `до 8.5.2` sibling
range; `8.5.2` itself matches none, correctly). Between silently
missing a real vulnerability and occasionally asking an operator to
double-check a version that's actually already safe, this project
takes the side that doesn't risk the miss.

**Cache mirrors `resolver.Cache`'s convention but not its TTL.**
`cve.DefaultCacheDir()` uses `os.UserCacheDir()/enodia/cve`, the same
as `resolver.Cache` — never `/tmp`, an explicit requirement, not the
obvious default. Unlike `resolver.Cache` (which fronts a live HTTP
source needing periodic refresh), there's no TTL: the cache key is the
source file's own `mtime` + size, since the operator alone controls
when the file changes at all. A stale or corrupt cache falls back to a
full re-parse; a failed cache *write* only warns, never fails the run.

**CVE severity is not yet wired into `OverallSeverity` or exit codes.**
`Assessment.CVEs []cve.Finding` (D7: BDU's own free-text `Severity`
field is carried through as-is, a fact, not a verdict this project
computed) and `check`'s compact view's new CVES column are both
count/presence only — whether a CVE match should escalate severity,
and how, is an open policy question left for a future decision, not
decided by omission here.

Not addressed by this decision: whether this warrants a MAJOR version
bump. By this project's own semver convention (PATCH = fixes, MINOR =
new backward-compatible functionality), this doesn't need one — an
additive, opt-in config block and additive struct fields — but calling
it a 2.0 milestone is a legitimate marketing choice to make at release
time, not a technical requirement decided here. (Decided at release time:
shipped as 2.0.0+0, as a milestone — nothing in it breaks compatibility.)

**Extended by D31**, which adds NIST NVD as a second, independent
source alongside BDU, sharing this decision's operator-supplied-file
design and its `versionRange` matching engine (generalized from this
decision's original `bduRange`).

---

## D31 — NVD added as a second CVE source, alongside BDU

**Decided.** After D30 shipped BDU-based correlation, the same
capability was checked against NIST's NVD (nvd.nist.gov) too — not to
replace BDU, but because NVD's CPE-match version ranges turn out to
solve the exact same problem D18/D30 already describe, sometimes more
precisely than BDU's own data, and because a real, still-live NVD
export requires no live polling either, matching D30's core operator-
supplied-file requirement.

**The classic per-year JSON feeds were not actually retired.**
First guessed (wrongly, from stale memory, not verified) that NVD's
downloadable bulk feeds had been sunset in favor of API-only access.
Checked live and that was false: `nvd.nist.gov/feeds/json/cve/2.0/
nvdcve-2.0-<year>.json.gz` (also `.json.zip`, plus per-file `.meta`
sidecars carrying `sha256`/`size`/`lastModifiedDate`) are still served
for every year 2002 through the current one, the current year's file
actively updated same-day. `recent`/`modified` incremental feeds (last
8 days) exist too but aren't used here — the operator re-downloading a
whole year file occasionally is simpler than enodia reconciling
incremental deltas, and fits the same "operator decides the refresh
cadence" shape D30 already established.

**Confirmed live against real data, not the separate CPE dictionary
API:** an NVD CVE record's `configurations[].nodes[].cpeMatch[]`
carries a `criteria` CPE 2.3 string plus up to four bound fields
(`versionStartIncluding`/`versionStartExcluding`/
`versionEndIncluding`/`versionEndExcluding`) — the same product-own-
numbering shape BDU's ranges already have. Fetching the live
`cves/2.0` API for CVE-2023-22515 (the same real CVE D18/D30 use)
confirms this: three Confluence Data Center ranges and three Server
ranges, each carrying *both* its own lower and upper bound
(8.0.0–8.3.3, 8.4.0–8.4.3, 8.5.0–8.5.2). That's strictly better than
BDU's equivalent entry for the very same CVE, whose three ranges all
share one lower bound (8.0.0) and only vary the upper — the exact
shape behind D30's accepted overlapping-branch limitation. NVD simply
doesn't have that limitation for this CVE: confirmed live (against the
real 2023+2024 yearly exports) that Confluence's real fix version
`8.3.3` matches zero NVD ranges, where it matches two of BDU's.

The separate CPE dictionary (`cpes/2.0`) turned out to be the wrong
tool for building the product mapping: it doesn't even list
`confluence_server`/`confluence_data_center` as registered products
(only a bare `confluence`), yet CVE-2023-22515's own `criteria` use
exactly those two strings. The dictionary catalogs known
product+version combinations for browsing/autocomplete; it is not
authoritative for what criteria strings a CVE's own configurations
actually reference. `productCPENames` (`internal/cve/productmap.go`)
is therefore built from real CVE records directly, the same
live-verification discipline `productSoftNames` already used for BDU.

**Two more real quirks found live, not guessed past:**

- Keycloak's real CVE history uses two different NVD vendors for the
  same open-source project: `keycloak:keycloak` (older CVEs) and
  `redhat:keycloak` (newer ones) — an apparent vendor re-registration,
  not a fork or rename. `redhat:single_sign_on` (Red Hat's differently
  versioned commercial productization) is deliberately excluded — its
  version numbers don't correspond to upstream Keycloak's at all.
- Some Atlassian products distinguish Server from Data Center via the
  CPE product slug itself (Confluence), others via the CPE
  `sw_edition` field on one shared slug instead (Jira Service Desk:
  confirmed live on CVE-2019-14994/-15003, one `jira_service_desk`
  product with `sw_edition` set to `server` or `data_center`).
  `productCPENames["jira"]` only lists the slug-distinguished variants
  that correspond to Jira Software (what enodia's own `jira` probe
  targets) — `jira_service_desk`/`jira_service_management` is a
  different product with its own versioning, deliberately not mapped
  here, and matching an `sw_edition` split wasn't attempted for this
  first pass. (D33 adds it, for GitLab's CE/EE split.)

**Config, cache and matching engine are shared with BDU, not
duplicated.** `cve.nvd.path` (`NVDSpec`, `Config.NVDPath()`) is BDU's
`cve.bdu.path` sibling, same relative-to-config-file resolution. `path`
may be a single file (`.json`/`.json.gz`/`.json.zip`) or a directory —
NVD ships one archive per year, so an operator who wants several just
points `cve.nvd.path` at the directory they downloaded them into,
rather than needing a fetch helper in enodia itself (D30's "enodia
never fetches this itself" applies here unchanged: no `enodia cve
fetch-nvd` subcommand was added, on purpose — curl/cron on the
operator's own side is one command, not worth a new maintained code
path). `bduRange` was generalized into a source-neutral `versionRange`
(adding a `LoInclusive` flag `bduRange` never needed — BDU's own "от X"
text has no exclusive-lower-bound form, but NVD's
`versionStartExcluding` does) and reused as-is for NVD's numeric bound
fields, no separate range-matching implementation. The on-disk cache
(`loadCached`) was generalized from "one source file's mtime+size" to
"a set of file signatures", so `LoadNVDCached` also correctly
invalidates when a directory gains or loses a yearly archive, not only
when an existing one's content changes. `Finding` itself gained a
`Source` field (`"bdu"`/`"nvd"`) and its `BDUID`/`SoftName` fields were
renamed to `AdvisoryID`/`MatchedName` to stop being BDU-specific names
for a now source-neutral concept; `loadCVEIndex`
(`cmd/enodia/pipeline.go`) loads whichever of `cve.bdu.path`/
`cve.nvd.path` are configured (independently — either, both, or
neither) and combines them with `cve.MergeIndex`, so a product's CVE
list can carry findings from both sources side by side.

**Not modeled: NVD's node-level AND/OR/NOT configuration logic.** A
CVE's `configurations` can express boolean preconditions across
multiple CPEs (e.g. "vulnerable only if product X AND library Y are
both present"). This project doesn't reconstruct that: every
individual `vulnerable: true` cpeMatch entry for a mapped product is
recorded independently, regardless of which node or operator it came
from. An enodia probe only ever reports one product and one version
per observation, so there is no second CPE available to evaluate a
real AND against regardless — the same false-positive-over-silent-miss
bias D30 already accepts for BDU's overlapping branches applies here
for the same reason.

**A cpeMatch with no version bounds and no literal version in its own
CPE string (`version: "*"`, no known fix published) is treated as
matching every probed version**, not discarded — confirmed this is a
real, legitimate shape in live data (a CVE with no fixed version yet),
not just a hypothetical edge case worth guessing about. **Reversed by
D33** once measured against the full exports: those matches turned out
to be overwhelmingly 1999-2016 CVEs attached to current releases.

Verified live end-to-end against two full real yearly exports (2023 +
2024, ~40,000 CVE records, ~40MB compressed): parses in ~7s at ~26MB
peak RSS, and correctly reproduces CVE-2023-22515's known Confluence
ranges plus several other real, independently checkable Confluence and
Jira CVEs from that period (e.g. CVE-2024-21683/-21685 against real
Jira Server 9.4.x/9.12.x LTS ranges).

**Then re-verified against every year NVD publishes, not just two.**
All 25 yearly exports (2002–2026, ~222MB compressed) were downloaded
and checked against each year's own `.meta` sha256 (which, confirmed
live, hashes the *uncompressed* JSON, not the `.gz` itself — the first
naive check against the compressed bytes predictably failed all 25
before this was caught). Parsing all 25 at once: ~35.6s, ~90MB peak
RSS. The same CVE-2023-22515/CVE-2024-21683 checks above still hold at
full scale, and `internal/cve/testdata/nvd_full_products.json` freezes
this into a real, committed regression fixture: every one of the 561
real CVE records (out of the full ~270,000) whose `configurations`
mention a `productCPENames`-mapped CPE, trimmed to only the fields
`LoadNVD` reads (English description, best available `baseSeverity`,
configurations) — the same "real but reduced" treatment `sample.xml`
already got for BDU. `internal/cve/nvd_full_test.go` re-runs the exact
checks above against it, so a future change to the matching logic gets
caught against real multi-decade data, not only the small hand-built
`sample_nvd.json`.

---

## D32 — HTML CVE detail modal is pure CSS, not JavaScript

**Decided.** `check`/`export --format html`'s compact view carried only
a bare CVE count (D30/D31) with no way to see which CVEs, their
severity, or a link to read more, without re-running the tool with
`--format json`. Requested directly: an info icon next to the count
that opens a modal listing each finding.

**No JavaScript, in either Assets mode.** The obvious implementation —
a shared `<dialog>`, one click handler reading a `data-cves` JSON
attribute, `.showModal()` — was built first and then reverted:
`TestHTMLIsSelfContained` already enforces, and long predates this
decision, that the **default inline report carries zero `<script>`
tags at all** (D19: "fully offline single file"). That test is not
incidental — it is exactly the guarantee an operator on a closed
network relies on. A CVE detail popup is not worth becoming the one
exception to it.

Instead, the modal is one CSS pseudo-class: `:target`. Each compact-view
row with findings gets its own `<div id="enodia-cve-modal-N">` (an
overlay, `display: none` by default), and its info cell is a plain
`<a href="#enodia-cve-modal-N">` — clicking it navigates the page's URL
fragment to that id, which `#enodia-cve-modal-N:target { display: ... }`
then reveals; a full-viewport `<a href="#">` behind the dialog content
acts as a click-to-close backdrop, and an explicit close link resets
the fragment the same way. This works identically in both Assets modes
and needed no change to the D19 test at all — the honest outcome of
picking a design that doesn't need one.

**Real trade-off accepted, not overlooked:** no Escape-to-close and no
focus trap — both need JavaScript to implement, and `cdnModeScript`'s
own doc comment already made the same call for the alert-dismiss
feature ("pulling in a JS bundle just for one button's click handler
isn't worth it"). Click-the-backdrop and an explicit close link cover
the same need with plain HTML.

**Per-row modal blocks, not one shared dialog.** The JS version could
share one dialog, populated on click; the CSS version can't (`:target`
needs a real element per anchor), so every row with findings gets its
own overlay block emitted once after the table. Real per-row finding
counts are small (single digits, confirmed against both the hand-built
fixtures and the 561-record full-scale one), so repeating a short
block per row is simpler and more robust than trying to force the
data through a single reused shell.

**Every CVE ID links to `nvd.nist.gov/vuln/detail/<CVE-ID>`, regardless
of source.** A CVE ID is the one identifier BDU and NVD findings both
carry, so it's the one link guaranteed correct either way — verified
live at `nvd.nist.gov` throughout D31's own work.

**Corrected after this decision first shipped:** `bdu.fstec.ru`'s own
per-vulnerability page was initially left unlinked, believed
unreachable when checked live from this environment. It wasn't
actually unreachable — the site presents its own (Russian national/GOST)
TLS certificate, which curl's default trust store rejects outright, the
same way a browser without that CA installed would show a hard TLS
warning rather than a slow timeout; `curl -k` (skip certificate
verification, appropriate for a one-off manual check of a known public
URL, not something this project's own code does) got past that and
confirmed the real shape live: `https://bdu.fstec.ru/vul/<id>`, the
`BDU:` prefix stripped from the identifier (`BDU:2023-06364` ->
`/vul/2023-06364`) — confirmed against that exact real entry, whose page
does carry `CVE-2023-22515`. A `bdu`-sourced Finding now links its
`AdvisoryID` there via `bduAdvisoryURL`, in addition to its CVE ID's NVD
link when it has one; a `bdu` Finding with no CVE ID at all (`Finding.
CVEIDs` can be empty, BDU's own doc comment already notes this) now
links via that BDU URL too, rather than the plain unlinked text this
decision originally shipped with. An `nvd`-sourced Finding never gets a
BDU link, regardless of what its `AdvisoryID` (the CVE ID again, for
that source) happens to look like.

Markup reuses Bootstrap's own class names (`modal-dialog`,
`modal-dialog-centered`, `modal-dialog-scrollable`, `modal-content`,
`modal-header`, `modal-body`, `btn-close`) as requested, without the
`.modal` wrapper Bootstrap's real JS-driven markup would use — the
overlay `<div>` gives `.modal-dialog-centered` the same fixed,
full-viewport ancestor to center against that `.modal` normally would,
so its CSS resolves the same way even without the wrapper. CDN mode
gets Bootstrap's full styling on these classes for free; inline mode's
own `htmlCSS` gives the same class names a minimal bare-bones
equivalent — one markup shape, two stylesheets, the same approach
`toneClass` already uses for table row coloring.

**Corrected after a screenshot of the real CDN-mode report:** dropping
the `.modal` wrapper was wrong. Bootstrap 5.3 declares every
`--bs-modal-*` custom property (background, width, padding, border) on
`.modal` itself, so without it `.modal-content` had no background and
no width — the dialog rendered as transparent text across the whole
page. The overlay now carries `class="modal enodia-cve-modal-overlay"`;
Bootstrap's own `.modal { display: none }` loses to
`.enodia-cve-modal-overlay:target` on specificity, so `:target` still
decides visibility, and inline mode has no `.modal` rule to interfere.
Verified this time by rendering both modes in headless Chromium, not
only by asserting on markup.

**Extended to the drift view** on request: drift now ends in the same
CVES column (`cveCount`, shared with compact) with the same info link
and modal. Both views build one row per Assessment in
`r.Assessments` order, which is what lets the shared `writeCVESection`
map row *i* back to its findings; lifecycle and fleet don't carry the
column (fleet groups several instances per row, so "this row's CVEs"
has no single answer there). Overlay anchors include the view name
(`enodia-cve-modal-compact-N` / `-drift-N`), so the two sections'
overlays for the same row never collide when all four render on one
page, and `--view drift` on its own still carries its own overlays
instead of linking to compact's absent ones.

---

## D33 — CVE mapping for every probe, edition-aware matching

**Decided.** D30/D31 mapped four products (confluence, jira, keycloak,
postgresql) as a deliberately small start. Asked to go through every
probe instead, against the operator's own full exports (NVD 2002-2026
yearly files and BDU's `vulxml.zip`, at `/var/lib/enodia/cve/{nvd,bdu}`
on the test host), this decision maps **53 CVE products** — every probe
with usable data in either source.

**Method, not guesswork.** Both exports were reduced to a full
inventory first: 122,139 distinct NVD `(part, vendor, product)` triples
with their CVE counts and `sw_edition` values, and 26,859 distinct BDU
`(vendor, name)` pairs. Candidates for each of the 90 registered
probes were pulled from those by name, checked by hand, and written
into one spec file; a script then required every pair in it to exist
verbatim in the inventories before the Go tables were generated from
it (zero missing) — a typo in a vendor string doesn't fail loudly, it
silently matches nothing.

**Deliberately not mapped, with the reason each time:**

- General-purpose Linux distributions (debian, ubuntu, rhel, alma,
  rocky, fedora, РЕД ОС, Astra Linux, …): tens of thousands of CVEs each
  (debian_linux alone: 10,005 in NVD; Astra Linux SE: 15,208 in BDU),
  but they're *package* vulnerabilities. A release number can't say
  which packages have been patched since — the same mismatch D18 ruled
  OSV.dev's distro ecosystems out for.
- The BSDs and Solaris: base-system CVEs, but NVD keys their patch
  levels (FreeBSD's `-p5`, OpenBSD errata) in the CPE `update` field,
  which this package doesn't read — matching on the release alone would
  flag a fully patched host with every CVE ever fixed in that release.
- ESXi and vCenter: same `update`-field problem, measured — 934 of
  roughly 1,000 recent ESXi/vCenter entries are `7.0` + `update_1`-style
  literals, so the result would be either nothing or everything.
- Synology DSM: bounds like `6.2.4-25556-3` (version-build-update),
  which the strict bound parser rejects — every one would be dropped.
- TrueNAS: three `truenas_firmware` entries only, versioned
  differently from what the probe reports.
- No usable data at all in either source: kitsu, zou,
  postgres_exporter, p4p, perforce-swarm.
- Explicitly excluded sub-products with their own, unrelated
  versioning: HAProxy Enterprise, NGINX Plus, Jaeger UI, Nextcloud's
  and Bitwarden's desktop/mobile clients, Zabbix agent, Oracle HTTP
  Server, Pivotal's Redis, GitLab Runner, Jira Align and Jira Service
  Management.

**BDU is now matched on (vendor, name), not name alone.** The same
`<soft><name>` appears under different vendors in the real export —
"HTTP Server" is both Apache Software Foundation's and Oracle Corp.'s
(Oracle HTTP Server, its own 12.2.1.x numbering), and name-only
matching would have handed Oracle's findings to Apache httpd targets.

**`cve.Subject` translates an observation before lookup.** One probe,
`ssh`, covers unrelated implementations: its Version is the whole
RFC 4253 software string, so `OpenSSH_…` looks up `openssh`,
`dropbear_…` looks up `dropbear`, and any other SSH stack gets no
lookup at all rather than borrowing OpenSSH's CVEs. The probed version
is compared by its numeric spine (`version.Core`: `9.6p1` → `9.6`):
bounds keep D30's strict whole-string rule, but NVD's own OpenSSH
bounds are plain `9.6`/`10.4`, so rejecting a suffixed probed version
outright would have made OpenSSH match nothing.

**Edition-aware matching.** NVD's CPE `sw_edition` is carried into
`Finding.Edition`. GitLab CE and EE share one version numbering but not
one CVE list — confirmed: of 19.2.2's nine real NVD findings, five are
EE-only. The gitlab probe already reports `/api/v4/version`'s own
`enterprise` boolean in Extra (a `-ee`/`-ce` version suffix is the
fallback), so a CE instance now sees 4 of those 9 and EE sees all 9.
When a probe doesn't know its edition, every finding is kept —
Grafana, MongoDB, Nextcloud and Vault all have edition splits in the
data but no probe signal for it yet, so they stay unfiltered.

**Reverses D31 on "no version constraint".** A cpeMatch with neither
bounds nor a version in its CPE string (`*`) was read as "every
version, forever". Measured against the full exports, those matches
were almost all noise: ten of Apache httpd 2.4.58's eleven were CVEs
from 1999-2008, 64 of macOS 14.4's 67 from 1999-2016. NVD's `*` there
meant every version that existed when the CVE was analyzed, not every
version released after. They're now dropped; the accepted cost is the
rare genuinely unfixed-yet CVE recorded that way.

**Fixed along the way: the cache never noticed enodia itself
changing.** Its freshness check was the source files' mtime and size
only, so an upgrade adding products would have kept serving the old
index — without those products — until the operator happened to
replace an export file. Cache entries now carry a fingerprint of
`cacheFormat` plus both product tables, and any mismatch rebuilds.

**The modal also links cve.org** (`/CVERecord?id=…`) next to NVD — the
CNA-published record NVD's own page enriches, confirmed live for
CVE-2026-85706 (published by GitLab as its own CNA) — and shows an
edition next to the source when a finding has one.

Measured end-to-end with the real binary against the operator's real
exports: first run ~57s and ~285MB (parsing both sources in full, all
53 products), every later run ~0.8s from the ~52MB on-disk cache.
Spot-checked against known data: GitLab 19.2.2 CE/EE as above;
`dropbear_2022.83` gets no findings because NVD's own Terrapin
(CVE-2023-48795) range for Dropbear ends *before* 2022.83 — followed
as data, not second-guessed (D7).

---

## D34 — CVE block from the active config; editions for Vault, Nextcloud, MongoDB; Cisco dropped

**Decided, three unrelated items.**

**The cve block now comes from whichever config the run uses.** D30
had `loadCVEIndex` require an explicit `--config`, reasoning about
`check --from` (which otherwise needs no config at all): a file merely
sitting in the current directory shouldn't silently switch CVE
correlation on. In practice that reasoning broke the normal case —
reported directly as "GitLab still shows a dash under CVES". Without
the flag, `config.Locate` still finds the config (`$ENODIA_CONFIG`,
`./enodia.yaml`, `~/.config/enodia/`, `/etc/enodia/`) and the run's
targets come from it, but that same file's `cve:` block was dropped
without a word. Reproduced against a fake GitLab 19.2.2-ee endpoint:
0 findings via auto-location and via `$ENODIA_CONFIG`, 9 with an
explicit `--config`. Every `serve` deployment under systemd or Docker
would have shown no CVEs at all. Now the same `config.Locate` result
drives both; no config located anywhere is still fine (nil index, no
error) for `check --from`, and a missing explicit `--config` is still
an error.

**Edition-aware matching for Vault, Nextcloud and MongoDB**, the same
way D33 did it for GitLab. Each probe now records its server's own
edition as a fact in `Extra["enterprise"]` (`"true"`/`"false"`), only
when the API actually says so:

- Vault: `/v1/sys/health`'s own `"enterprise"` boolean, present in the
  real recorded reply (`false` on the community dev server).
- Nextcloud: `status.php`'s `"edition"` — `""` on the real recorded
  community server. `"enterprise"` (any case) is what an Enterprise
  subscription is expected to report but has not been seen on a live
  instance, so any other non-empty value is left unreported instead of
  guessed at.
- MongoDB: `buildInfo`'s `"modules"` array — empty on the real recorded
  community reply; Enterprise builds list `"enterprise"` there. Reading
  it meant generalizing the probe's BSON field scanner from one string
  field to any top-level field, plus string arrays.

A field the API doesn't send (an older release) leaves the key unset,
which `cve.Subject` treats as an unknown edition — every finding kept.
On the BDU side, which has no `sw_edition`, the separately listed
"Vault Enterprise", "Vault Community Edition", "Nextcloud Enterprise
Server" and "MongoDB Enterprise Server" products now carry their
edition into `Finding.Edition`, and the cache fingerprint includes it.
Measured against the real exports: Nextcloud 27.1.3 CE drops from 23
NVD findings to 11; Vault 1.15.2 and MongoDB 7.0.5 each lose one
EE-only finding.

Grafana stays unfiltered: its CVE data splits by edition too, but the
probed `/api/health` doesn't say which edition answered, and the
endpoint that does (the frontend settings' build info) hasn't been
checked against a live server — not worth guessing a vendor API shape.

**`cisco-ios-xe` dropped, not deferred.** D23/D29 kept it open pending
hardware. Decided against it: Cisco's lineup is a zoo of separately
versioned platforms (IOS, IOS-XE, IOS-XR, NX-OS, ASA …) with different
management APIs, one probe would cover almost none of it, and there's
no test hardware to verify any of it against. Treated like `tails` —
off the list, not waiting.


---

## D35 — CVE modal groups findings per CVE; structured CVSS ratings

**Decided.** Asked directly how the modal chose its text: it didn't —
every Finding showed its own source's text, so the same CVE appeared
once from BDU and once or more from NVD (once per matching CPE:
`confluence_server` and `confluence_data_center` are two findings for
one CVE-2023-22515), and the CVES count counted findings, not CVEs.

- **One line per CVE**, in the modal and in the count (`cveGroup`,
  `internal/render`). BDU and NVD findings for the same CVE ID merge;
  a BDU advisory citing no CVE stays its own line. This is presentation
  only — the JSON export keeps every per-source Finding as the fact it
  is (D7). Measured on the real exports: TeamCity 2023.05.4 goes from
  245 to 134, GitLab 19.2.2 EE from 13 to 9.
- **Text:** BDU's Russian title when BDU has the CVE, NVD's English
  description otherwise.
- **Rating:** a structured `Finding.CVSS` (version, base score,
  CRITICAL/HIGH/MEDIUM/LOW/NONE), parsed per source; the source's own
  `Severity` text is kept as-is. Shown as `CRITICAL · CVSS 3.1 9.8`,
  NVD's when it has one (the scoring authority BDU itself cites),
  BDU's otherwise, the raw text only when nothing parsed. CVSS 3.x is
  preferred over 4.0 and 2.0 when a record carries several, so every
  score in one list is on the same scale; within a version NVD's own
  Primary rating beats a CNA's Secondary one (they disagree in real
  data: CVE-2026-18252 is 7.3 from GitLab, 8.1 from NVD). NVD's
  metrics now include `cvssMetricV40` (18,587 records in the 2026
  file alone). BDU's pattern was built against all 96,135 severity
  strings in the real export with nothing left unparsed — beyond the
  common shape that took "Нет опасности" as a level, "оценка" without
  "базовая" on 4.0 ratings, and a decimal point instead of a comma.
- **Order:** by score, then severity, then newest CVE first (compared
  numerically, so CVE-2026-85706 sorts as newer than CVE-2026-9807).
- The modal is also `modal-xl` now (inline mode gets the same ~1140px
  from its own CSS).

Edition filtering (D33/D34) still applies per finding before grouping,
so a group can end up BDU-only for one edition: GitLab's
CVE-2026-18252 is EE-only in NVD, but BDU files it under GitLab with no
edition, so a CE instance still sees it — from BDU. That's the data,
not a bug.

`cacheFormat` bumps to 3, since cached findings now carry the parsed
rating.

The rating renders as two Bootstrap badges in one color — the level and
`CVSS <version> <score>` — requested on top of the text form:
`text-bg-danger` for CRITICAL and HIGH, `text-bg-warning` for MEDIUM,
`text-bg-info` otherwise. (Asked for as "danger for HIGH, info for the
rest"; CRITICAL got danger too rather than info, which would have made
the most severe level look the calmest.) `text-bg-*`, not `bg-*`: same
background, but Bootstrap also sets a readable text color. Inline mode
defines the same classes in its own CSS with Bootstrap's colors.

---

## D36 — `mariadb` is a separate probe, not a mysqlProbe flag

**Decided.** Found running 2.0 against a real fleet: `mysqlProbe` has
always rejected a MariaDB server's handshake outright ("this server is
MariaDB, not MySQL") rather than parse it — correct per D9, but it left
MariaDB with no probe of its own at all.

Both speak the identical wire format (`Protocol::HandshakeV10`); they
differ only in whether the version string carries MariaDB's own
"5.5.5-" compatibility mask, confirmed live (again) against a fresh
`mariadb:10.11` container to still be true today, byte-for-byte
identical to the fixture already captured for `mysqlProbe`'s own
rejection test. The shared packet-framing/NUL-termination logic moved
into `readMySQLProtocolVersion` (`mysql.go`), returning the *raw*
version with no MariaDB-specific interpretation at all;
`readMySQLHandshakeVersion` (mysqlProbe's own wrapper, kept under its
original name so its existing tests needed no changes) rejects the
masked shape same as before, and the new `mariadbProbe` (`mariadb.go`)
requires it — stripping the mask, then extracting the numeric spine and
keeping the vendor tag (`MariaDB-ubu2204`) in `Extra` rather than
discarding it, since `internal/version.Clean` doesn't recognize
`-MariaDB-<os tag>` as a suffix to strip. `endoflife.date` already has
a `mariadb` calendar (confirmed live), so this gets a real
`DefaultResolver` from day one, unlike several other recent additions.

---

## D37 — `pfsense` covers Community Edition only; Plus is a different product, rejected on sight

**Decided.** Confirmed live against three real pfSense CE hosts
(`2.7.2-RELEASE`, `2.8.1-RELEASE` ×2, real dev boxes): SSHing in and
reading `/etc/version` and `/etc/platform` in one round trip (same
combined-command shape `debian.go` uses) gives exactly the version
string pfSense's own dashboard shows, plus `pfSense` in the platform
file — no `pfSense-version` command exists (guessed first, confirmed
wrong live, cost nothing since it was checked before being relied on).

Netgate's commercial pfSense Plus is a different product built from the
same lineage, with its own calendar-based version scheme (`24.11`, not
`2.x.y-RELEASE`) — the same shape of split this project already made
for `vcenter`/`esxi` and `sonarqube-server`/`-community` (D9). No Plus
instance was available to test against, so `pfsenseProbe` rejects a
`pfSense-Plus` platform string on the strength of documentation alone
rather than guess at its real version format — flagged as such in both
the probe's own comment and its test, not presented as confirmed.

No `DefaultResolver`: `endoflife.date` has no page under `pfsense`,
`pfsense-ce` or `pfsense-plus` (confirmed 404 for all three) —
inventory-only, same as `gentoo`/`kali-linux`/`p4d`/`p4p`.

---

## D38 — `version.Clean` folds VMware's "Update N" shorthand into the numeric spine

**Decided.** Reported from a real fleet: a genuinely current, patched
vCenter/ESXi 8.0 host (observed `8.0.3`) showed as `ahead` of the
calendar's own latest, not `current`. Confirmed live against
`endoflife.date`'s real `vcenter`/`esxi` cycles: the `8.0` branch's
`latest` field reads `"8.0 U3k"` (vCenter) / `"8.0 Update 3k"` (ESXi)
— a space, then VMware's own "Update N" patch-level shorthand plus a
trailing patch letter neither product's own reported version string
has any way to express. `Clean` already collapses on the first
whitespace field before `Core`'s numeric-spine regex ever runs, so
`"8.0 U3k"` was read as bare `"8.0"`, silently losing the update
number — any real Update-3-or-later host then compared as newer than
a calendar entry that, in reality, already accounts for it.

Fixed in `internal/version.Clean` itself (a new `reVMwareUpdate`
regex, applied before the whitespace split), not in `evaluatePatch` or
anywhere product-specific: this is a decoration vendors hang off a
version string, precisely the class of thing `Clean`'s own doc comment
already claims to strip, and every other cycle for these two products
(`9.0`, `9.1`) already has a plain dotted `latest` with nothing to
fold. The trailing patch letter (`k`, `w`, ...) is dropped, not
folded in — a live host's own `8.0.3` has no matching digit for it, so
there is nothing to compare it against either way. Two other, older,
already-EOL cycles use different, unhandled VMware shorthands
(`"6.0 EP 25"`, `"6.5 ESXi650-202403001"`) — deliberately left alone:
neither is what was reported, and guessing at either's real shape
without a live host to confirm against would be exactly the kind of
invention D9/CLAUDE.md's working style warns off.

---

## D39 — LATEST/CYCLE in the report show the cleaned version, not the raw tag

**Decided.** Reported from a real fleet: GitHub-release-resolved
products showed the raw tag verbatim in the report's LATEST column
(`v2026.9.1`, `v1.0.68`) instead of a plain version — inconsistent
with every `endoflife`-resolved product's own cycle names, which are
already clean, and inconsistent with the *comparison* itself, since
`evaluatePatch` already calls `version.Clean` on its own copy of
`matched.Latest` before comparing — only the copy stored for *display*
(`Assessment.MatchedCycle`/`LatestInCycle`) was left raw.

Fixed at the one place both fields get set (`Evaluate`, right before
`evaluatePatch` runs): `version.Clean` applied to `matched.Cycle` and
`matched.Latest` before storing them into the `Assessment`, not a
GitHub-specific special case — an already-clean `endoflife` cycle name
like `"10.3"` round-trips through `Clean` unchanged, so this costs
those products nothing. Comparison logic in `evaluatePatch` and branch
detection in `evaluateBranch` still receive the original `matched`
struct untouched; only what gets displayed changed.

---

## D40 — Three BMC probes: `supermicro-bmc`, `dell-idrac`, `hp-ilo4`

**Decided.** The first hardware-management-controller probes in this
tree, all confirmed live against four real BMCs across three vendors,
all over HTTPS with HTTP Basic auth (`AuthSpec{Required: true, Kinds:
[]AuthKind{AuthBasic}}` — a real 401 without credentials confirmed on
every one of them) — no SSH, no IPMI-over-LAN, both firmly out of
scope: the ROADMAP's own "Redfish carries the firmware version" framing
turned out to hold for all three vendors, including one (`iLO 4`) whose
own service root doesn't call itself Redfish at all.

**`supermicro-bmc`** reads `GET /redfish/v1/Managers/1`. Confirmed live
against two real generations — an X12-series board (AST2600 chip,
firmware `01.05.25`) and an older X9/X10-era board (plain
"ASPEED"-branded, firmware `01.73.13`) — that neither carries a
`Manufacturer`/`Vendor` field anywhere in its Redfish tree the older one
can reach in one request, but both carry an `"Oem":{"Supermicro":{}}`
key on this exact resource. That's the D9 signal checked, deliberately
not a field only one generation actually has.

**`dell-idrac`** needs two requests, not one: confirmed live that a real
12G iDRAC's `Managers/iDRAC.Embedded.1` resource carries no vendor
marker of any kind — no `Manufacturer`, no `Oem` key at all — while
`/redfish/v1` itself carries `"Oem":{"Dell":{"ServiceTag": "...", ...}}`
and a `"Product": "Integrated Dell Remote Access Controller"` string.
First request confirms identity (and captures the service tag into
`Extra`); second reads `FirmwareVersion` off the Manager. `iDRAC.
Embedded.1` is the one Manager id checked — the standard Dell name for
the embedded controller, confirmed on this one real blade; a
differently-shaped controller would need its own fix, not a guess baked
in ahead of time.

**`hp-ilo4`** is scoped to iLO 4 specifically, not "HP iLO" generally:
confirmed live that iLO 4's own service root calls itself "HP RESTful
Root Service" with non-standard `@odata.type` values
(`"#ServiceRoot.1.0.0.ServiceRoot"`, not genuine Redfish's versioned
`"#ServiceRoot.v1_x_x.ServiceRoot"` shape) — a real pre-Redfish HP API,
not a Redfish implementation with rough edges. The specific resource
this probe reads (`GET /redfish/v1/Managers/1/` — note the trailing
slash, confirmed to matter live) happens to overlap with genuine
Redfish closely enough that the same `FetchHTTP`/JSON approach works
unchanged: an `"Oem":{"Hp":{}}` key for identity, and
`FirmwareVersion` — reported live as `"iLO 4 v2.82"`, parsed down to
`2.82` since the generation is already the product id, not something
worth repeating in every observation's own version string. iLO 5 is
fully Redfish-compliant and almost certainly needs a different check
(a real `Manufacturer`/`Vendor` field likely exists there the way it
doesn't on iLO 4) — no iLO 5 controller was available to confirm live,
so it gets no probe yet rather than a guessed one.

None of the three gets a `DefaultResolver`: BMC firmware is proprietary
hardware firmware with no public lifecycle calendar (confirmed 404
under every slug tried for all three vendors).

A Dell CMC (chassis-level management for a blade enclosure, as opposed
to a per-server iDRAC) was also found live during this same
investigation, on a blade-enclosure management address redirecting to
`/cgi-bin/webcgi/index` — an old-style web UI with no Redfish endpoint
at all (confirmed 404 at `/redfish/v1/`). Deliberately not built: a
different product from iDRAC, needing either RACADM or HTML-scraping to
read anything from, the same heavier shape D22 already rejected for
Redmine. Left for a future decision if it's ever actually wanted, not
silently folded into `dell-idrac`.

## D41 — `config validate` checks that `cve.bdu.path`/`cve.nvd.path` exist; `Config.Validate` does not

A typo'd or moved `cve.bdu.path`/`cve.nvd.path` used to pass `config
validate` clean and only fail later, deep inside `check`/`serve` when
the CVE index was loaded — exactly the class of mistake `config
validate` exists to catch ahead of time. `credentials_file` never had
this gap: `cfg.Build` already reads it through `LoadCredentials`.

The existence check lives in the `config validate` command
(`validateCVEPaths`), not in `Config.Validate`. `Config.Validate` runs
on every `Load`, including where the path legitimately doesn't exist
on the loading machine: a config written on one host for another, or
tests that only exercise path resolution. Existence is a property of
the machine the config is used on, so only the command that asks "is
this config ready to run here?" checks it. It checks existence only.
Whether the file actually parses is still left to `loadCVEIndex`, which
already reports that clearly.

## D42 — Package-level CVEs for Debian from the Debian Security Tracker

**Revisits D33,** which left the distributions unmatched because a
release number can't tell which packages have been patched since. The fix
is to stop matching on the release. The `debian` probe already holds an
SSH session, so it now reads the installed packages and the running
kernel in the same round trip. Findings come from the Debian Security
Tracker's JSON export (`cve.debian.path`), the same approach `debsecan`
uses. The operator downloads the file the same way as BDU and NVD.

**What the probe collects.**
- `dpkg-query`'s `source:Package` / `source:Version` into the new optional
  `Observation.Packages` (source package → version). The tracker is
  indexed by source package, and its fixed versions are source versions.
  Confirmed live: binary `acl 2.3.2-2+b1` is source `acl 2.3.2-2`.
- Only installed packages are kept (dpkg state `i`, `W`, `t`). `rc`
  packages (removed, config files left behind) are dropped: 51 of 1970 on
  the test host.
- A source package installed at several versions keeps its oldest one.
- `Extra["codename"]` (os-release `VERSION_CODENAME`) picks the tracker
  release.
- `Extra["kernel"]` is the running kernel's Debian version, taken from
  `uname -v`. `uname -r` is the ABI name.

The field is additive, so there is no inventory SchemaVersion bump. The
payload is about 28KB per host (1074 source packages on the test host).

**The running kernel replaces the installed `linux` version.** Confirmed
live on the test host:
- `linux-headers` 6.12.74-2 were still installed next to a running
  6.12.107-1. Matching the oldest installed version would have flagged
  CVEs the host no longer runs.
- A fixed kernel that is installed but not booted is still the vulnerable
  one, so the rule catches that case too.

**Only fixed-but-not-installed CVEs are reported.** A CVE is reported
when its status is `resolved` and its `fixed_version` is newer than the
installed version. A `fixed_version` of `0` means "never affected".
`open` and `undetermined` are dropped. Measured on the same
trixie host:
- 1327 CVEs are fixed but not installed: 1314 in the kernel (a reboot or
  upgrade to 6.12.111-1) and 13 in openssl (one pending upgrade). This is
  exactly what `apt list --upgradable` said was pending.
- About 2000 CVEs are open, 813 of them in the kernel. They are the same
  on every trixie host and nobody can act on them, so reporting them
  would bury the actionable ones under a permanent constant.

The count was cross-checked against a separate python3-apt script on the
real 78MB export, and the two matched exactly.

**One Finding per source package, not per CVE.** Its fields:
- `CVEIDs` lists every missing fix.
- `FixedVersion` is the newest fixed version among them, the version that
  closes all of them.
- `InstalledVersion` is what the host has.
- `Severity` is the tracker's own most urgent word. "not yet assigned"
  (about 80% of entries) is treated as no rating.

A per-CVE report would put 1314 lines, each with its description, in
every lagging host's modal, and a few hundred MB into a fleet HTML report.
Per package, the modal line is `linux 6.12.107-1 → 6.12.111-1`, with a
link to the tracker's source-package page and the CVE list as plain text
inside a `<details>`. The CVES column still counts CVEs (1327), not
packages.

**Version comparison is dpkg's own algorithm** (`version.CompareDebian`).
It was checked against python3-apt's `apt_pkg.version_compare` on about
4000 pairs of real tracker versions, committed as testdata.

**No on-disk cache.** The whole export parses in about 0.9s, with 60MB of
heap. A cache would only add a way to go stale.

**Known limits:**
- The tracker only carries releases the security team still supports.
  Today those are bookworm, trixie, forky and sid. Bullseye and older get
  no package findings, and the lifecycle axis already marks them EOL.
- Ubuntu (Canonical OVAL / USN) is a separate source with its own
  versioning and is not done yet.
- Astra Linux is Debian-derived but not covered by Debian's tracker.

## D43 — Package-level CVEs for Ubuntu, Linux Mint and the RHEL family from vendor OVAL

**Extends D42 to five more probes.** One source format covers them:
each vendor's own OVAL file, which is a plain download like the Debian
tracker. The config key is `cve.oval.path`: one file or a directory,
`.xml` or the vendors' `.xml.bz2`. Which release a file is for is read
from its content, never from its name:
- Ubuntu: from the definition ids.
- RHEL, Oracle: from `<platform>`.
- AlmaLinux: from its "AlmaLinux 9 is installed" criterion, because its
  definitions carry no platform element at all.

| Probe | File | Matched on |
|---|---|---|
| ubuntu | `com.ubuntu.<codename>.usn.oval.xml` | binary packages, running kernel |
| linuxmint | the same file, for its `UBUNTU_CODENAME` | binary packages |
| rhel | `rhel-<N>.oval.xml` (OVAL v2) | binary packages, module streams |
| rocky-linux | **`rhel-<N>.oval.xml`**, see below | same |
| almalinux | `org.almalinux.alsa-<N>.xml` | same |
| oracle-linux | `com.oracle.elsa-ol<N>.xml` | same, plus arch, FIPS and Ksplice variants |

**Not a full OVAL interpreter.** Every patch definition is reduced to its
"package NAME older than VERSION" checks (the approach Trivy and vuls
use), with the conditions that scope them. The rest of the criteria logic
is not evaluated:
- The OS-is-installed checks: the file is already per release.
- Package signing keys: the probe doesn't read signatures, so a
  third-party package with a distribution package's name is compared as
  if it were the distribution's. (Changed by D74.)
- kpatch state.

The scoping conditions each come from a real case:
- **Module streams.** RHEL, Alma and Oracle fix nodejs:18, nodejs:20 and
  non-modular nodejs 16 separately. The rpm probe reads each package's
  `MODULARITYLABEL` into `Observation.Modules`, and a package is only
  matched against its own stream's fixes.
- **Architecture.** Oracle writes separate x86_64 and aarch64 branches,
  matched against `uname -m`.
- **Oracle's FIPS and Ksplice rebuilds.** "openssl is fips patched" marks
  epoch-10 `_fips` packages. Before this rule, 11 of 12 advisories on a
  real Oracle 9.8 container were false positives. A variant fix applies
  only to a package whose release carries that marker, and the reverse.
- **Neighbouring releases.** A fix tagged `.elN` for a different major
  release than the file's is dropped. Oracle's ol9 file carries some OL8
  and OL10 definitions.

**Ubuntu's kernel check is corrected, not copied.** Canonical's OVAL
compares the running kernel's ABI alone (`6.8.0-35`) against the fixed
package version (`6.8.0-35.35`). The ABI alone sorts before that version,
so the kernel that carries the fix would read as still missing it. The
probe also reads `uname -v`, and the upload number from it (`#35-Ubuntu`,
or `#36~22.04.1-Ubuntu` for HWE) completes the version.

**Running kernels on rpm distributions.** dnf keeps three installonly
kernels. For a name installed at several versions, the one matching
`uname -r` wins, and otherwise the oldest.

**Validated against the reference tools, in containers of old images**
(RHEL UBI 9.4, AlmaLinux 9.0, Rocky 9.3, Ubuntu noble 2024-06, Oracle 9
with packages downgraded):
- **Ubuntu:** 56 of 56 advisories match `oscap oval eval` on the same
  file. That required removing oscap's own "unix family" applicability
  test, which reports "unknown" in a container.
- **RHEL:** 128 of 128 match oscap.
- **AlmaLinux:** 197 of 197 match oscap. At package level, 71 of the 73
  packages `dnf updateinfo list --security` names are found. The missing
  two, p11-kit and p11-kit-trust, are ALSAs absent from Alma's own OVAL
  file (they are in RHEL's), which is a gap in the vendor's data.
- **Oracle:** 22 of 22 match oscap, and 16 of 16 packages match dnf.

**Rocky's own OVAL is refused; Rocky hosts use RHEL's.** Measured on the
Rocky 9.3 container:
- `org.rockylinux.rlsa-9.xml` holds 13 of the 130 advisories dnf reports.
- It fails OVAL schema validation (`tst:unk` references), and oscap
  segfaults on it with validation skipped.
- It mixes el8 and el9 fixes in one definition.
- Its definitions carry fixed versions from unrelated later updates:
  RLSA-2022:5250 flags libxml2 below 2.9.13-6.el9_4.
- It carries CVE ids only in description text.

Rocky rebuilds RHEL's packages with the same version-release. Against
`rhel-9.oval.xml`, the same host flags all 52 packages dnf names, plus 7
more (rpm*, gawk, ca-certificates) whose CVE fixes Red Hat shipped as
RHBAs, which `--security` filters out. Loading a Rocky file is an error
naming the file to use instead.

**One Finding per package, as in D42.** `Source` is "oval".
- `AdvisoryID` / `AdvisoryURL` name the advisory that carries the newest
  fix. For AlmaLinux that is its ALSA, not the RHSA it cites first.
- `Advisories` lists every advisory the package is missing.
- `Severity` is the vendor's own word.
- Ubuntu kernel findings are named `kernel <flavour> (<uname -r>)`.

**Cached per file.** Parsing Ubuntu noble's, RHEL 9's, Alma 9's and
Oracle 9's files takes about 11s together, most of it bzip2. From the
cache, the whole `check` takes 1.3s. Invalidation is by mtime and size,
like D30/D31.

**Also fixed in D42's Debian matching:** source package `linux` is now
matched only against a running Debian kernel. A Proxmox VE host runs its
own kernel (`uname -v` says PMX, not Debian) but has Debian's
`linux-libc-dev`. Matching the headers package would have reported
hundreds of kernel CVEs against it. Proxmox itself gets no code: its
probe talks to the HTTPS API with a token. A `debian` target over SSH
to the same host (its os-release is Debian's) gets its package CVEs,
minus the Proxmox-built packages, which have no public feed.

**Not covered:**
- The OVAL-free rpm distributions: CentOS Stream, Fedora, Amazon Linux
  and openSUSE (SUSE has OVAL; not done yet).
- Astra Linux and RED OS: Debian and RHEL rebuilds with their own
  versions, to be looked at against real hosts.
- Ubuntu's `oci.*` OVAL variant, which checks the dpkg status file with
  regexes instead of packages. It is refused with a pointer to the right
  file.

## D44 — Package-level CVEs for Alpine from secdb

**Same model as D42/D43.** Alpine publishes one JSON file per branch
and repository: `https://secdb.alpinelinux.org/<branch>/main.json` and
`community.json`. The operator downloads them into `cve.alpine.path`,
which is one file or a directory. Each file names its own branch in
`distroversion`, and `main` and `community` merge per branch. A host's
branch is its `VERSION_ID` major.minor (3.20.3 → v3.20). Edge has no
numbered branch and gets no findings.

**What the probe collects.** The `alpine-linux` probe reads
`/lib/apk/db/installed`'s `P:`/`V:`/`o:` lines. It keys packages by
**origin**, because secdb is keyed by aport and not by binary package:
`libcrypto3` and `libssl3` are both `openssl`. alpine:3.20.0's 14 binary
packages come from 9 origins. When several binaries of one origin sit at
different versions mid-upgrade, the oldest is kept.

**How the data is read:**
- `secfixes` maps a fixed version to the CVEs it fixes.
- A `"0"` key means "never affected" and is skipped.
- Only CVE ids are kept from each entry: `"CVE-2021-27219 GHSL-2021-045"`
  keeps its CVE.
- The 61 entries (of 17,859 across v3.20 and v3.22) that cite no CVE at
  all, such as `ALPINE-13661` or `DW202402-001`, are dropped.

**Version comparison is apk-tools 2.x's own** (`version.CompareAPK`).
It was checked against `apk version -t` on about 5300 pairs of real
secdb versions, committed as testdata. apk's quirks are kept on purpose:
a second trailing letter ends the comparison, so apk itself calls
`0.9.8zh` and `0.9.8zg` equal.

**Validated on alpine:3.20.0.** All secdb candidates were compared with
the real `apk version -t` inside the container. This gave 4 origins
(busybox, musl, openssl, zlib) and 34 CVEs, and enodia finds exactly the
same. The fixed versions (musl 1.2.5-r3, busybox 1.36.1-r31) are the ones
`apk upgrade` moves them to.

One Finding per origin, `Source` "alpine", linked to the origin's page
on security.alpinelinux.org. secdb carries no severity. There is no
cache: the files are a few hundred KB.

## D45 — `freeradius` is an SSH probe; its lifecycle is read per branch from GitHub tags

**The version can't come from the network.** RADIUS has no version
exchange. FreeRADIUS's Status-Server reply carries statistics counters
only: 3.2.10's `dictionary.freeradius*` define no version attribute at
all. The probe SSHes in and runs the server's own `-v`. It tries
`freeradius` (Debian/Ubuntu) and `radiusd` (RHEL-family, source builds),
first by name and then by `/usr/sbin` path, because a non-login SSH
session's PATH often lacks `/usr/sbin`. Confirmed live against the
production host it was built for:
- `radiusd: FreeRADIUS Version 3.2.10 (git #9071ea041), …` gives
  `3.2.10`, and the git hash goes to `Extra["git"]`.
- That host runs FreeRADIUS in Docker and has no binary on the host at
  all. `options.container: <name>` runs the same command through
  `docker exec` (`options.container_runtime: podman` for Podman). The
  SSH user needs to be allowed to use the runtime.
- The container name is checked against Docker's own name pattern before
  it goes into the remote command.

**`github-tag-branches` resolver.** endoflife.date has no FreeRADIUS page
(404), and FreeRADIUS publishes tags like `release_3_2_10`. It maintains
3.0.x and 3.2.x side by side: `release_3_2_10` and `release_3_0_28` are
both among its newest tags. A single "latest tag" cycle would call a
fully patched 3.0.28 "behind 3.2.10". The new resolver type is the
existing `github-tags` source with one Cycle per major.minor branch, each
branch's highest tag as its Latest, read from GitHub's maximum page of
100 tags (back to 0.9.x). Confirmed live:
- 3.2.10 reads as current and latest.
- A 3.0.19 observation reads as behind 3.0.28, with a newer branch.

pgAdmin keeps plain `github-tags`, because its minor numbers are
releases, not branches.

**CVEs: NVD `freeradius:freeradius`, BDU "FreeRADIUS Development Team" /
"FreeRADIUS",** both verified verbatim in the full exports (459 NVD
matches). A 3.0.19 observation gets 6 CVEs, BlastRADIUS (CVE-2024-3596)
included. NVD's range for BlastRADIUS is only `versionEndExcluding
3.0.27`, with nothing for the 3.2 branch (fixed in 3.2.5), so a 3.2.3 host
gets no finding for it. That is followed as data, the same as D33's
Dropbear case, not patched over.

## D46 — Package-level CVEs for Astra Linux and RED OS from their own OVAL

**Their upstream's data doesn't apply; their own does.** Both are
rebuilds whose package versions are the vendor's, not upstream's.
Confirmed live in epicmorg/astralinux:1.7-main and :1.8-main:
- Astra 1.7 is Debian 10 (buster) underneath (`/etc/debian_version`
  10.0), with pieces from newer releases: curl `7.88.1-10+deb12u15.astra1`
  from bookworm, openssl `1.1.1w-0+deb11u2-astra10` from bullseye.
- Astra 1.8 is bookworm with openssl `3.4.0-2-astra9` from trixie/sid.
- Nearly every package carries `.astraN` / `-astraN` / `+ciN` rebuild
  suffixes.

Against the Debian tracker this breaks in both directions:
- buster isn't in the tracker at all any more.
- For 1.8, whether `1.2.13.dfsg-1.astra2` sorts before or after Debian's
  `1.2.13.dfsg-1+deb12u1` is decided by dpkg's character order (`.` after
  `+`), not by whether the fix is in.

RED OS likewise uses its own releases: `.el7` on 7.3, `.red80` on 8.0.

Both vendors publish OVAL, and it fits D43's extractor almost unchanged:

| | File | Tests | Advisory |
|---|---|---|---|
| Astra Linux SE | `https://dl.astralinux.ru/astra/oval/<1.7\|1.8>_x86-64/oval-definitions-alse-<1.7\|1.8>.xml` | `dpkginfo`, binary packages, dpkg versions | the bulletin (1.8; `№ ` stripped), or BDU (1.7 cites none) |
| RED OS | `https://redos.red-soft.ru/support/secure/<7.3\|8.0>/redos.xml` | `rpminfo`, binary packages, rpm versions | its `ROS-…` bulletin |

**The differences from D43:**
- Every definition is `class="vulnerability"`, one per CVE, each holding
  the fixed versions, and not `class="patch"`. Those are read only for
  these two vendors. RHEL-family files use the class differently.
- Releases are minor versions ("Astra Linux 1.8", "RED OS 7.3"), matched
  on the probe's major.minor (Astra's `1.8.6`, RED OS's `7.3.1` or `7.3`).
- Both also cite BDU (`source="FSTEC"`). A vendor bulletin wins over it,
  and BDU is the advisory only when there's nothing else.
- RED OS carries severity; Astra doesn't.

**What the probes collect.** The `astra-linux` probe adds dpkg's binary
package list to its `/etc/astra_version` read. `redos` now collects rpm
packages like the RHEL family.

**Validated against `oscap oval eval` on the vendors' own files**, in
the images above plus registry.red-soft.ru/ubi7/ubi and ubi8/ubi. The
CVE sets are identical:
- Astra 1.7: 205 of 205.
- Astra 1.8: 48 of 48, after downgrading 10 packages from Astra's frozen
  1.8.1/1.8.2 repositories. The fresh image has 1.
- RED OS 8.0: 60 of 60.
- RED OS 7.3: 53 of 53, on registry.red-soft.ru/ubi7/ubi:7.3.7-260727.
  oscap took about 20 minutes on that 82MB file (68,835 tests).

**Not covered:**
- Astra's kernel packages are named per series (`linux-image-6.1-generic`)
  and compared as installed, not as running.
- Astra's arm and s390x OVAL files exist (`4.7_arm`, `3.8_s390x`) but
  weren't tested.

## D47 — MariaDB 11.0+ is recognised by its "-MariaDB" version tag, not only the "5.5.5-" mask

**Found on a real fleet.** D36 told MariaDB from MySQL by the `5.5.5-`
compatibility mask alone. MariaDB 11.0 dropped the mask. Real 11.4 and 12.3
servers answer `11.4.9-MariaDB-ubu2404-log` and `12.3.3-MariaDB-ubu2404`, so
`mysql` had been recording them as MySQL (against MySQL's lifecycle) and
`mariadb` would have refused them. Re-captured from the mariadb:11.4 and
mariadb:12 images: `11.4.13-MariaDB-ubu2404`, `12.3.3-MariaDB-ubu2404`.

`mariadbServerVersion` now decides for both probes: a `5.5.5-` prefix
(MariaDB 10.x, unmasked), or `-MariaDB` anywhere in the version (11.0+, as
is). `mysql` rejects both, and `mariadb` accepts both.

## D48 — A credential kind the product doesn't read is a config error

**Found on a real fleet.** `kind: password` with a username/password on
`routeros` and `harbor` sent no `Authorization` header at all: the HTTP
layer (`applyCredentials`) only knows `basic`, `bearer` and
`token-header`, and silently ignores every other kind. RouterOS answered
401 and the target failed with an auth error that pointed nowhere near the
cause. `kind: basic` worked. `password` is the kind for SQL/Redis AUTH and
SSH, which is why it looked right.

Every probe already declared the kinds it reads in `Meta().Auth.Kinds`, and
`AuthSpec.Accepts` existed to check them — but nothing called it outside
probe tests. `Config.Build` now does, per target. A mismatch fails the
build with `ErrCredentialKind`, naming the credential, its kind, the
product and the kinds it accepts, so `config validate` catches it offline
and `check`/`collect` refuse to start rather than probe with credentials
that will never be sent.

**A hard error, not a warning.** A credential that is never sent is never
what the operator meant; a warning would scroll past in a cron log while the
target keeps failing (or, for a probe where auth is optional, keeps
silently reporting an anonymous view). Unknown credential kinds were already
a hard error in the same place, and this is the same class of mistake.

An unknown `product` is still left to `collect`, which reports it per target
as before: the check only applies when the product resolves.

## D49 — `teamcity` reads the anonymous `/app/rest/server/version` when it has no credentials

**Found by the operator, not the docs.** The probe was built on
`/app/rest/server`, which is never anonymous (a fresh server answers 401
with Basic and Bearer challenges), so every TeamCity target needed a token.
TeamCity also serves `/app/rest/server/version` to anyone, as plain text:
`2026.1.1 (build 222577)` — the same string `/app/rest/server` carries in
its `version` field.

**Checked across versions, with guest login off.** Fresh
jetbrains/teamcity-server containers 2017.2.4, 2018.2.4, 2019.2.4,
2020.2.4, 2024.03 and 2026.1.1, first-start wizard completed with the
internal database and no administrator created: `/app/rest/server/version`
(and the build-number-only `/app/rest/version`) answered 200 on all six,
while `/app/rest/server` and the guest-only `/guestAuth/app/rest/projects`
were refused — so this is not guest access. Also confirmed on seven
production instances (2024.03 to 2026.1.3) with no credentials.

**Which endpoint when.** No credentials → `/app/rest/server/version`. A
token configured → `/app/rest/server` as before: the operator asked for an
authenticated read, it carries `internalId` too, and a wrong token stays a
visible auth error instead of being papered over by the anonymous path.

**Reply validated, not trusted.** While starting up, TeamCity answers every
path — this one included — with a 200 HTML maintenance page. The reply must
match `YYYY.N[.N] (build N)` in full or the probe reports `ErrUnparseable`.

## D50 — MariaDB CVEs: BDU and NVD, plus MariaDB's own fixed-versions table, which wins where it knows a CVE

**The ask.** `mariadb` (D36) shipped with no CVE mapping, so its CVES
column was always `-`. NVD has CPE `mariadb:mariadb` (1,513 matches across
2002–2026) and BDU lists it as vendor "MariaDB Foundation", name "MariaDB"
(438 entries), so both went into `productmap.go` like `mysql`.

**Why that alone was wrong.** Checked against real fleet versions, BDU and
NVD flagged the latest release of maintained series: 10.11.19 got 3 CVEs,
11.4.13 got 2. BDU writes a per-series fix as an open-ended range with no
lower bound ("до 11.4.10", "до 11.8.6", "до 12.2.2"), so "до 11.8.6"
covers 10.11.19 too — D30's overlapping-branch limitation, which bites
hard on a product that maintains five or six series at once. NVD did the
same for CVE-2026-35549 ("before 11.4.10"). MariaDB's own table shows both
were fixed only in 11.4/11.8/12.2: 10.11 never had the affected code. In
the other direction, NVD and BDU missed 9 of the 21 CVEs MariaDB lists for
10.11.8.

**The vendor source.** MariaDB publishes "Security Vulnerabilities (CVE)
Fixed in MariaDB Community Server" with a Markdown source
(`https://mariadb.com/docs/server/security/cve/community-server.md`,
~320KB, 456 CVEs). Each row is a CVE, its CVSS 3.1 base score, and the
releases fixing it, one per series, mostly with a release date. The
operator downloads it like the Debian tracker; `cve.mariadb.path` points at
the file. Rules (`LoadMariaDB`):

- A series with its own fix: vulnerable from the series' first release up
  to that fix.
- A series with no fix of its own, still maintained (it got some security
  release on or after this CVE's first fix date) — unaffected: MariaDB
  fixes every live series together.
- A series with no fix of its own whose last security release in the
  table predates this CVE's first fix — it had ended. Every release of it
  is flagged, with the lowest fix in a newer series as the upgrade target
  and FixStatus saying so. This over-reports on purpose (an ended series
  may never have had the code — D30's bias); it only applies to ended
  series.
- Rows naming a whole series ("[5.5]", 2012) or no release give no bound
  and are skipped.

**Merging.** All three sources are merged like BDU and NVD always were,
and the report groups them per CVE. One rule on top: when the vendor's
table knows a CVE and doesn't flag this version for it, a BDU or NVD
finding whose CVEs are all known to the table is dropped
(`Index.vendorCVEs`, `Lookup`). A finding the table doesn't cover —
newer than the downloaded table, BDU-only, or with no CVE id — is kept.
Without `cve.mariadb.path`, BDU and NVD apply on their own, with the
overlap limitation above.

**Result on fleet versions** (local NVD/BDU copies from 2026-09-23):
10.5.12 89 CVEs, 10.5.29 23 (ended series), 10.11.8 26, and 10.11.19,
11.4.13 and 12.3.3 none.

## D51 — `memcached`, `rabbitmq`, `cassandra`: each over its own protocol, each checked against live servers

Asked for by a second fleet, all three running there in Docker.

**memcached** speaks its text protocol on 11211: `version\r\n` →
`VERSION 1.6.45\r\n` (memcached:1.6, captured byte for byte). The text
protocol has no authentication, so the probe takes no credentials. A
server started with SASL speaks only the binary protocol and refuses the
text command; that is `ErrNotSupported`, not a guess.

**rabbitmq** reads the management plugin's `GET /api/overview`, the one
place RabbitMQ serves its version: the AMQP port has no pre-auth version
exchange. It is never anonymous (rabbitmq:4-management answered 401), so
credentials are required, `kind: basic`. `rabbitmq_version` is the
version; `product_name`, `product_version`, `erlang_version` and
`cluster_name` go into extra. The same fields are in 3.8.34's reply. The
management API is plain HTTP on 15672 unless TLS is set up on it, and
credentials over plain HTTP need `allow_insecure_transport`, as for every
probe.

**cassandra** has no HTTP API; it speaks the CQL native protocol on 9042,
implemented here without a driver: STARTUP; READY, or AUTHENTICATE answered
with one SASL PLAIN AUTH_RESPONSE (`kind: password`); then `SELECT
release_version FROM system.local`, a one-row, one-column Rows result.
OPTIONS/SUPPORTED, the only pre-auth exchange, carries CQL and protocol
versions but not the server's. Protocol v4: the one every supported
Cassandra speaks — 3.11 refused v5 ("Beta version of the protocol used"),
5.0 accepts v4. Captured live: cassandra:3.11 without auth (3.11.19) and
cassandra:5.0 with PasswordAuthenticator (5.0.9), including the real
bad-credentials ERROR (0x0100 → `ErrAuth`). No credentials against a
cluster that asks for them is `ErrAuth` naming the authenticator.
Cassandra 2.x (protocol v3 at most) is long out of support and not
attempted.

All three have endoflife.date calendars (`memcached`, `rabbitmq`,
`apache-cassandra`). CVE mappings for them are a separate step.

## D52 — `weblate` reads its public footer; GitHub release tags lose a repo-name prefix

**Where the version is.** Weblate prints it on every page: the footer's
"Powered by <a href="https://weblate.org/">Weblate 2026.10</a>" and the
Documentation link, `docs.weblate.org/en/weblate-2026.10/`. Confirmed live
against weblate/weblate:latest (with PostgreSQL and Redis), where the
package's own `weblate.utils.version.VERSION` was `2026.10` too. The REST
API root `/api/` is anonymous but has no version, `/api/metrics/` needs a
token. The probe reads `/about/` anonymously, the footer first and the docs
link if the footer was customised away; a REQUIRE_LOGIN site redirects to
its login page, which has the same footer. Weblate moved to calendar
versions after 5.x (2026.9, 2026.9.1, 2026.10); both shapes parse.

**Lifecycle.** No endoflife.date page (404), so the `github` resolver on
WeblateOrg/weblate. Its release tags are `weblate-2026.10`, and the report
showed exactly that in LATEST and CYCLE: D39's `version.Clean` strips only
a `v`. The resolver now drops a leading `<repo>-` or `<repo>_` (matched
case-insensitively against the repository name) from the tag — in the
resolver, not `version.Clean`, which every observed version also passes
through. Tags without that prefix are unchanged.

## D53 — `onlyoffice` and `euro-office`: one probe, two products, told apart by `/welcome/`

**The version.** The document service answers its root, `/index.html`,
anonymously even with JWT enabled: "Server is functioning normally.
Version: 9.4.0. Build: 129. Release date: 2026-05-18T00:00:00.000Z.
Package type: 0. ..." (onlyoffice/documentserver:latest, live). Package
type 0/1/2 is Community/Enterprise/Developer and goes into extra as
`edition`, with the build number as `build`. `/coauthoring/CommandService.ashx`'s
`version` command needs the JWT secret; `api.js` carries no version.

**Euro-Office.** The fork Nextcloud ships (nextcloud/aio-eurooffice, run
live with PostgreSQL and Redis) answers `/index.html` in exactly the same
words: "Version: 9.3.1. Build: 37. Release date: 2016-06-29..." — the date
is a placeholder, the version is real (the image's own package is
`euro-office-documentserver 9.3.1-dev.1`). It has its own release line
(Euro-Office/DocumentServer: v9.3.3, v9.3.4, v9.3.4-hotfix.1) apart from
ONLYOFFICE's (v9.3.1, v9.4.0), so it is its own product with its own
resolver: compared against ONLYOFFICE's releases, a current Euro-Office
would always read as behind.

**Telling them apart.** `/index.html` can't, and `api.js` barely differs
(both still say Ascensio/ONLYOFFICE in their headers). The welcome page's
title does: "ONLYOFFICE Docs Community Edition" vs "Euro-Office Docs
Community Edition". The editors' static files sit under versioned paths,
and the SDK bundle that carries the brand is 2.6–3.5MB — not something to
pull every hour. So the probe reads `/welcome/` too: a brand that belongs
to the other product is refused with the product to use (as `mysql`
refuses MariaDB, D36), and a server with the welcome page turned off (404)
is taken to be what the config says.

Both on `github` resolvers (neither has an endoflife.date page). No
credentials: both pages are public.

## D54 — `zookeeper` via `srvr`, `ghost` via its public site endpoint (major.minor only)

**zookeeper.** Four-letter words on the client port (2181), no auth: the
probe sends `srvr` and reads until the server closes — "Zookeeper version:
3.9.6-<git hash>, built on ...", then counters and "Mode: standalone"
(zookeeper:3.9, live). ZooKeeper 3.5+ allows only `srvr` by default
(`4lw.commands.whitelist`); `stat`, `mntr`, `ruok`, `envi` answered "is
not executed because it is not in the whitelist", which is
`ErrNotSupported` if a server has removed `srvr` too. The AdminServer
(HTTP, 8080) carries the same, but is often not exposed; the client port
always is. Git hash and mode go into extra; endoflife: `zookeeper`.

**ghost.** `GET /ghost/api/admin/site/` is the one Admin API endpoint
served without a session or key — the admin app reads it before login —
and returns `site.version`. Live on ghost:6 it said "6.69", the same as
`<meta name="generator">` and the Content-Version header, while the
installed package was 6.69.0: Ghost makes only major.minor public. The
full version needs the Admin API's key, which is a signed JWT — a new
credential kind for one digit, not worth it: Ghost's releases are x.y.0
almost without exception, and "6.69" compares equal to the v6.69.0 tag.
Resolver: `github` TryGhost/Ghost (no endoflife.date page).

## D55 — `sentry` reads the version self-hosted Sentry embeds in its login page

Self-hosted Sentry embeds `window.__initialData = {...}` in every page,
the login page included, and that object carries `"version": {"current":
"26.2.1", "latest": ..., "build": "<git sha>", "upgradeAvailable": ...}`.
Confirmed live, anonymously, on a production self-hosted 26.2.1:
`/auth/login/` redirects to the single organization's login page, which
has it. `current` is the version; `build` and `sentryMode` go into extra.
`latest` is Sentry's own upgrade check and not used: with the check off it
was stale (21.7.0). The API root `/api/0/` is anonymous too but answers
`"version": "0"`, the API's version; `/api/0/internal/health/` needs auth.

Resolver: `github` on getsentry/self-hosted, whose release tags (26.7.0,
26.8.0, 26.9.0) are the server versions it installs. No endoflife.date
page. The fixture is that login page reduced to the relevant
`__initialData` keys, values as served, hostname replaced — standing up a
self-hosted Sentry (a few dozen containers) for a capture wasn't needed
with a real instance at hand.

## D56 — `minio` over SSH; MinIO release names compare; larger GitHub release lists

**Why SSH.** MinIO gives no version anonymously on any network surface:
the S3 API's Server header is a bare "MinIO", the Console's anonymous
`/api/v1/login` returns only the login strategy, and the admin API
(`/minio/admin/v3/info`) and Prometheus metrics need an admin key or a
bearer token generated with `mc`. On the fleet this was built against the
S3 port (9000) wasn't reachable from the network at all, while the hosts
were already SSH targets. So `minio` runs `minio --version` (by name, then
`/usr/local/bin/minio`) over SSH like `freeradius` (D45), with the same
`options.container`/`container_runtime`, now a shared helper
(`containerCommand`). Live, an in-house build said "minio version
RELEASE_INHOUSE.2025-03-12T18-04-18Z (commit-id=01234567...)", then
"Runtime: go1.24.4 linux/amd64" (the builder's own marker and commit are
replaced by placeholders here and in the fixture). The marker, commit and
Go runtime go into extra.

**Comparable versions.** MinIO names releases by UTC timestamp,
`RELEASE.2025-10-15T17-29-55Z`, in `--version` and in its GitHub tags;
version.Core found only "2025" in it. `version.Clean` now folds that name,
with or without a `_<MARKER>` after RELEASE, into "2025.10.15.17.29.55" —
applied to the observed version and, through D39, to the resolver's tag,
so both sides compare.

**Lifecycle.** `github` on minio/minio (no endoflife.date page). That
repository is archived: the community edition's last release is
RELEASE.2025-10-15T17-29-55Z, which is what a MinIO is compared against
from now on. The resolver failed on it at first: GitHub's releases list
carries every release's full changelog, and minio/minio's 30 latest came
to 3.4MB, cut mid-JSON by the resolver's 1MiB read cap. The `github`
resolver's own cap is now 8MiB.

## D57 — `wapt` reads the server's anonymous `/ping`; no lifecycle source

The WAPT server (Tranquil IT) answers `GET /ping` without a session:
`{"msg": "WAPT Server running", "result": {"version": "1.8.2", "git_hash":
"1.8.2.7334-2d15afd9-debian-10-amd64", "edition": "community",
"api_version": "v3", ...}}` — confirmed live on a production 1.8.2 server.
`git_hash` starts with the full build number, so 1.8.2.7334 is the version
when it extends `version`; edition, API version and git_hash go into
extra.

No resolver: there is no endoflife.date page, and Tranquil IT's GitHub
repository's tags stopped at 1.5 years ago; releases are published on
their own site, which no resolver here reads. Inventory only, like the BMC
probes (D40).

## D58 — `uptime-kuma` logs in over socket.io; nothing anonymous has the version

**Where the version isn't.** Uptime Kuma's UI talks to its server over
socket.io, and the server's "info" event carries `version` — but a fresh
connection gets it without: `sendInfo(socket, hideVersion)` in
server/client.js hides it until the socket is logged in. `/metrics` has no
version series, and API keys open only `/metrics`. Confirmed live on
louislam/uptime-kuma 1.23.17 and 2.5.5 and on a production instance's
public status page, whose `/api/status-page/*` and socket carry none
either.

**So the probe logs in** (`kind: password`, required), speaking just
enough of Engine.IO v4's HTTP long-polling transport, through FetchHTTP:
GET opens a session (`0{"sid":...}`), POST `40` connects the default
namespace, POST `420["login",{"username","password","token":""}]` emits
the login with an ack, then GETs are polled — answering Engine.IO pings
(`2` → `3`) — until an "info" event with `version` arrives (then `41`
disconnects), or the ack (`430[...]`) refuses. 1.23.17 sent the ack, then
`monitorList`, `maintenanceList` and the versioned "info"; 2.5.5 sent the
versioned "info" before the ack — both orders are handled, and the
recorded transcripts are the fixtures (JWT in the ack replaced). A refused
login is `ErrAuth` with Kuma's own message ("Incorrect username or
password."); an ack asking for a token means the user has 2FA, reported as
`ErrNotSupported` — use a monitoring user without it. Plain-HTTP Kuma
needs `allow_insecure_transport`, as for any credential.

Kuma rate-limits logins: a run right after several wrong passwords once
failed on 2.5.5 and passed on every run after. `latestVersion` (Kuma's own
update check) and `dbType` go into extra; lifecycle comes from the `github`
resolver on louislam/uptime-kuma.

## D59 — `posthog`: the git commit is the version

PostHog stopped shipping numbered releases; a self-hosted (hobby) install
tracks the main branch, and the only identifier it exposes is the commit
it was built from. The login page embeds `window.POSTHOG_APP_CONTEXT =
JSON.parse("{...}")` — a JSON document inside a JS string literal, quotes
escaped as `\u0022` — and its `commit_sha` is that commit (confirmed live,
anonymously, on a production self-hosted instance). The probe decodes the
string literal as a JSON string, then the document, and reports the commit
as the version, with the realm ("hosted-clickhouse") in extra.
`/_preflight/` is anonymous too but carries only service health and the
realm; `/api/instance_status` needs a login.

No resolver: there are no releases to compare a commit with. How far
behind main a commit is would take GitHub's compare API — a resolver of a
different kind than any here; not done.

## D60 — `netbox` from its login page, `greenbone` from gsad's 401

**netbox.** The login page's root element carries
`data-netbox-version="4.3.3-Docker-3.3.0"`, and the bundle loads as
`/static/netbox.js?v=4.3.3` — both anonymous, confirmed live on a
production NetBox run from netbox-docker. The part before `-Docker-` is
NetBox's version; the rest, netbox-docker's image version, goes into extra.
The asset's `?v=` is the fallback for pages without the attribute. The REST
API (`/api/status/`) needs a token. Resolver: `github` on
netbox-community/netbox (no endoflife.date page).

**greenbone.** Greenbone Community Edition (OpenVAS behind the Greenbone
Security Assistant) answers through gsad, which wraps every `/gmp` reply in
`<envelope><version>24.12.0</version><vendor_version/>...` — the 401 for a
request with no session included ("Authentication required ... (GSA
24.12.0)"), confirmed live on a production instance. The probe accepts that
401 (`OKStatuses`) and reads the envelope. The UI itself is a static React
bundle with no version. Product `greenbone`, aliases `openvas` and `gsad`;
the version is gsad's, compared against greenbone/gsad's GitHub releases
(no endoflife.date page). The scanner (openvas-scanner) and gvmd behind it
version separately and aren't visible without a login.

## D61 — `doxygen` from its generator mark, `qbittorrent` via a form login; two more GitHub tag spellings

**doxygen.** Every HTML page Doxygen writes says which version wrote it:
`<meta name="generator" content="Doxygen 1.19.0"/>`, `<!-- Generated by
Doxygen 1.19.0 -->` and the footer (doxygen.nl's own manual, generated by
Doxygen, is the fixture). The probe reads `/` (or the target's `path`)
and reports that version — the one the docs were last built with, which
is what flags a stale docs pipeline; there is no server to ask. A docs
site behind SSO (an oauth2-proxy login page, as on the fleet that asked)
has no mark and is `ErrNotSupported`; `kind: basic` is accepted for sites
behind HTTP Basic.

**qbittorrent.** The Web UI answers everything — `/` included — with 401
without a session (linuxserver/qbittorrent 5.2.4, live). The probe posts
the form login to `/api/v2/auth/login` with the target's own origin as
Referer (qBittorrent checks it against Host), passes back whatever cookie
it sets (5.x: 204 and `QBT_SID_<port>`; 4.x: 200 "Ok." and `SID`), reads
`/api/v2/app/version` ("v5.2.4") and `/api/v2/app/buildInfo` (libtorrent
and Qt into extra), and logs out. A wrong password is 401 on 5.x and 200
"Fails." on 4.x, both `ErrAuth`. Credentials are `kind: password` — a form
login, not HTTP Basic, like `uptime-kuma` (D58) — and optional, for a Web
UI that bypasses auth for the prober's subnet. qBittorrent also checks that
the Host header's port is its own: behind a reverse proxy that maps ports
it must be configured for that, or every request is 401 — what a live
capture through a remapped container port showed until the ports matched.

**GitHub tags.** doxygen/doxygen tags releases "Release_1_18_0" and
qbittorrent/qBittorrent "release-5.2.4". The `github` resolver now turns a
word followed by underscore-separated numbers into a dotted version (the
same `normalizeRELTag` github-tags uses) and drops a leading "release-",
after the repo-name prefix of D52. Other tags are left for
`version.Clean`.

## D62 — `home-assistant` with a token, `openhab` anonymously; pre-release tag names skipped

**home-assistant.** Nothing anonymous carries Home Assistant's version:
`/api/` and `/api/config` answer 401, and `/manifest.json`,
`/auth/providers` and the onboarding endpoints have none (live on
ghcr.io/home-assistant/home-assistant:stable). The REST API's documented
auth is a long-lived access token as `Authorization: Bearer`, so that is
the credential (`kind: bearer`, required); `GET /api/config` then returns
`version` ("2026.10.0"). The same reply carries the home's coordinates,
paths and URLs — only version, state and safe/recovery mode are read, and
the fixture keeps just those. Resolver: `github` on home-assistant/core.

**openhab.** `GET /rest/` answers without a login: the REST API's own
version ("8") and `runtimeInfo` {"version": "5.2.2", "buildString":
"Release Build"} (live on openhab/openhab:latest, whose
version.properties said openhab-distro 5.2.2). `runtimeInfo.version` is
the version; `/rest/systeminfo` needs a login. Bearer or Basic credentials
are passed if configured, for an instance that turns anonymous access
off. Resolver: `github` on openhab/openhab-distro.

**Pre-release names.** openhab-distro publishes milestones ("5.3.0.M2")
as ordinary GitHub releases, not flagged as pre-releases; one landing
first would make every stable openHAB read as behind. The `github`
resolver now also skips a release whose tag ends in a numbered
pre-release marker (`M2`, `b7`, `rc1` after a digit) or a separated word
(`-alpha`, `-beta.1`, `-rc`, `-pre`). Letter patch releases ("1.1.1b")
don't match: the marker must carry a number.

## D63 — `kafka` over SSH from the broker's own jar; JMX not reimplemented

D21 left Kafka waiting on JMX: the protocol's only anonymous exchange,
ApiVersions, carries API version ranges and no software version. JMX does
have it (`kafka.server:type=app-info`), but JMX is Java RMI over Java
serialization — a client for it is a JVM protocol stack, not something to
reimplement in Go for one string, and the port is off unless the operator
turns it on. Jolokia or a Prometheus JMX exporter would be HTTP, but
neither is there by default.

So `kafka` runs a command over SSH, like `minio` (D56), with the same
`options.container`. Every distribution ships `kafka_<scala>-<version>.jar`
in its libs directory — apache/kafka: `/opt/kafka/libs/kafka_2.13-4.3.1.jar`;
confluentinc/cp-kafka: `/usr/share/java/kafka/kafka_2.13-8.3.2-ccs.jar` —
so the command lists that under `$KAFKA_HOME` and the usual install paths
first: no JVM start. `kafka-topics(.sh) --version` (a JVM start, a few
seconds; "4.3.1", "8.3.2-ccs") is the fallback. Both outputs are the
fixtures; verified live through SSH into a host running Kafka in a Podman
container.

**Confluent Platform** numbers its builds on its own line: since 7.0, CP
x.y ships Apache Kafka (x-4).y (7.6 → 3.6, 8.3 → 4.3); before that it
didn't (6.0 was 2.6), and CP patch numbers are independent. endoflife.date
has no Confluent calendar, and mapping the patch would invent a version. A
`-ccs`/`-ce` build is reported as is with edition `confluent`, and for 7.0+
the Apache Kafka line it carries goes into extra (`apacheKafka`: "4.3").
Resolver: endoflife `apache-kafka`.

## D64 — `netdata`, `libretranslate`, `torrserver`: one anonymous endpoint each

All three verified live on their official images.

**netdata.** The agent's `GET /api/v1/info` is served without a login by
default and starts with `"version": "v2.12.1"`, with `release-channel`
alongside. The rest of that reply describes the host (uid, kernel,
labels, hardware, cloud) — only version and release channel are read, and
the fixture keeps only a few keys. Basic or bearer credentials pass
through for an agent behind a proxy that asks for them. Resolver: `github`
netdata/netdata.

**libretranslate.** The API's own OpenAPI document, `GET /spec`, is public
even where translating needs an API key, and its `info.version` is the
server's ("1.9.6", matching the v1.9.6 release). The probe also checks
`info.title` is "LibreTranslate", so another service's swagger isn't read
as one. Resolver: `github` LibreTranslate/LibreTranslate.

**torrserver.** `GET /echo` answers with the version as plain text,
"MatriX.146" — the same spelling as its GitHub release tags (MatriX.146,
MatriX.145.2). It is kept as is; `version.Core` compares the numbers after
the codename, on both sides. Basic credentials pass through for an
instance with auth on. Resolver: `github` YouROK/TorrServer.

## D65 — `phpipam` from its login page, `domainmod` from its served CHANGELOG

**phpipam.** The login page's footer reads "phpIPAM IP address management
[v1.8.3]", and every stylesheet and script is loaded with
`?v=1.8.3_r002_v46` — phpIPAM's own SCRIPT_PREFIX: VERSION_VISIBLE, the
code revision and the database schema version (functions/version.php).
Confirmed live on phpipam/phpipam-www:latest with MariaDB, before and after
the schema was installed. The footer gives the version; the asset suffix
is the fallback and gives revision and schema version for extra. Resolver:
`github` phpipam/phpipam.

**domainmod.** DomainMOD shows "Version 4.23.0" only in the logged-in
layout's footer, but its web root ships the CHANGELOG, served as a static
file: "DomainMOD CHANGELOG", a rule, then the newest entry first —
"v4.23.0     2025-01-04" (domainmod/domainmod:latest, live, whose
software.inc.php says SOFTWARE_VERSION = '4.23.0'). The probe requires
that heading, so another app's changelog isn't read as DomainMOD's; a web
server that blocks the file makes it `ErrNotSupported`. Resolver: `github`
domainmod/domainmod.

## D66 — `code-server` reads the options its login page embeds

code-server's login page carries `<meta id="coder-options"
data-settings="{...}">`, HTML-escaped JSON with `codeServerVersion`
("4.141.0") — live on codercom/code-server:latest, whose `code-server
--version` said "4.141.0 ... with Code 1.141.0". `/version` needs the
password and `/healthz` has no version. The probe reads `/login`,
unescapes the attribute and decodes it. Resolver: `github`
coder/code-server.

## D67 — `splunk` asks splunkd's management API, with credentials

Splunk's web UI (8000) is the wrong place: in the deployment this was
asked for it sits behind a CDN that challenges or rewrites it, and its
login page carries no version to rely on. splunkd's management port (8089)
is direct, and `GET /services/server/info?output_mode=json` returns
`entry[0].content` with `version` ("10.6.0.5"), `build`, `product_type`,
`isFree`/`isTrial` — but only with credentials. Without them splunkd answers
401 with an XML `<msg type="ERROR">Unauthorized</msg>` and `Server:
Splunkd` (seen on a production 9.4.1 and on splunk/splunk:latest, run
locally with the Splunk General Terms accepted for the capture). So
credentials are required: a Splunk user (`kind: basic`) or a Splunk
authentication token (`kind: bearer`). Build, product type and
free/trial go into extra.

An address without a port gets 8089: the probe has nothing to read on the
web port. Resolver: endoflife `splunk`. A build newer than the calendar
(10.6, when endoflife.date listed up to 10.4) reads as `cycle_unmatched`
until the calendar catches up.


## D68 — CVE mapping for the newer probes

The probes added since D33 had no CVE products. Each candidate CPE and
BDU name was checked against the full local exports (NVD 2002-2026, BDU
`vulxml.zip`), with its version shape, before going into `productmap.go`:
cassandra, code-server, domainmod, doxygen, ghost, greenbone (gsad's
`greenbone_security_assistant`, not the `openvas_manager` daemon),
home-assistant, kafka, memcached, minio, netbox, netdata, onlyoffice
(`document_server`; `onlyoffice:server` is the separate Community
Server), openhab, pfsense, phpipam, qbittorrent, rabbitmq (Pivotal,
VMware and Broadcom CPEs), sentry, splunk, uptime-kuma (three CPE
spellings), wapt, weblate, zookeeper.

Left out: posthog (NVD bounds are commit hashes), euro-office (a fork
with no entries of its own), libretranslate and torrserver (none),
BDU's "LenelS2 NetBox" (a different product) and BDU's "Sentry" (the SDK).

Four needed more than a table row:

- **MinIO** bounds are release timestamps in both sources
  ("2025-10-15t17-29-55z", either case). `cleanVersionParts` folds that
  exact shape into the same dotted form `version.Clean` makes of a probed
  `RELEASE.…Z`; a plain date bound still doesn't parse.
- **pfSense**: `netgate:pfsense` holds Plus ranges ("< 22.05", sw_edition
  `plus`) beside CE ones. The probe reports CE only, so Subject gives the
  edition `community` and a Plus range never applies.
- **Splunk**: `splunk:splunk` splits `enterprise` from the retired
  `light`; splunkd's `product_type` ("enterprise", "lite") picks it.
  Splunk Cloud has its own CPE and isn't mapped.
- **Kafka**: a Confluent Platform build ("7.6.1-ccs") gets no lookup. Its
  own numbering would compare as newer than every Apache bound, and the
  Apache release it carries is known only to major.minor.

WAPT's own edition ("community"/"enterprise") is passed through as is.
Checked live against the full data: MinIO's last community release
matches 8 findings, pfSense CE 2.8.1 none, Splunk 10.6.0 none and 9.4.1 134.

## D69 — Atlassian's own per-release CVE data (`cve.atlassian.path`)

Atlassian publishes, with no login,
`https://api.atlassian.com/vuln-transparency/v1/products`: for Jira
Software, Jira Core, Jira Service Management, Confluence, Bitbucket,
Bamboo, Crowd, Fisheye and Crucible (Server and Data Center each), every
release with the CVEs it is `AFFECTED` by or that were `FIXED` in it, plus
a summary, CVSS score and tracking issue per CVE. 2.3MB, 419 CVEs, from
July 2023 on, most of them in third-party dependencies that NVD's
Atlassian CPEs never list. The operator downloads it like the MariaDB
table; `LoadAtlassian` reads it.

Mapped: jira (Jira Software and Jira Core), confluence, bitbucket,
bamboo. The probe can't tell Server from Data Center, so both lists are
read and either one's `AFFECTED` counts. Jira Service Management numbers
its releases on its own (5.x beside Jira 9.x) and isn't mapped. Release
candidates and EAPs ("10.0.0-rc3") are skipped.

**The export is sparse.** A CVE is usually listed at the first affected
release of a branch and at its fix ("8.5.0 AFFECTED", "8.5.10 FIXED"),
not at every release between. Reading only the listed points would miss
8.5.1–8.5.9. Reading a span to the next fix across branches flagged Jira
10.3.26 for CVE-2023-45133, which is listed for 10.1.1 and fixed in
11.3.10 but never listed for 10.3. So spans stay within a major.minor
branch: from an affected release to the next one listed as fixing it, or
to the branch's end when no fix follows (an ended or non-LTS branch).
A branch the CVE never names isn't affected.

**Merging** works like MariaDB's (D50), with one difference. Atlassian
lists releases one by one, so its verdict holds only for a release it
lists. A newer release (or one it skipped) keeps BDU's and NVD's findings.
For a listed release, a BDU/NVD finding whose CVEs Atlassian tracks but
doesn't flag there is dropped. "Tracks" means listed for any product in
the export: BDU files Confluence's CVE-2024-21672..21674 under "Jira Data
Center" (with a bound typed "19.07.18"), and Atlassian's per-release lists
say Jira was never affected.

Checked against the full export plus full NVD and BDU: the newest
release of each maintained branch (Jira 10.3.26 and 11.3.12, Confluence
9.2.26 and 10.2.19, Bitbucket 9.4.26) has no Atlassian findings, and the
three stray BDU findings on Jira are gone. Older releases gain many: Jira
10.3.12 goes from 4 CVEs (NVD and BDU) to 119, almost all of them
dependencies Atlassian fixed in later 10.3 releases.

## D70 — Jenkins: weekly and LTS ranges kept apart; no update-center source

Jenkins ships the same security fix twice under different numbers: weekly
"2.580" and LTS "2.568.3". NVD writes one range for each, marking the LTS
one `sw_edition: lts` and leaving the weekly one unmarked ("-"). BDU
writes both with no marking at all. Lookup applied every range to every
version, so a fixed LTS was flagged by the weekly bound: live, LTS 2.568.3
got 14 CVEs from ranges like "before 2.580". The release line is in the
version's own shape (weekly has two parts, LTS three), so Subject reports
`weekly` or `lts` as the edition, and for jenkins a finding the source
left unmarked takes its edition from the shape of its bound
(`findingEdition`). After that, LTS 2.568.3 and 2.580.1 and weekly 2.585
have no findings, and LTS 2.568.2 has the ten CVEs of the 2026-09-02
advisory.

**Jenkins' own data wasn't added as a source.** The update center's
`warnings` (https://updates.jenkins.io/current/update-center.actual.json,
55 core entries) carry a regex per release line and an advisory link,
but no CVE ids. Without them they can't replace a BDU/NVD verdict the way
MariaDB's and Atlassian's do (D50, D69). Added next to them, they would
count the same bugs twice. Used instead as the check: for 246 versions
(weekly 2.400–2.585, fifteen LTS lines .1–.4), "some core warning
matches" and "NVD+BDU find something" agree on all but 2.408 and 2.465,
two numbers Jenkins never released.

## D71 — PostgreSQL's and nginx's own security pages

BDU writes most PostgreSQL ranges with no lower bound and only the newest
major's fix ("до 18.5"). Every older major's latest release falls inside:
live, 17.11, 16.15, 15.19 and 14.24 got 46–55 CVEs each from BDU, every
one fixed on its own branch. nginx has the same problem: BDU bounds a fix
by the mainline release ("от 1.0.0 до 1.31.0"), so stable 1.30.5 got six
CVEs it has the fix for. NVD was right on both. Both projects publish the
per-branch truth, and these are two more sources merged the way MariaDB's
is (D50).

**PostgreSQL** (`cve.postgresql.path`):
https://www.postgresql.org/support/security/ as HTML. Each row has the
CVE, the affected majors ("18, 17, 16, 15, 14"), the fix in each ("18.6,
17.11, …"), the component and CVSS score, and the release announcement
link. A major is "17", or "9.6" before 10. The main page names only the
majors supported today. Each per-major page (`/support/security/13/`)
names its own major too, so the path may be a directory of pages. Rows
for the same CVE are merged across pages: each page's majors and fixes
are added.

- The verdict covers only majors the pages name (`vendorCovers`, the
  same mechanism D69 added for Atlassian's listed releases). With the
  main page alone, 13 keeps BDU's and NVD's findings.
- An ended major is never named for a CVE published after it ended. The
  oldest major an announcement fixed is the oldest one supported then. If
  a CVE reaches back to that major, the named majors older than it are
  flagged in full, with no fix. The fix listed is the lowest fix in a
  supported major. This is the same rule as MariaDB's ended series.
- `packaging` rows (an installer or RPM build) are tracked but not
  flagged: they are about one build, not the release.

Live, main page plus the 13 and 9.6 pages: 18.6, 17.11, 16.15, 15.19 and
14.24 have no findings (they had 0, 46, 52, 52 and 55). 18.5 gets the
28 CVEs fixed in 18.6, which neither NVD nor BDU had yet. 13.23 (ended)
gets 37.

**nginx** (`cve.nginx.path`):
https://nginx.org/en/security_advisories.html as HTML. Each advisory has
"Vulnerable: 0.9.6-1.31.2" (sometimes several spans, "1.25.0-1.25.5,
1.26.0") and "Not vulnerable: 1.31.3+, 1.30.4+".

- A `X+` entry covers the rest of X's own branch. The newest one also
  covers everything after it.
- What the spans keep after removing those is vulnerable. Ended branches
  (1.29.x for a fix in 1.31.3/1.30.4) stay flagged.
- Skipped: advisories for nginx/Windows only, and the 2009 "all"/"none"
  entry.

Live: 1.30.5 and 1.31.6 have no findings. 1.30.4 and 1.31.5 get
CVE-2026-90439, which isn't in NVD or BDU yet.

## D72 — CVEs for iLO 4, iDRAC and Synology DSM

The three were the remaining probes with usable ranges in NVD and BDU.

**iLO 4** (`hp-ilo4`): NVD's `hp:integrated_lights-out_4` and
`_firmware` (29 CVEs, "< 2.82"), BDU's "HP iLO 4". The probe's "2.82"
compares as is.

**iDRAC** (`dell-idrac`): both sources name each generation as its own
product — `idrac6_firmware` … `idrac10_firmware`, plus `idrac7`,
`emc_idrac8`, `integrated_dell_remote_access_controller_9_firmware` and
the like; BDU's "iDRAC7" … "iDRAC10". The numbers overlap: iDRAC7 and
iDRAC8 both run 2.x with different fixes (CVE-2019-3764: < 2.65.65.65 and
< 2.70.70.70), iDRAC6 is 1.x–2.x, iDRAC10 1.x. Subject reads the
generation from the probe's Extra["model"], Redfish's Manager Model ("12G
Modular"): 11G is iDRAC6, 12G iDRAC7, 13G iDRAC8, 14G–16G iDRAC9, 17G
iDRAC10. Without a model, 3.x and later can only be iDRAC9 and are looked
up; anything else isn't.

**Synology DSM** (`synology-dsm`), left out in D33: a release is version,
build and Update. Synology writes "DSM 7.2.1-69057 Update 6"; NVD and BDU
bound it as "7.2.1-69057-6" (once "6.2.4-25556.4"), sometimes without the
patch number ("7.2-64570-4"). For this product only (`boundFolds`), both
sources' bounds and the probed version fold to
major.minor.patch.build.update, a missing patch or Update as 0:
7.2-64570-4 is 7.2.0.64570.4, after a bare "7.2" bound and before 7.2.1.
The report writes ranges back in Synology's notation. The probe now
reports the Update in Extra["update"]; Version stays "7.2.1-69057", so
drift and lifecycle still compare the release. An inventory from before
reads as Update 0: fixed Updates may be flagged, none is missed.

Live: iLO 4 2.82, iDRAC8 2.86.86.86, iDRAC9 7.20.30.50, iDRAC10
1.30.10.50 and DSM 7.3.2-86009 Update 4 have no findings; iLO 4 2.70 gets
20, iDRAC9 6.10.30.00 10.

**Not fixed: BDU's branch bounds.** BDU writes DSM's per-branch fixes as
separate open-lower ranges ("до 7.2-64570-4", "до 7.2.1-69057-6", "до
7.2.2-72806-1"). Under D30's rule, the newest branch's bound flags every
older branch's fixed releases: 7.2.1-69057 Update 8 gets 5 BDU findings,
7.1.1-42962 Update 9 gets 13. NVD bounds each branch and is right. This
is the same limitation as Confluence's in D30, left as it is here; if
it is lifted, it should be lifted for every product at once.

## D73 — `enodia cve update`

Every operator was writing the same cron script: twenty-five NVD years,
BDU with a certificate workaround, an OVAL file per release. Since D30
enodia has never downloaded anything, so air-gapped installs could trust
that `check` stays offline. `cve update` keeps that guarantee: it is the
only command that fetches, and only when run. `check`, `collect` and
`serve` still only read files. PRIVACY.md lists the hosts it contacts.

**What it fetches.** Into each configured `cve.*.path`, what that entry
reads:

- BDU's `vulxml.zip`. The path must be a `.zip`; the `.xml` and
  `.tar.gz` forms the loader also accepts are the operator's own
  repackaging.
- NVD's yearly gzips. NVD rebuilds every yearly file daily (checked:
  2002's and 2010's Last-Modified were this week's), so If-Modified-Since
  saves nothing on the old years. By default it fetches this year, last
  year and any year not on disk; `--all-years` fetches all of them.
- The Debian tracker's `.json`.
- OVAL, Alpine secdb and PostgreSQL's per-major pages are per release.
  The releases come from three places: files already in the directory
  (vendor file names map back to releases), the `--from` inventories
  (keyed the way the package lookups key them: Ubuntu and Mint codename,
  RHEL-family major with Rocky on rhel, Astra and RED OS minor, Alpine
  `vX.Y`, PostgreSQL major), and `--oval`/`--alpine`/`--postgresql`.
  enodia keeps no "latest inventory" of its own, so no other source was
  possible.
- MariaDB's table, Atlassian's export, PostgreSQL's main page and nginx's
  page.

**How.**

- Each file is requested If-Modified-Since its copy's modification
  time. On success the copy's time is set to the server's Last-Modified.
  All nine sources answer 304 except MariaDB, PostgreSQL and Atlassian,
  which send no Last-Modified; for those, an identical download counts as
  unchanged.
- A download goes to `.enodia-update/` beside its destination. That is
  the same filesystem, so the rename is atomic, and the loaders skip
  subdirectories.
- The download is checked by loading it with the same `cve.Load*` that
  `check` uses, not by sniffing magic bytes. A truncated zip or an HTML
  error page never replaces a working file.
- A per-release file under another name (an uncompressed copy of the same
  release) is removed once the release's file is in place, or the OVAL
  loader would read the release twice.
- Network errors, 429 and 5xx are retried twice with backoff. 404 is not
  retried.
- One failure doesn't stop the rest; the exit status is 1 if any failed.

**TLS.** bdu.fstec.ru's chain ends at the Russian Trusted Root CA, through
"Russian Trusted Sub CA" 2024, and the server sends no intermediate. The
root is in almost no trust store. Embedding the two certificates was
considered and rejected: the binary would carry a CA trusted for every
host, and would go stale when the Sub CA is reissued.

Instead, `cve.update` takes:

- `ca_file` and `ca_dir`: certificates added to the system roots, PEM
  (one or many) or DER;
- `tls_skip_verify`: verification off for every download.

Without them BDU fails with Go's "certificate signed by unknown
authority" and the rest still download. One trap found live:
`cat root.crt sub.crt` glues the armour lines together when root.crt has
no final newline (the Root CA's published file doesn't), and pem.Decode
then reads neither certificate. The glued form is split before parsing.

Live, with every source configured: BDU downloads with the CA bundle and
its load check takes about 20 s. A repeat run with nothing changed upstream
is all "same" in 9 s: 304s, plus the three sources without Last-Modified
downloaded again and compared.

**The 2.0/2.1 images** (EpicMorg/docker): baked-in databases removed,
`/var/lib/enodia/cve` made a volume, and an `enodia-cve-update` shell
script added that mirrors this for the sources each version reads. 2.0.0
gets NVD and BDU; 2.1.x adds Debian, OVAL and Alpine. Its BDU default is
`-k`, the user's choice for a script with no config.

**Nothing to fetch for OVAL or Alpine** (after the 2.2.0 rollouts). On a
fleet with no Alpine host, `cve.alpine.path` set and no `--alpine`, 2.2.0
planned nothing, exited 0, and `check` then refused the config: first for
the missing directory, and with the directory made by hand for having no
`.json` in it. The loaders keep refusing an empty directory, since that is
what a wrong mount looks like. Instead `cve update` now reports such a
path as an error, telling the user to name a release or branch or drop the
key, and exits 1.

## D74 — Third-party packages are "not covered", told by origin, not by absence from the feed

**Changes D42 and D43,** which compared every package by name alone. An
nginx.org `nginx` was judged by Debian's fixes for Debian's `nginx`, and an
EPEL package gave no finding, looking the same as a clean one.

**Absence from a feed is not used as the signal.** The feeds list only
packages that ever had a security fix, so a clean distribution package is
usually absent too. What counts is who built the package. The probes read
that in the same SSH command, without root, into the optional
`Observation.Origins`, for third-party packages only:
- **rpm:** the `VENDOR` tag. Read live: EPEL is "Fedora Project", nginx.org
  "NGINX Packaging", Remi "Remi's RPM repository", and each RHEL-family
  distribution has its own. Those five are one set, because a migrated host
  keeps the old distribution's rebuilds.
- **dpkg:** the package itself doesn't say (no `Origin` field, and Debian
  maintainers are individuals), so `apt-cache policy` tells which repository
  lists the installed version, and that repository's `Origin`.

**Unknown origin stays matched.** Ubuntu's archive keeps only the newest
update, so an outdated distribution package is listed by no repository:
11 packages of a real ubuntu:24.04 image. Those are the very packages with
missing fixes. The same goes for a host without apt lists.

**Internal mirrors.** Any repository offering `libc6` counts as the
distribution, whatever its `Origin`. If none does, or an rpm host's `glibc`
has an unknown vendor, no package is called third-party.

**Cost.** `apt-cache policy` took about 2s for 1990 packages on a real
host. The SSH session has one deadline (10s by default), so the calls are
capped at 6s together: a slow host loses origins, not its version.

**Known limits:**
- Astra Linux, RED OS and Alpine are unchanged. Their origin values were not
  checked on real hosts.
- A third-party package whose installed version is gone from its repository,
  or a `.deb` installed by hand, has no known origin and is still matched.
- A mirror split by its own `Origin` values, with `libc6` in only some of
  them, has the rest counted as third-party. They show as not covered.

## D75 — Ubuntu fixes that need Ubuntu Pro are marked, not dropped

**Extends D43.** Canonical's OVAL lists fixes from its ESM archives next to
ordinary ones, with nothing in the criteria about a subscription. A host
without Ubuntu Pro was told to install a version `apt` can't offer it. The
host really is vulnerable, so the finding stays and says what it needs.

**Three signs, all needed.** Checked on the full noble, jammy, focal and
bionic files:
- **The archive in the criterion's comment** ("git source package in
  esm-infra/bionic") covers most packages. 93 of these fixes, openjdk and
  python among them, have ordinary versions, so the suffix alone misses them.
- **The `+esm1` / `~esm1` version suffix** covers two bionic fixes whose
  comment names the plain archive.
- **The notice's text, for kernels.** Their criteria name no archive and
  their versions have no suffix: 672 kernel checks in bionic and 538 in focal
  are Pro-only by "Available with Ubuntu Pro" alone. A notice that also says
  "No subscription required" is not marked.

**Both versions are kept.** A finding is one package with every missing fix
(D42), and its newest fix may be the Pro one while an older one is free.
`FixedVersion` stays the version that closes everything, `Subscription` names
what it needs, and `FreeFixedVersion` is the newest missing fix available
without it. When an ordinary update is the newest, nothing is marked.

**Known limit:** the probe doesn't read whether the host is attached to Pro,
so the mark appears on attached hosts too.

## D76 — Rollbacks are shown by `history`, not by the drift view

**The drift view can't see one.** It compares one inventory with the
vendor's latest release, so a rolled-back target only looks "behind". A
rollback needs two snapshots, which is what `history` reads.

**Each point is compared with the target's last known version.** Failed
probes in between are skipped, since a service is often down around the very
moment it is rolled back. A target whose product changed under the same id
starts over. The severity is not touched: a rollback is a fact about the
past, not a state to fix (D6, D7).

**Only a certain rollback is called one.** These are `changed` instead:
- a git commit as the version (posthog, D59);
- another program behind the same probe (OpenSSH, then Dropbear);
- the same numbers with a different suffix (9.6p1, 9.6p2);
- a less precise reading of the same release (13.6, then 13), which is what
  an unreadable `/etc/debian_version` gives.

**Packages use their package manager's own order** (dpkg, rpm, apk), and only
rollbacks are listed: upgrades are the normal state and run to hundreds.
Debian's `linux` is the running kernel, as in D42. When the OS release itself
went back, its packages are not listed one by one.

**Known limit:** a rollback that happened and was undone between two
snapshots leaves no trace.

## D77 — Service CVEs are not filtered by architecture

**The idea** was to read the CPE `target_hw` field and BDU's `<platform>`,
and drop a service CVE that the source ties to another architecture.

**The sources don't carry the data.** Measured on the full NVD (2002-2026)
and BDU exports of late October 2026, counting only products enodia maps:

| | NVD | BDU |
|---|---|---|
| CVEs / records | 15,020 | 4,680 |
| with an architecture | 1 | 231 |
| naming only one | 1 | 1 |

- NVD's one tag is a typo, `x84`, on Redis CVE-2021-32625. An exact
  comparison would hide that CVE on every host.
- BDU's 231 are all macOS and FortiOS records from 2015-2017. All but one
  list 32-bit and 64-bit together, so they exclude nothing.

**Architecture-bound CVEs exist, but only the prose says so.** A search of
NVD descriptions finds about a dozen, such as CVE-2026-27784 (nginx),
CVE-2022-22721 (Apache) and CVE-2026-14677 (PostgreSQL), all 32-bit only and
none of them tagged. Guessing it from the text could hide a real
vulnerability, for the sake of a dozen cases in 15,000.

**Packages are not affected:** Oracle's OVAL does state the architecture, and
that filter stays.

## D78 — CVE metrics, and a state file for their dates

**enodia publishes, the monitoring alerts.** Delivery, escalation,
acknowledgement and maintenance windows already exist in Zabbix and
Alertmanager. enodia gives them counts, an owner and a date; the thresholds
(such as 7 days for critical) stay on their side.

**Counts, not one series per CVE.** A host one kernel behind has over a
thousand. The list itself stays in the report.

**Package and service CVEs are separate series** (`scope`). The service axis
can't see backports, so alerting on the sum would page people for CVEs the
distribution has already fixed.

**Severity on Debian comes from NVD first.** Of the 48,355 fixed entries the
tracker had for bookworm in October 2026, 88% carry no urgency, 0.3% are
"high", and there is no "critical", so an alert on critical and high would
almost never fire. NVD rates 92% of the same CVEs. Other distributions keep
their own rating (Red Hat's Important counts as high), with NVD filling gaps.
What nobody rates is `unknown`, never dropped. For this the NVD index now
keeps the level of every CVE, not only those of mapped products.

**Zero, absent and stale are three different things:**
- checked and clean: every combination is written as 0;
- nothing to check against (no feed, an unknown release, no package list): no
  series;
- the target didn't answer: its last known numbers, with
  `enodia_probe_success` 0. Otherwise an outage would close the alert.

**The state file is optional and explicit** (`--state`, for `serve` and
`export`). It is the first thing enodia keeps that can't be rebuilt, so:
- a corrupt or unwritable file is an error at start, not a silent reset;
- it is replaced in one step, and an inventory older than the last one
  applied is refused;
- a CVE that disappears and comes back starts a new date, but one that is
  hidden because its feed was missing for a run keeps the old one.

`export` has the flag so that a static site needs no `serve` next to it, which
would collect from the whole fleet a second time.

## D79 — Alerts ship as a Zabbix template and Prometheus rules, not a webhook

**No webhook.** It would need its own memory of what was sent, retries and
acknowledgement: a small monitoring system next to the real one, which
already sends webhooks.

**Two Zabbix files, not three.** Exports of one template from real 6.0, 7.0
and 8.0 servers were compared. 7.0 and 8.0 differ only in how the file is
written, and 8.0 imports the 7.0 one. 6.0 differs in one thing that matters:
from 7.0 on, a target gone from enodia.yaml is disabled at once and kept for 7
days, while 6.0 can only delete it, so there its problems stay for a day.

**One Zabbix host holds every target.** The metrics are one page, read once;
everything else is cut from it.

**An overdue CVE replaces the plain alert rather than adding to it**, and a
stopped collection is one alert, not one per target. This is why the 36 hours
for "nothing answers" must stay below the 2 days for one target.

**Tests.** The rules have promtool tests, run in CI. The template was checked
by hand on all three versions with a fake metrics page: open, overdue and
fixed CVEs, a removed target, one that never answered, stopped collection and
a page that is gone.

## D80 — Keycloak: enodia gets its own access token

**A token in the config was the wrong thing to ask for.** Keycloak shows its
version only to an admin token, and those expire: a real one died after two
weeks and the target has answered 401 since. `kind: client-credentials`
stores a client id and secret, and the probe exchanges them on every run.
`bearer` still works.

**Its own kind, not `basic`.** A user and password for the admin console look
the same as a client id and secret but need a different grant, so guessing
would send one as the other.

**An empty realm of its own is the recommended setup, and the realm is
configurable because one line of releases can't use it.** enodia was run
against live containers of 20.0, 22.0, 24.0, 25.0 and every minor from 26.0 to
26.8:

| Client | Works on | Version missing on |
|---|---|---|
| empty realm, `manage-realm` | all others | 26.4 (six patches, 26.4.0 to 26.4.7) |
| `master`, `query-realms` | up to 26.6 | 26.7, 26.8 |
| `master`, `manage-realm` | all | none |

The last row is the only one without a gap, and is not recommended: it can
change the master realm. On 26.8 a token from the empty realm was refused both
reading and changing `master`.

26.8 also rejects a token without the `kc-admin-api` client scope (401, even
with the `admin` role). A role that is too weak gets a 200 without
`systemInfo`, so a reply without a version now hints at the role.

## D81 — A CVE's severity is its own, not its notice's

**What went wrong.** The metrics (D78) gave every CVE in an OVAL notice the
notice's severity, which is that of its worst CVE. Kernel notices list
hundreds. On a real Ubuntu 24.04 host 6,730 of 7,029 open CVEs came out
critical; by Canonical's own rating it is 91. The number of CVEs was right.

**Now each CVE is read with its own rating:** Canonical's `priority`, Red Hat's
and AlmaLinux's `impact`, and for Oracle, which has neither, the CVSS score.
Where a feed rates only the notice, its word counts if the notice has a
single CVE; otherwise NVD decides, and without NVD the CVE is `unknown`.

**Canonical's `priority`, not the `cvss_severity` next to it:** D78 keeps the
distribution's own judgement, which knows how the package is built and used.

The package's severity in the reports is still the notice's: there it
describes the update, not one CVE.

## D82 — Versions in the metrics, one version alert per target

**An info metric with the versions as labels.** `enodia_version_info` carries
what the drift view shows: current, latest in the branch, branch. Every update
starts a new series, which is cheap at this rate of change.

**The version is remembered in the state file,** like CVEs (D78): a target that
doesn't answer still has its last known version.

**Three levels, one at a time:** out of support is High, behind the branch is
Warning, the latest release is Information. Out of support hides the other two:
the latest release of a dead branch is no comfort. Prometheus has no
counterpart for Information, as an alert that fires when all is well isn't
useful there.

**Unknown is not a state in Zabbix.** While a target doesn't answer, its status
is `unknown`; the template skips that and keeps the last value, so its alerts
neither close nor change level.

**A Zabbix host shows the targets it is told to,** which amends D79's "one
Zabbix host holds every target". Linked to an ordinary server, the template
filled it with the alerts of the whole fleet. Now `{$ENODIA.TARGET.MATCHES}`
picks them by id: a server gets its OS, its nginx and its Jira, and `.*` is
still there for a single overview host. The default matches nothing, as too
little is easier to notice and undo than thousands of foreign items. Each such
host reads the whole page itself, which suits a selection, not a large fleet.

**The levels exclude each other in the expression, not by dependency.** On
first discovery Zabbix may judge "behind" before "out of support" has a value,
and a dependency doesn't take back a problem that is already open.

**Tests.** promtool for the rules. The templates were run on real Zabbix 6.0,
7.0 and 8.0 with a fake page: each level, an update, and a target out of
support that stopped answering.
