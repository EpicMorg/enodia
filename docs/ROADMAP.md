# Roadmap

Not dates. Order of work, and what each step unblocks.

## Done

- `internal/probe` — interface, HTTP helper, TLS settings, typed errors
- `internal/probe` — 54 products: apache (httpd alias), the atlassian
  family (jira/confluence/bitbucket/bamboo), artifactory,
  bitwarden/vaultwarden, clickhouse, elasticsearch, esxi, forgejo,
  generic, gitlab, grafana, graylog, haproxy, harbor, jaeger, jellyfin,
  jenkins, keycloak, kibana, kitsu, logstash, mattermost, mongodb,
  mysql, nextcloud, nexus, nginx, oauth2-proxy, opensearch, owncast,
  perforce-swarm, pgadmin, phpmyadmin, portainer, postgres_exporter,
  postgresql, proftpd, redis, routeros, sonarqube, ssh, teamcity,
  testrail, traefik, vault, vcenter, wordpress, youtrack, zabbix, zou
- `internal/version` — normalisation, comparison, cycle matching
- `internal/collect` — concurrent runner, retry policy, warnings
- `internal/inventory` — JSONL writer/reader, schema versioning
- `internal/config` — schema, `${VAR}`/`${VAR:-default}` interpolation,
  named credentials + `credentials_file`, path resolution order.
  Interpolation runs on the parsed YAML tree (scalars only), not the raw
  bytes, so an env value is taken verbatim whatever it contains — a
  password with a backslash, `#`, `: ` or a leading `*`/`&`/`[` can no
  longer break the scalar it lands in or `config validate`
- `internal/resolver` — endoflife.date with on-disk cache, GitHub Releases
  fallback
- `internal/evaluate` — three axes per D6, policy, reason/severity split
- `internal/history` — dated inventory tracking
- `internal/serve` — snapshot-only HTTP, ticker-collects/handler-reads per D14
- `cmd/enodia` — collect, check, export, config, products, version,
  completion, history, serve, about
- `internal/render` — compact/lifecycle/drift/fleet views; table, JSON,
  Prometheus textfile, single-file HTML
- Packaging — `.goreleaser.yaml`, `make enodia` with version/commit/date
  baked in via `-ldflags`
- `.deb`/`.rpm` packages (linux/amd64+arm64 only — meaningless for darwin/
  windows) via `.goreleaser.yaml`'s `nfpms:`. nfpm is a pure-Go package
  builder, not a wrapper around `dpkg-deb`/`rpmbuild`, so nothing extra
  needs installing anywhere this runs. Binary at `/usr/bin/enodia`; an
  empty, correctly-permissioned `/etc/enodia/` is created for
  `enodia.yaml`/`settings.yaml`/`credentials.yaml`, but the package never
  writes a config into it — a missing `enodia.yaml` staying a loud error
  (`internal/config.Locate`) matters more than an out-of-the-box "just
  works" that could paper over the wrong file being picked up. Verified
  with a real snapshot build: `dpkg-deb -c`/`rpm2cpio | cpio -tv` both show
  exactly those two paths with the right permissions, and `dist/
  artifacts.json` tags them `"Linux Package"` — the same artifact class as
  archives/checksums, so they're published to the GitHub Release
  automatically, no separate upload config needed. `develop.yml`/`pr.yml`
  gained four more `actions/upload-artifact` steps (amd64/arm64 × deb/rpm,
  later eight once `.apk` and `.pkg.tar.zst` joined them) for the same
  reason every other platform already gets its own artifact
- Rootless packages — `build/nfpm/preinstall.sh` creates a dedicated
  `enodia` system user/group at a fixed uid/gid `1337` (idempotent; the id
  is pinned rather than left to the distro's next free system id so
  numeric ownership matches across every machine the package lands on,
  `build/docker/Dockerfile`'s image included — useful for a host-side
  `chown 1337:1337` on a bind-mounted volume with no name lookup needed),
  `postinstall.sh` chowns `/etc/enodia` (`root:enodia`, `0750`) and the two
  new empty directories `/opt/enodia`/`/var/enodia` (`enodia:enodia`,
  `0750`) to it — nothing in this codebase actually hardcodes those last
  two paths today (the resolver cache uses `os.UserCacheDir()` instead),
  they're placeholder FHS spots for whatever a future systemd-managed
  `enodia serve` needs to write. Ownership is set in `postinstall`, not
  baked into `nfpms.contents`' own `file_info.owner/group`, because a
  package's payload carries numeric UIDs resolved at *build* time and the
  `enodia` user only exists on whatever machine actually installs it.
  `preinstall.sh` branches on whether `groupadd` exists rather than
  detecting a distro: deb/rpm targets always have GNU shadow-utils
  (`groupadd`/`useradd`), but the `apk` target below is Alpine, whose base
  image ships neither — only busybox's `addgroup`/`adduser`, a different
  flag syntax, and `/sbin/nologin` instead of `/usr/sbin/nologin`. Verified
  with real `apt install`/`dnf install`/`apk add` inside fresh
  `debian:trixie`/`fedora:latest`/`alpine:latest` containers, all three
  landing `enodia:x:1337:1337:...` and matching directory ownership;
  `dpkg-deb -e`/`rpm -qp --scripts` also show the exact scripts verbatim
- `.apk` (Alpine) and `.pkg.tar.zst` (Arch, nfpm's `archlinux` format)
  alongside `.deb`/`.rpm` in the same `nfpms:` block — nfpm already
  supports both, no extra tooling. Arch's base image ships GNU shadow-utils
  (`useradd`/`groupadd`) same as deb/rpm, so `preinstall.sh`'s existing
  branch covers it with no changes; verified live with `pacman -U` inside a
  fresh `archlinux:latest` container — `enodia:x:1337:1337` and correct
  directory ownership land exactly like the other three formats (a harmless
  `SYS_UID_MAX 999` warning from `useradd`, since 1337 is deliberately
  outside the typical system-id range — install still succeeds with the
  requested id). The man pages *are* in the package (confirmed via a raw
  `tar` listing) but the official `archlinux` Docker image doesn't extract
  them on install — its own `/etc/pacman.conf` ships a global `NoExtract =
  usr/share/man/*` for container-image size, unrelated to this package; a
  real Arch install has no such default. `make pkg` wraps the exact
  `goreleaser release --snapshot --clean --skip=docker,sign` invocation CI
  already runs (see below), so all four package formats plus every archive
  land in `dist/` from a single local command, with no tag or CI needed —
  `make dist` deliberately stays a bare `go build` loop with no packaging
  step, since duplicating nfpm's config in Make would just be a second copy
  of `.goreleaser.yaml` to keep in sync
- Man pages — `cmd/enodia/genman_cmd.go`'s hidden `enodia gen-man <dir>`
  subcommand wraps `cobra/doc`'s `GenManTree` (a subpackage of the already-
  approved `cobra` dependency, though it does pull three new indirect
  dependencies of its own for markdown rendering — `go-md2man`,
  `blackfriday`, `go.yaml.in/yaml/v3` — accepted deliberately rather than
  hand-rolling a troff writer). `make man` builds a throwaway host binary,
  runs it, gzips the output into `build/man/` (generated, gitignored, never
  committed); `.goreleaser.yaml`'s `before.hooks` runs it before packaging,
  and `nfpms.contents` maps `build/man/*.1.gz` into `/usr/share/man/man1/`.
  One page per command including subcommands (`enodia-collect.1`,
  `enodia-config-path.1`, etc.) — verified present with the right names in
  both package formats via the same snapshot build
- `install.ps1` — Windows counterpart to `install.sh`, mirroring its logic
  (same repo, same archive naming, same latest/download alias to skip the
  GitHub API's rate limit) for the one OS `install.sh` explicitly declines
  to handle. `install.sh` itself switched its "latest" case from parsing
  `api.github.com/.../releases/latest`'s `tag_name` to the same
  `/releases/latest/download/` alias `build/docker/Dockerfile` already
  uses — one fewer API call, no rate-limit exposure, and no `curl`+`grep`+
  `sed` chain to keep in sync with GitHub's JSON shape
- Fixed: `install.ps1` persisted the install dir to the `User` PATH via
  `[Environment]::SetEnvironmentVariable(..., "User")`, but that only
  writes the registry (`HKCU\Environment`) — a shell already running when
  the installer is invoked via `irm ... | iex` never re-reads it, so
  `enodia` stayed "not recognized" in that same window even though the
  install had just "succeeded". Now also patches the invoking process's
  own `$env:Path` directly, so the binary is runnable immediately, no new
  terminal required — the registry write still happens too, for every
  shell opened afterward. Also fixed a minor rough edge while touching
  this: a brand new Windows account with no `User` PATH set yet produced
  a leading empty entry (`;C:\...\enodia`) in the persisted value
- `build/docker/Dockerfile` — a second, alternate runtime image on the
  user's own `ghcr.io/epicmorg/debian:trixie-light` base, installing the
  released `.deb` via `apt` instead of copying a raw binary into `scratch`
  the way the repo-root `Dockerfile` (goreleaser's own `ghcr.io/epicmorg/
  enodia` image) does — a full Debian userland on purpose, for whatever
  the house image already brings. `/etc/enodia` and `/opt/enodia` (the
  latter for exported reports/inventory, not created by the package
  itself) are both declared as volumes. `ENODIA_VERSION=latest` resolves
  through GitHub's own `/releases/latest/download/` alias, needing no
  version string at all; an exact tag can be passed instead. Verified as
  much as this environment allows: the `apt-get install ./local.deb` step
  itself against a real snapshot-built package inside the real base image
  (binary and both directories landed correctly, `enodia --help` ran), and
  the URL-construction shell logic standalone for both the `latest` and
  pinned-version cases — not the actual `curl` download from a live
  release, since none exists yet and this environment's own build
  sandbox can't reach a local test server to fake one convincingly
- Windows resource embedding — `build/windows/` (icon, version-info `.rc`
  template, manifest) compiled by `make windows-resources`/`windows-exe`
  into `cmd/enodia/resource_windows_{amd64,386,arm64}.syso`. amd64/386 use
  mingw-w64's windres (x86_64/i686 flavors, an `apt install mingw-w64`
  away); arm64 uses llvm-mingw's `aarch64-w64-mingw32-windres` instead,
  since Debian's mingw-w64 package ships none — discovered via
  `$LLVM_MINGW_DIR/llvm-mingw-*-ucrt-ubuntu-22.04-x86_64/bin/` (wildcarded
  because that path's own date stamp changes with every toolchain
  refresh), which `ghcr.io/epicmorg/debian:trixie-develop` sets. All three are
  checked independently; missing any one is a skip, never a failure for
  the others. Verified end-to-end against the real image (`docker run -v
  $PWD:/workspace ... make windows-resources` and a windows/arm64 build):
  real multi-size icon and version block land in a real ARM64 PE32+ `.exe`,
  console subsystem kept intact (no `-H=windowsgui` — that's for GUI apps,
  and would hide this CLI's own stdout/stderr). windows/arm (32-bit
  "armv7") has no equivalent and never will: confirmed live that Go itself
  has no such build target at all (`go tool dist list` omits it, and
  building one fails with "unsupported GOOS/GOARCH pair") — there is no
  binary of that shape to embed a resource into, independent of windres.
  Wired into real releases too, not just local runs — see the CI entry
  below: `release.yml`'s job now runs inside the same image, so tagged
  releases get the arm64 icon automatically
- `make dist` — `linux/{amd64,arm64}`, `darwin/{amd64,arm64}`,
  `windows/{amd64,arm64,386}`, same `-ldflags` as `make enodia`, all three
  windows targets picking up the icon/version resource via
  `windows-resources` when its toolchain is available. `.goreleaser.yaml`
  gained a second build (`enodia-windows-386`, since Go never supported
  darwin/386 — it can't share enodia's goarch list) folded into the same
  archives. Verified with a real `goreleaser check` and a
  `--snapshot --clean --skip=docker,sign,publish` run, not just `make
  dist`: all seven binaries have the right file type (ELF/Mach-O/
  PE32/PE32+). macOS ships
  unsigned — no Apple Developer Program membership needed for this; the
  project's existing cosign signature over `checksums.txt` (D17) already
  gives independent supply-chain verification for every platform,
  Apple-signed or not. A first Gatekeeper launch will still warn
  "unidentified developer" (routine for curl/browser-downloaded CLI tools,
  cleared via `xattr -d com.apple.quarantine` or right-click → Open) — not
  something to design around
- `internal/settings` — `settings.yaml`, personal display defaults kept
  separate from `enodia.yaml` (DECISIONS.md D19). Same resolution pattern
  as config (`internal/config/paths.go`): `--settings`, `$ENODIA_SETTINGS`,
  `./enodia.settings.{yaml,yml}`, then a bare `./settings.{yaml,yml}` (the
  `enodia.`-prefixed form wins if both exist — added after a real user
  expected the plain name next to the binary to just work, and it didn't),
  `./.enodia.settings.{yaml,yml}`, `$XDG_CONFIG_HOME/enodia/settings.{yaml,yml}`,
  `/etc/enodia/settings.{yaml,yml}` (`.yml` is checked too, both here and
  in `enodia.yaml`'s own search — equally common in the wild, `.yaml` wins
  ties at the same location, location still beats extension) — but unlike
  config, nothing found is not an error (`settings.Resolve` falls back to
  all-built-in defaults). `render.default_view` applies to
  `check`'s `--view` whenever the flag itself wasn't passed
  (`cmd.Flags().Changed("view")`, not just "is it the zero value", since
  the flag's own cobra default is already "compact"); `html.view` does the
  same for `export --format html`, which also gained its own `--view` flag
  independent of `check`'s
- Fixed: `parser.cleanRegex` in `enodia.yaml` was silently rejected —
  `probe.ParserSpec` only carried `json:` tags, so `yaml.v3` (with
  `KnownFields(true)`) fell back to the lowercased Go field name with no
  word splitting (`cleanregex`), not the `cleanRegex` docs/DECISIONS.md
  (D3) and docs/CLAUDE.md actually documented. Found by the docs-repo
  agent while writing enodia-docs content, confirmed by decoding a real
  YAML target through `internal/config` in a test. Fixed by adding
  explicit `yaml:` tags to `ParserSpec`, spelled `clean_regex` (snake_case)
  to match every other multi-word key in the schema (`ca_file`,
  `min_version`, `allow_insecure_transport`, ...) rather than inventing a
  lone camelCase exception — D3/CLAUDE.md updated to match. Never shipped
  in a release, so no back-compat concern
- `settings.yaml` also checked next to the running executable, not just
  cwd/XDG/`/etc` — the actual "next to the binary" case, distinct from cwd:
  `install.ps1` puts `enodia.exe` in `%LOCALAPPDATA%\enodia` and adds that
  to PATH, so on Windows especially, cwd at invocation time is essentially
  never the install directory (the whole point of PATH is that it stops
  mattering). `internal/settings/paths.go`'s new `executableDir()` resolves
  `os.Executable()` through `filepath.EvalSymlinks` first, so a PATH shim
  (e.g. a version manager) doesn't make settings.yaml appear to live
  somewhere the real binary never runs from. Precedence: cwd forms still
  win first, then the executable's directory, then XDG, then `/etc/enodia`.
  Deliberately scoped to `settings.yaml` only — `enodia.yaml` carries
  credentials and does not gain this step, so a shared/portable install
  directory can't get a config file silently picked up from it
- `html.assets: inline|cdn` — `inline` (default) is byte-for-byte today's
  original fully offline single file (verified: zero `http(s)://` or
  `<script` in output); `cdn` instead loads Bootstrap/Bootswatch and
  renders a visible in-page warning that it needs internet access — not
  just a CLI-side note (skipped for `html.theme: none`, see below, since
  that mode loads nothing). `html.theme` is `none` (no stylesheet at all —
  the markup still carries Bootstrap/RowTone classes, for embedding into a
  page that already loads its own Bootstrap), `default` (plain Bootstrap,
  pinned to `bootstrapVersion`), or one of Bootswatch's 26 real themes
  (pinned to `bootswatchVersion` — kept equal to `bootstrapVersion` since
  Bootswatch tags a release for every Bootstrap release; both bumped to
  5.3.8 together after a live bug: the initially-pinned 5.3.3 predates the
  "brite" theme entirely, 404ing it, and there never was a "default" folder
  in bootswatch's own package at any version — bootswatch.com's site just
  links "Default" straight to plain Bootstrap, which is what `ThemeDefault`
  now actually does instead of guessing a nonexistent bootswatch path).
  Empty `html.theme` resolves to `default`. The resolved theme is baked in
  as both the page's initial stylesheet *and* the fallback target its own
  inline theme-picker script resets to when a viewer's stored
  `localStorage` choice is missing or names an unrecognised theme — an
  operator who set `html.theme: lumen` gets reports that always settle
  back on lumen, never on a hardcoded name unrelated to what they
  configured. `html.cdn` picks the CDN(s): empty/`auto` (default) races
  jsdelivr and cdnjs — both mirror the identical Bootstrap/Bootswatch
  files — with a `HEAD` request each via `Promise.any` and uses whichever
  answers first, so one CDN being blocked or slow on a given network
  doesn't take styling down with it; `jsdelivr` or `cdnjs` pins one
  explicitly (no race, a plain synchronous `<link>`, exactly like before
  racing existed). The very first paint (and anyone with JavaScript
  disabled) always sees jsdelivr's URL — racing only ever *upgrades* the
  stylesheet after the fact, it never delays or changes the initial
  render. Assets/theme/cdn are settings.yaml-only (no CLI flag): D19 treats
  them as a once-per-operator default, not a per-export choice
- `fleet` view gained a STATUS column (grouped alongside PRODUCT/VERSION,
  not folded into a shared bucket — two failed instances with different
  ErrorKinds are different operational situations) built straight from
  `Observation.OK()`/`ErrorKind`, not Assessments (D7) — "table of versions
  + which are up" is this view now, not a separate one
- CDN-mode row highlighting — every view function now also returns a
  `RowTone` per row (`ToneGood`/`ToneInfo`/`ToneWarn`/`ToneBad`, or
  `ToneNone`), which CDN-mode HTML maps to Bootstrap's own standardised
  contextual table classes (`table-success`/`-info`/`-warning`/`-danger`)
  — the same class names carry the right color in every Bootswatch theme,
  so a chosen theme's own red/yellow/green apply, not a hardcoded hex enodia
  would otherwise have to pick and maintain per theme. `compact` tones by
  `OverallSeverity()`; `lifecycle`/`drift` deliberately tone by their own
  axis's severity (`LifecycleSeverity`/`PatchSeverity`), not the overall
  one, so a lifecycle row is red because *its* lifecycle boundary is
  critical, not because an unrelated branch finding was worse; `fleet`
  tones ToneGood/ToneBad only, straight from `Observation.OK()` — a fact,
  never a policy `Severity` (D7), even though it drives the same visual
  vocabulary. Inline mode ignores tones entirely (no Bootstrap loaded to
  give the classes meaning); `Table` (plain text) ignores them too.
- Fixed, in two passes: an unreachable target's `lifecycle`/`drift` rows
  read `ToneGood` (green) even though every cell was a dash —
  `PatchUnknown`/`LifecycleUnknown` both leave their axis's `Severity` at
  the zero value (`SeverityNone`), which `severityTone`'s default case
  maps to green, the same as an axis that was actually checked and found
  fine. First pass: both views tone any `PatchUnknown`/`LifecycleUnknown`
  row `ToneInfo` (blue) — better than green, but still wrong for a
  *reachable* target whose `Reason` is `cycle_unmatched` (the vendor's
  calendar just doesn't track that cycle) or `resolver_error`: those
  aren't the same anomaly as a target that never answered at all, and
  painting them the same blue buried a real, actionable gap (a
  since-live example: TeamCity instances answering fine, with a real
  observed version, whose cycle just isn't in endoflife.date) under the
  same color as "this is actually broken". Second pass: `compact` had the
  opposite problem — `probe_failed` rows blended into ordinary
  `SeverityWarn` ones (both floor at the same severity via
  `ReasonSeverity`), so an actual 502 or wrong-service-entirely target
  read no differently from a real policy warning and got lost among them.
  Landed as `isUnreachableAnomaly` (true only for `Reason: probe_failed`,
  and only when policy hasn't escalated it to `SeverityFail` via
  `--fail-on=reason:probe_failed` — that override still renders Bad, on
  purpose) plus `unknownAxisTone`, used by all three views:
  `lifecycle`/`drift` tone `PatchUnknown`/`LifecycleUnknown` via
  `unknownAxisTone` (`ToneInfo` for a genuine anomaly, else the axis's own
  `ReasonSeverity` tone — `ToneWarn` for `cycle_unmatched`); `compact`
  tones by `OverallSeverity()` as before, except a genuine anomaly always
  renders `ToneInfo` regardless of what severity math alone would pick
- Tests on recorded fixtures, offline, `-race` clean; every new probe
  live-verified against a real instance (Docker or the user's own
  production) before being written, not just against hand-built fixtures
- CI: `release.yml`'s job now runs inside `ghcr.io/epicmorg/debian:trixie-develop`
  (`container:`, not a `docker run` step) — the whole point being that
  image already carries Go, mingw-w64, and llvm-mingw, so real tagged
  releases now get the windows/arm64 icon too, with nothing left to
  install except a bare `docker` CLI + buildx plugin (the image ships
  neither). This is *not* docker-in-docker: the job's own container
  bind-mounts the runner's existing docker socket
  (`-v /var/run/docker.sock:/var/run/docker.sock`) and talks to it as a
  sibling container — confirmed live, no `--privileged` needed, since the
  image already runs as root by default. Release trigger is a tag matching
  `*.*.*+*`, plus an explicit `git merge-base --is-ancestor` step
  confirming the tagged commit is actually reachable from `origin/master`
  — the tag-shape filter alone can't express "and it came from master".
  Tags are `MAJOR.MINOR.PATCH+BUILD`, no `v` prefix (e.g. `1.2.3+4`), not
  the originally-requested `X.Y.Z.B`: confirmed live that goreleaser
  hard-fails ("invalid semantic version") on a literal four-dot tag unless
  `--skip=validate`, which also disables its dirty-worktree check — not
  something to run permanently. `+BUILD` is valid semver build metadata
  and parses cleanly with no flags. Makefile's `VERSION_CSV` (the Windows
  resource's FILEVERSION) now extracts all four numbers from this shape.
  One thing `+` breaks that `.` wouldn't have: Docker tag syntax flatly
  disallows it (confirmed: `docker tag foo:1.2.3+4` — "invalid reference
  format") — `.goreleaser.yaml`'s `dockers_v2.tags` now applies
  `{{ replace .Version "+" "-" }}` before it ever reaches a tag; the OCI
  `image.version` annotation keeps the raw `+4` since annotations have no
  such restriction. Verified as much of this locally as is safe without
  touching the real repo/registry: the container image's docker-socket
  mount, apt-installing `docker.io`/`docker-buildx` inside it, goreleaser
  parsing `1.2.3+4`/`+4` tags cleanly, `VERSION_CSV` extracting all four
  parts, and the `replace` template function itself (proven via a real
  local build+archive run) — not an actual push to `ghcr.io/epicmorg/enodia`
  or a real GitHub release, since faking that needs real credentials
  against their live infrastructure
- CI: `develop.yml` (manual, `workflow_dispatch` only) and `pr.yml`
  (automatic on `pull_request`) — the same `ghcr.io/epicmorg/debian:trixie-develop`
  container as `release.yml`, `goreleaser release --snapshot --clean
  --skip=docker,sign` (no docker CLI needed at all here, since neither
  ever touches GHCR or cosign), each of the 7 archives plus `checksums.txt`
  uploaded as its own separate `actions/upload-artifact` — one artifact
  per platform, not one shared name across a multi-file `path:`, which
  bundles everything into a single zip a per-platform download shouldn't
  have to unpack. `develop.yml` is
  deliberately never triggered by a push: pulling a ~5GB image on every
  commit to `develop` would make ordinary iteration there unworkable;
  `pr.yml` accepts that same cost automatically because a PR is a
  deliberate review checkpoint, not routine commit-by-commit work.
  Verified locally: the exact `goreleaser` invocation both workflows run
  produces all 7 archives + `checksums.txt` with no snapshot-only skip
  needed beyond `docker,sign`; both files pass `actionlint`
- HTML report footer now also links `enodia.sh` and `docs.enodia.sh`
  (alongside the existing GitHub link), in both inline and CDN mode —
  plain `<a href>`s, not a resource fetch, so this doesn't touch the
  inline-mode offline guarantee (D19's "zero `http(s)://` or `<script`"
  check is specifically about *loaded* resources, not inert hyperlink
  text — the GitHub credit link already established that precedent).
  Also gained a favicon: inline mode embeds `enodia.sh`'s
  `apple-touch-icon.png` (180x180, ~8.6KB base64) as a `data:` URI rather
  than `enodia.sh/favicon.ico` itself — that `.ico` is a 9-size,
  381KB multi-resolution set that would add ~508KB of base64 to every
  single generated report, which the tool's whole "one small
  self-contained file" premise doesn't need for something as
  inconsequential as a tab icon. CDN mode instead links both live
  `https://enodia.sh` icons directly (`<link rel="icon">` /
  `rel="apple-touch-icon"`) — that mode already needs internet access to
  render at all, so there's no offline guarantee to protect and no reason
  to bloat the page for an icon the browser can just fetch itself
- `settings.yaml` gained `export.default_format`, used by `export`
  whenever `--format` itself is not passed on the command line (built-in
  default stays `json` either way) — `./enodia export > report.html`
  previously always wrote JSON regardless of the file's name, since
  nothing about `settings.yaml`'s `html.*` block was ever consulted
  outside the `--format html` branch. Same precedence rule `check`'s
  `render.default_view` already established: `cmd.Flags().Changed(
  "format")`, not "is the value still the flag's own default", so an
  explicit `--format json` still beats a `settings.yaml` that says
  `html`. Not enum-validated in `internal/settings` — an unrecognised
  value surfaces through the exact same `format %q is not supported`
  check `--format` itself already goes through, no second definition of
  "valid" to keep in sync
- `install.sh` now falls back to `$PREFIX/bin` when the target install
  directory isn't writable and there's no *working* `sudo` to retry
  with — Termux (and other sandboxed userland-prefix environments) ship
  neither a writable `/usr/local/bin` nor a real `sudo`, so the script
  used to hard-fail. Kept generic on purpose, no name-based "is this
  Termux" branch: `$PREFIX` is that environment's own "where my stuff
  goes" variable. `uname`-based OS/arch detection is untouched — Termux
  reports `Linux`/`aarch64` like any other Android-on-ARM device.
  **Fixed on first real-device use via `get.enodia.sh/unix`:** the
  original check was `command -v sudo` — a present binary, not a working
  one. Termux's own optional `sudo` *package* sits on `PATH` and fails
  outright on an unrooted device (`No superuser binary detected. Are you
  rooted?`, exit non-zero), so the script picked the "retry with sudo"
  branch anyway and then hard-failed on that error instead of ever
  reaching the `$PREFIX/bin` fallback. Now actually runs `sudo install`
  and only counts it as done if it exits 0; any other outcome — missing
  entirely or present-but-unusable — falls through to `$PREFIX/bin` the
  same way
- `enodia_android_arm64` — a real Termux user hit the actual next problem
  right after the `$PREFIX/bin` fix above: even installed, the
  `linux_arm64` binary wouldn't exec at all on Termux, Bionic's linker
  rejecting it with `"has unexpected e_type: 2"` (`ET_EXEC`; Android has
  required PIE/`ET_DYN` since Lollipop). A new goreleaser build
  (`GOOS: android`, `GOARCH: arm64`) and archive fix this properly — see
  DECISIONS.md D20 for why a straight `-buildmode=pie` on the existing
  `linux` build was tried and rejected (breaks Alpine/musl) in favor of
  Go's real `android` target, and why Termux detection uses
  `$TERMUX_VERSION` rather than the `$PREFIX` already used for the
  install-directory fallback. `install.sh` picks the right archive
  automatically; no change needed to how anyone invokes it
- Found on the same real device right after that fix, on a **rooted**
  phone specifically: the correct `android_arm64` binary still failed to
  exec as the ordinary Termux user (worked fine under `su` + a full
  path) — matches a known, open, already-being-fixed upstream bug,
  `termux-exec`'s own linker-exemption logic not recognizing Magisk/
  KernelSU/`run-as`/ADB process contexts
  ([termux-exec#40](https://github.com/termux/termux-exec/issues/40)).
  Nothing changed here: this is upstream's own bug in a process-context
  check, not something this project's build or `install.sh` can route
  around — see DECISIONS.md D20's "Revisited". Expected to not reproduce
  on a non-rooted device at all
- The container image now also pushes to `docker.io/epicmorg/enodia` and
  Quay, not GHCR alone — same tags, same multi-arch manifest, three
  `docker/login-action` steps in `release.yml` ahead of the one
  `goreleaser-action` run. Unlike GHCR (D17: piggybacks on `GITHUB_TOKEN`,
  nothing to mint or leak), these use real org-level secrets this repo
  only consumes. See DECISIONS.md D17's "Revisited" for the credential
  names and why `QUAY_SERVER_URL` is templated in, not hardcoded as
  `quay.io`. Verified live without pushing: a real local multi-arch
  `docker buildx` build (`goreleaser release --snapshot --skip=sign`)
  produced correctly tagged manifests for all three registries
- Fixed: `bamboo` was registered with `resolver: ""` (no lifecycle data
  source) in `registry.go`, apparently because it had no endoflife.date
  entry when that line was written. It does now — confirmed live,
  `https://endoflife.date/api/bamboo.json` resolves real cycle/eol data —
  so it now gets the same `DefaultResolver` wiring jira/confluence/
  bitbucket already have
- `zabbix` probe — `apiinfo.version`, the one JSON-RPC method Zabbix's API
  documents as needing no authentication. Confirmed live against a
  real, internet-facing Zabbix frontend: POST only (a bare GET answers
  412, not a version), plain `Content-Type: application/json` accepted
  (not just the API reference's own `application/json-rpc`). `FetchHTTP`
  gained a `Request.Body []byte` field for this — the first probe needing
  a request body, everything before it being GET-with-headers
- `youtrack` probe — `GET /api/config?fields=version`. Confirmed live
  against a real, internet-facing instance: needs no credentials, and an
  anonymous caller asking for extra fields (buildDate, edition, ...) just
  gets them silently dropped — only `version` comes back
- `nginx` probe — the `Server` response header, the only anonymous version
  source nginx has at all (`/stub_status` gives connection counters, never
  a version). Confirmed live against real `nginx:1.27.4` containers: any
  status code (301/403/404/50x, not just 200) still carries it, but
  `server_tokens off` — common hardening — stamps a bare `Server: nginx`
  with no version, which this probe cannot work around; classified as
  `ErrNotSupported` (decided explicitly, not assumed: this is confirmed
  nginx, just a deployment whose own config makes the version
  unavailable, the same sense postgres's/mysql's unsupported-auth-method
  cases already stretch that sentinel to cover)
- `oauth2-proxy` probe — no JSON version endpoint exists; reads the
  version stamped in `/oauth2/sign_in`'s default footer instead (the
  sign-in page is inherently public). Confirmed live against a real
  oauth2-proxy/oauth2-proxy container. No `DefaultResolver`:
  endoflife.date has no calendar for it today — the user intends to
  submit one upstream later, alongside teamcity and perforce-swarm, which
  are in the same boat. The `--footer` flag can replace or hide ("-")
  that line entirely — same shape of problem as nginx's `server_tokens
  off` above, same `ErrNotSupported` classification
- `traefik` probe — `GET /api/version`. Confirmed live against a real
  `traefik:v3.1` container: needs no credentials under
  `--api.insecure=true`; a stock instance (neither `--api` nor
  `--api.insecure` set — the default) answers plain 404 here, already
  covered by `FetchHTTP`'s existing 404-is-`ErrNotSupported` handling, no
  special-casing needed. `AuthBasic` accepted for the documented "secure"
  deployment shape (API router wired behind Traefik's own
  BasicAuth/DigestAuth middleware)
- `harbor` probe — `GET /api/v2.0/systeminfo`. Confirmed live against a
  real goharbor/harbor v2.12.2 stack (installed via the official
  docker-compose installer, not a single container): `harbor_version`
  comes back with no credentials, and bad/fabricated Basic credentials
  are silently treated as anonymous rather than 401. Worth a specific
  callout: reading Harbor's own source turned up a same-day upstream
  commit on `main` (unreleased at the time of writing) that gates
  `harbor_version` behind `sc.IsAuthenticated()` — every currently
  released version still returns it anonymously, but this will stop
  working once that change ships in a release. `AuthBasic` is already
  offered so a configured credential keeps working either way; the
  missing-field case is `ErrNotSupported`, same family as nginx/
  oauth2-proxy/traefik above
- `postgres_exporter` probe — the `postgres_exporter_build_info` gauge off
  `/metrics`, the same prometheus/common "version collector" pattern every
  Prometheus exporter in this ecosystem uses (constant `1`, version in a
  label). Confirmed live against a real prometheuscommunity/
  postgres-exporter container: needs no credentials by default, and
  answers even with an unreachable target Postgres — `build_info`
  describes the exporter binary, not the database it scrapes (unrelated
  to the existing `postgres` probe, which talks to the database
  directly). No endoflife.date entry (this isn't a product with a
  lifecycle policy) — `DefaultResolver` points at GitHub Releases
  (`prometheus-community/postgres_exporter`) instead, the first probe to
  default to that resolver rather than endoflife.date
- `haproxy` probe — the version text in the stats page's own `<h1>`
  heading (`HAProxy version 3.0.27-a2b09cd, released ...`). Confirmed
  live against a real `haproxy:3.0` container: HAProxy sets no `Server`
  header identifying itself at all by default (unlike nginx), and the
  `;csv` stats export was confirmed to carry no version column anywhere
  in its ~140-column header — the HTML stats page is the only anonymous
  surface, and only when `stats enable` is configured at all (off by
  default). `stats auth user:pass` is ordinary HTTP Basic, already
  covered
- `apache` (alias `httpd`) probe — the `Server` response header, the same
  shape of problem as `nginx` above. Confirmed live against real
  `httpd:2.4` containers: default build answers `Apache/2.4.68 (Unix)`;
  `ServerTokens Prod` (Apache's own `server_tokens off` equivalent, same
  `ErrNotSupported` classification) strips it to a bare `Apache`.
  `DefaultResolver` uses endoflife.date's actual slug
  `apache-http-server` directly — both `apache` and `httpd` were
  confirmed to just 301-redirect there
- `clickhouse` probe — runs `SELECT version()` against the HTTP interface
  (port 8123) and reads the bare TabSeparated reply (a single-column,
  single-row result is just the value and a newline — nothing to
  unmarshal). Confirmed live against a real clickhouse/clickhouse-server
  container: recent images require `CLICKHOUSE_PASSWORD` to be set at
  all (no blank default-user password to fall back to, unlike older
  installs) — an unauthenticated request gets a normal 401, already
  ordinary `ErrAuth` via `FetchHTTP`, nothing clickhouse-specific needed.
  The reply is checked against a "looks like a version" pattern before
  being trusted, since a bare-text response has nothing else to
  distinguish a real reply from an unrelated service answering 200 at
  that address
- `mongodb` probe — D10 in its purest new form since mysql: runs the
  `buildInfo` command over the raw wire protocol (OP_MSG) and reads its
  "version" field, hand-encoding the one BSON command document it sends
  and decoding just enough of the reply to find that field — no client
  library, same level of effort as mysql.go's handshake parser and
  redis.go's RESP codec. Confirmed live against two real mongo:7
  containers, one with no access control at all and one with `--auth`
  and a root user configured: both returned the exact same full
  buildInfo document with zero credentials sent — `buildInfo` is one of
  the small set of commands MongoDB always answers before authentication
- `nexus` (Sonatype Nexus Repository) probe — the `Server` response
  header, same shape as `nginx`/`apache` above, but read off the
  purpose-built anonymous status endpoint (`/service/rest/v1/status`, a
  fast empty-bodied health check) rather than `/`. Confirmed live
  against a real sonatype/nexus3 container: `Nexus/3.96.0-09
  (COMMUNITY)` on that endpoint, the portal page, and a 401 challenge
  from a different, actually-protected endpoint alike. Unlike nginx/
  Apache, no config toggle to strip this to a bare `Nexus` is documented
  or was found, but the parser degrades to `ErrNotSupported` rather than
  assuming it can never happen
- `wordpress` probe — tries the RSS feed's `<generator>` line
  (`/?feed=rss2`, the query-string form that works with or without pretty
  permalinks — confirmed live: a stock install without permalinks
  configured 404s on `/feed/` but answers this form) before falling back
  to the homepage's `<meta name="generator">` tag. The feed is tried
  first because reading wp-includes/default-filters.php's actual hook
  registrations confirmed it survives the single most common hardening
  step (`remove_action('wp_head', 'wp_generator')` only touches the
  homepage tag, since feeds register `the_generator()` on their own
  separate hooks) — this project's first probe that tries a second
  anonymous endpoint when the first one comes back without what it
  needs, rather than failing straight to `ErrNotSupported`
- `phpmyadmin` probe — the version field inside the login page's own
  `CommonParams.setAll({...})` JS bootstrap call, which phpMyAdmin's own
  JS uses for every AJAX request it makes, so it ships on every page —
  no separate version endpoint needed. Confirmed live against a real
  phpmyadmin/phpmyadmin container. A JS object literal with unquoted
  keys, not JSON, so this is a text match rather than a
  `json.Unmarshal`
- `forgejo` probe — `GET /api/v1/version`, the same Gitea-API-compatible
  path Forgejo (a Gitea fork) still ships. Confirmed live against a real
  codeberg.org/forgejo/forgejo container: anonymous by default; a real
  hardening option, `REQUIRE_SIGNIN_VIEW = true`, confirmed live to
  answer 403 on this endpoint too, already ordinary `ErrAuth` via
  `FetchHTTP`'s existing 401-or-403 handling, nothing forgejo-specific
  needed
- `graylog` probe — `GET /api/`, the REST API's own root discovery
  document, confirmed live against a real graylog/graylog container
  (plus the MongoDB and Elasticsearch it depends on) to answer with no
  credentials at all
- `kibana` probe — `GET /api/status`, deliberately unauthenticated by
  design (the official Elastic Helm chart's own readiness/liveness probe
  curls this exact path with no credentials). Confirmed live against a
  real docker.elastic.co/kibana/kibana container (backed by a real
  Elasticsearch): the reply carries the full version even while
  answering 503 ("not ready yet") during startup, so 503 is accepted as
  OK and the body read regardless
- `logstash` probe — `GET /` on Logstash's own HTTP monitoring API (port
  9600, not the Elasticsearch or Kibana ports), which has no built-in
  auth at all — meant to be firewalled off rather than
  credential-protected. Confirmed live against a real
  docker.elastic.co/logstash/logstash container
- `opensearch` probe — `GET /`, the same endpoint and shape as
  `elasticsearch` (OpenSearch is a fork of Elasticsearch 7.10.2 that
  kept it almost unchanged). Confirmed live against real containers of
  both that the one reliable discriminator is
  `version.distribution: "opensearch"`, absent on a genuine
  Elasticsearch reply — each probe now rejects the other product's real
  fixture as `ErrNotSupported` (D9). Found and fixed in passing:
  `elasticsearch.go` had no product check at all before this and would
  have silently reported an OpenSearch cluster's version as
  Elasticsearch's. Security posture confirmed to match
  `elasticsearch`'s exactly: HTTPS + Basic auth required by default
  (`OPENSEARCH_INITIAL_ADMIN_PASSWORD` must be set at all), or fully
  anonymous with the real, documented `DISABLE_SECURITY_PLUGIN=true`
- `routeros` probe — MikroTik's REST API (`GET
  /rest/system/resource`, RouterOS 7.1+). Confirmed live against a real
  CHR (Cloud Hosted Router) VM booted under QEMU (no docker image exists
  for RouterOS): unlike almost everything else in this tree, there is no
  anonymous path at all — this endpoint always 401s without credentials,
  the anonymous webfig login page at `/` carries no version text, and
  even the SSH banner (`SSH-2.0-ROSSSH`) has none either, ruling out the
  banner trick `ssh.go`/`mysql.go` use. `Auth.Required: true`, same
  shape as `keycloak`. `.golangci.yml` gained a `misspell.ignore-rules`
  entry for "routeros" — the linter reads it as a typo of "routers"
- `esxi` probe — the vSphere API's own `RetrieveServiceContent` SOAP
  discovery call (`vim25.go`, a new shared helper). Confirmed live
  against a real, production ESXi 8.0.3 host, no credentials at all:
  `about.apiType` is `"HostAgent"`, `about.version` is the real
  marketing version (`"8.0.3"`, not the coarser `vim25` API schema
  version `vcenter` used to report). D9: `apiType` is checked so a real
  vCenter's identical reply (`apiType=VirtualCenter`) is rejected, not
  silently reported as ESXi
- Fixed: `vcenter.go` had the same D9 gap `elasticsearch.go` had before
  the `opensearch` probe — it read `/sdk/vimServiceVersions.xml`, which
  answers identically for ESXi and vCenter alike, so it could never tell
  the two apart. Switched it to the same `vim25RetrieveAbout` helper
  `esxi` uses, checking `apiType == "VirtualCenter"`. Confirmed live
  against a real, production vCenter 8.0.3 instance — each probe now
  rejects the other's real captured reply as `ErrNotSupported`, both
  directions backed by a live fixture, not one side inferred from
  documentation
- `proftpd` probe — reads the RFC 959 FTP greeting (D10, no client
  library, same family as `ssh`/`mysql`). Read `src/session.c`
  (`pr_session_send_banner`) and confirmed live twice — a real
  production host and a fresh `instantlinux/proftpd` container's
  default config — that the true out-of-the-box default carries no
  version at all (`"ProFTPD Server (<name>) [<address>]"`); it only
  appears if an admin explicitly configures `ServerIdent on "...
  %{version} ..."`, confirmed live too by adding that directive to the
  same container and reading the real substituted banner. So the
  "no version" case is the common one here, not the exception —
  `ErrNotSupported`, same family as `nginx`'s `server_tokens off`, just
  opt-in exposure instead of opt-out hiding
- `jaeger` probe — the query-service (the UI, port 16686) embeds its
  version into `index.html` at build time via search/replace:
  `const JAEGER_VERSION = {"gitCommit":...,"gitVersion":"v1.76.0",...}`,
  a real JSON object literal so it's `json.Unmarshal`ed rather than
  field-by-field regexed. Confirmed live against a real
  jaegertracing/all-in-one container, including that it's a single-page
  app — every path, even a nonexistent one, serves the identical
  `index.html`. Jaeger has no authentication of its own at all;
  deployments needing access control put something in front of it —
  the user's own instance sits behind oauth2-proxy for exactly this
  reason. A target behind such a gateway answers with the gateway's own
  login page instead of Jaeger's HTML, which this probe (like every
  probe in this tree) cannot complete — the same shape of gap D22 found
  for Redmine's form login, just imposed by the deployment rather than
  the product; it surfaces as this probe's ordinary "no JAEGER_VERSION
  found" `ErrNotSupported`, nothing gateway-specific needed
- GitHub Releases wired up as `DefaultResolver` for six probes that had
  none at all: `bitwarden` (`bitwarden/server`), `jellyfin`
  (`jellyfin/jellyfin`), `oauth2-proxy` (`oauth2-proxy/oauth2-proxy`),
  `owncast` (`owncast/owncast`), `portainer` (`portainer/portainer`),
  `vaultwarden` (`dani-garcia/vaultwarden`) — the mechanism itself
  already existed (`internal/resolver/github.go`, used by
  `postgres_exporter` since it was added) and just needed pointing at
  the right repos, each confirmed live via the GitHub API to actually
  exist and carry releases. "Latest version" only, same as
  `postgres_exporter` — no eol/support/lts, GitHub has no opinion on a
  project's lifecycle policy. Bitwarden and Vaultwarden keep separate
  repos deliberately: Vaultwarden is an independent Rust
  reimplementation, not a fork, with its own version numbering that
  must never resolve against `bitwarden/server`'s tags.
  `bitwardenFamilyProbe` gained a `resolver ResolverRef` field per
  instance to let the two diverge (previously both were hardcoded to
  none). Considered and passed on for now: `endoflife.ai`, a
  third-party aggregator that re-publishes endoflife.date plus its own
  additional coverage — checked live via its real (not just advertised)
  API against every product this project is missing from endoflife.date
  itself; it already covers `teamcity` and `bamboo`, but `teamcity`'s
  entry there carries `eol_date: null` (version tracking with no real
  lifecycle judgment), and it has nothing at all for `jellyfin`,
  `owncast`, `portainer`, `vaultwarden`, `oauth2-proxy`, `testrail`,
  `zou`, or `perforce-swarm` — no coverage advantage over GitHub
  Releases for any product actually blocked on this today
- `zou` and `kitsu` split into two distinct products (previously "zou"
  with "kitsu" as a mere spelling alias) so each can carry its own
  resolver: confirmed live that `cgwire/zou` publishes bare git tags
  only (`v1.0.70` latest), no GitHub Releases objects at all — this
  project's GitHub Releases resolver reads the Releases API, so it
  finds nothing there today, and `product: zou` stays resolver-less
  rather than borrow a different component's numbers. `cgwire/kitsu`
  (the Vue.js UI Zou serves — confirmed live, no version endpoint of
  its own) has real Releases (`v1.0.59` latest) and is what a
  deployment actually named "kitsu" in config strategically tracks
  anyway. `zouProbe` became `zouFamilyProbe{product, summary,
  resolver}`, the same shape as `bitwardenFamilyProbe`
- `pgadmin` probe — decodes the `?ver=NNNNN` cache-busting query string
  pgAdmin appends to every static asset on its own login page (anonymous
  by design — it has to render before any session exists). Confirmed
  against a real dpage/pgadmin4 container, both the live page and its
  own source (`version.py`): `NNNNN` is `APP_VERSION_INT`, documented
  there as `[X]XYYZZ` (release/revision/suffix) — `91700` decodes to
  release 9, revision 17, suffix 00 (GA), matching the real version
  exactly. No `DefaultResolver`: endoflife.date has no pgadmin calendar,
  and pgadmin-org/pgadmin4's own GitHub tags use the shape `REL-9_17` —
  internal/version's numeric-spine extraction would read that as bare
  `9`, losing the revision, so wiring the GitHub Releases resolver here
  today would compare against a silently wrong reference rather than no
  reference at all

- SSH-based OS-identification probes: a new `sshRunCommand` transport
  (`internal/probe/sshexec.go`) opens one SSH connection, runs one command,
  and returns its stdout — sized to what these probes need, not a
  general-purpose remote-exec client (D10). This needed
  `golang.org/x/crypto/ssh`, the project's first non-stdlib,
  non-cobra/yaml dependency (asked first, per docs/CLAUDE.md's "do not add
  dependencies without asking" — approved: it's the Go team's own
  extended-stdlib package and the only realistic way to speak SSH auth from
  Go). `Credentials` gained `PrivateKeyFile`/`Passphrase` and a new
  `AuthSSHKey` kind alongside the existing password auth; `PrivateKeyFile`
  is read the same plain-filesystem-path way `TLSSettings.CAFile` already
  is, no relative-path resolution magic. Host key verification reuses
  `Target.TLS`'s existing `pin_sha256`/`insecure` vocabulary (D13) instead
  of inventing a parallel SSH-specific config dialect — `pin_sha256` here
  hashes the SSH host key's wire encoding instead of a DER certificate, but
  it's the same "pin a fingerprint or say insecure and get warned" shape.
  Verified live end-to-end against a real `debian:bookworm-slim` container
  running actual `sshd` (both password and ed25519 private-key auth), which
  is also where the auth-vs-network error split came from:
  `golang.org/x/crypto/ssh` has no typed sentinel for "credentials
  rejected", but a real server's rejection message was confirmed to always
  contain `"unable to authenticate"`, which is what `sshHandshakeErr`
  matches on rather than guessing. Unit tests run the client against a real
  in-process `ssh.ServerConfig` server (same library, real handshake/auth/
  exec, not a hand-rolled protocol stub) rather than a live container, the
  same tradeoff `mongoServer`'s raw TCP listener already makes for the
  mongodb probe.
- `osReleaseFamilyProbe` (`internal/probe/osrelease.go`): reads
  `/etc/os-release` over SSH — the systemd-standardized identity file — and
  checks its `ID` field (D9). Registered for twelve distros, each verified
  against a real container's actual `/etc/os-release` (captured as this
  probe's testdata, one file per distro): `debian`, `ubuntu`, `fedora`,
  `rhel` (via Red Hat's own free `ubi9` image — real RHEL, not a rebuild),
  `rocky-linux`, `almalinux`, `oracle-linux` (`ID=ol`), `amazon-linux`
  (`ID=amzn`), `alpine-linux`, `opensuse` (matched by an `"opensuse"`
  prefix so it also covers Tumbleweed's `ID=opensuse-tumbleweed`, though
  only Leap has a real fixture here), and `slackware` (`vbatts/slackware:
  14.2` — turned out to ship `/etc/os-release` despite older docs saying
  Slackware doesn't). `centos-stream` needed a second field: it shares
  `ID=centos` with legacy, EOL CentOS Linux, and is told apart by
  `NAME="CentOS Stream"` instead. All twelve already have real
  endoflife.date calendars (confirmed live via the API), wired as
  `DefaultResolver` directly — no `github` fallback needed anywhere in
  this batch, unlike most of this project's earlier probes.
- `freebsd` added to the `osReleaseFamilyProbe` family at a different
  path: FreeBSD generates `/var/run/os-release` itself, dynamically at
  boot (`/etc/rc.d/os-release`), in the same `KEY=VALUE` shape Linux
  distros ship statically. No Docker image exists for FreeBSD, so this was
  verified live by booting FreeBSD's own official cloud `qcow2` (from
  `download.freebsd.org`'s `VM-IMAGES` program, the same kind of "real
  vendor-published VM image" precedent RouterOS's CHR download set)
  under QEMU with a `cloud-localds` NoCloud seed for SSH-key auth —
  confirmed `ID=freebsd`, `VERSION_ID="15.1"` really is what a live
  instance reports, not documentation. `osReleaseFamilyProbe` gained a
  `path` field for exactly this case.
- `macos` probe — its own file (`internal/probe/macos.go`), not part of
  `osReleaseFamilyProbe`: identifies macOS via `sw_vers` over SSH rather
  than an os-release file, deliberately not `uname -a`, which folds the
  machine's own hostname into its output for no reason this probe needs.
  Verified live against a real Mac (macOS 15.4, BuildVersion 24E248) —
  this one was blocked in the same DECISIONS.md D23 write-up below on
  needing a real Apple device (Apple's EULA rules out virtualizing macOS
  on anything else), and unblocked the same day once one was reachable
  over SSH.
- `openbsd`, `netbsd` probes (`internal/probe/uname.go`,
  `unameFamilyProbe`) and `oracle-solaris` (`internal/probe/solaris.go`) —
  all three were listed as blocked (no obtainable pre-installed image) and
  unblocked the same day via [vmactions](https://vmactions.org): GitHub
  Actions that boot real, pre-built QEMU VM images for CI use. A forked
  `vmactions/shell-openbsd` with a small custom `workflow_dispatch` job
  got each identity string back in 1-2 minutes. `openbsd`/`netbsd` use
  `uname -sr` (neither ships an os-release-equivalent file); `oracle-solaris`
  reads `/etc/release` instead, since `uname -sr` there only ever reports
  the SunOS kernel version, decoupled from the actual Solaris release —
  see DECISIONS.md **D23**'s "Revisited" note for the full detail,
  including why this doesn't also unblock `nixos` (no vmactions
  equivalent exists for it).
- `opnsense` probe (`internal/probe/opnsense.go`) — a new request added
  mid-batch, unblocked the same way as the three above: vmactions publishes
  `opnsense-vm` too. OPNsense sits on a FreeBSD base with no
  `/etc/os-release` and its version split across several files under
  `/usr/local/opnsense/version/`, so this runs `opnsense-version` instead
  — OPNsense's own wrapper, confirmed live to print "OPNsense 26.7
  (amd64)" in one command.
- Eighteen SSH/OS-identification products made it in total across the
  original request; eight more names did not — `truenas` unblocked
  separately, later, once the user had a real box to read `/etc/version`
  from (see below) — each for a specific, confirmed-live reason
  (licensing, no obtainable image, or the target genuinely not fitting
  the use case) rather than a blanket "too hard" — see DECISIONS.md
  **D23** for the full accounting: `nixos`, `fortios`, `cisco-ios-xe`,
  `steamos`, `tails`, `linuxmint`, `eurolinux`, `postmarketos`.
- Three more SSH/OS-identification probes, added after the original
  request as a deliberate "what's actually popular that we skipped"
  follow-up rather than more items off the same list:
  - `astra-linux` (`internal/probe/astralinux.go`) — Debian-based (its own
    `/etc/os-release` carries `ID_LIKE=debian`), but not part of
    `osReleaseFamilyProbe`: confirmed live (`epicmorg/astralinux:1.7-main`/
    `:1.8-main`, the user's own build) that `VERSION_ID` there reads
    `"1.8_x86-64"` — an architecture suffix baked into the version string,
    not a clean one. `/etc/astra_version` has none of that: a plain
    `"1.8.6"`/`"1.7.9"`, the real point release. No `DefaultResolver`:
    endoflife.date has no Astra Linux calendar (confirmed 404 under
    `astra`/`astralinux`/`astra-linux`).
  - `redos` — joined `osReleaseFamilyProbe` directly, no special-casing
    needed: confirmed live (`alrdockerhub/redos:7.3.1`, a community image
    whose `os-release` content — `HOME_URL`/`BUG_REPORT_URL` pointing at
    `red-soft.ru` — matches the real vendor, not just the image's name)
    `ID="redos"`, `VERSION_ID="7.3.1"`. No `DefaultResolver` either
    (confirmed 404 under `redos`/`red-os`).
  - `openeuler` — also joined `osReleaseFamilyProbe` directly: confirmed
    live via `vmactions/openeuler-vm` (24.03-LTS-SP4, the action's default
    release) `ID="openEuler"` — capital E, a real quirk of the vendor's
    own file, not a typo — `VERSION_ID="24.03"`. No `DefaultResolver`
    (confirmed 404 under `openeuler`).
  - Considered and passed on in the same pass: `nixos/nix` on Docker Hub
    re-examined at the user's suggestion — confirmed live it reports the
    *Nix package manager's* own version (`nix (Nix) 2.35.2`), an entirely
    different versioning scheme from NixOS the distribution, and still has
    no `/etc/os-release` at all (`uname -a` shows a bare Debian host
    kernel). Doesn't change D23's `nixos` deferral.
- `gentoo` probe — a follow-up "what's actually popular" pick, not part of
  the original request. Joined `osReleaseFamilyProbe` directly: confirmed
  live via the official `gentoo/stage3` image (published under
  gentoo.org's own Docker Hub org) `ID=gentoo`, `VERSION_ID=2.18` — the
  latter is Gentoo Base System's own release number (also visible at
  `/etc/gentoo-release`: "Gentoo Base System release 2.18"), not a distro
  version in the usual sense, since Gentoo is rolling-release. No
  `DefaultResolver`: endoflife.date has no `gentoo` calendar (confirmed
  404), which fits — a rolling release has no discrete EOL cycles to
  track in the first place.
- `kali-linux` probe — another follow-up pick. Joined
  `osReleaseFamilyProbe` directly: confirmed live via the official
  `kalilinux/kali-rolling` image `ID=kali`, `VERSION_ID="2026.3"` — a
  dated rolling-release snapshot, same shape as Gentoo's non-version
  `VERSION_ID` above. No `DefaultResolver`: no endoflife.date calendar
  either (confirmed 404 under `kali`/`kali-linux`), for the same
  rolling-release reason.
- `photon` probe — genuinely missed from the original SSH-probe request
  list (it was in the user's very first message, never made it into the
  task list this got built from). Joined `osReleaseFamilyProbe` directly:
  confirmed live via the official top-level `photon:5.0` image (Docker's
  Official Images program — not `vmware/photon`'s own Docker Hub repo,
  which is stale and stops at `2.0`) `ID=photon`, `VERSION_ID=5.0`.
  `DefaultResolver: endoflife:photon` (note: the endoflife.date slug is
  `photon`, not `photon-os` — confirmed live, the latter 404s) — cycle
  `"5.0"` matches exactly.
- `nixos`, `steamos`, `eurolinux`, `linuxmint`, `postmarketos` all
  unblocked the same day, via a different route than any other
  registration in this family: the user downloaded each product's own
  official installer ISO, extracted its rootfs, and pasted the real
  `/etc/os-release`. All five joined `osReleaseFamilyProbe` directly
  (`ID=nixos`/`steamos`/`eurolinux`/`linuxmint`/`postmarketos`
  respectively) — see DECISIONS.md D23's "Revisited: five more products
  unblocked via real ISO rootfs captures" for the exact fields and, for
  `steamos`, why the original "wrong use case" reasoning no longer
  applies now that a legitimate target exists (the user corrected this
  directly, the same way `macos`'s "no Apple hardware" blocker resolved
  once a real Mac was reachable).
- `centos` probe (plain, legacy CentOS Linux — as opposed to
  `centos-stream`) added on request: real fleets still run EOL CentOS
  5/6/7 regardless of upstream's own lifecycle, which is exactly the
  situation this project exists to surface. Not part of
  `osReleaseFamilyProbe`: confirmed live that CentOS 5 and 6 predate the
  os-release convention entirely, while `/etc/redhat-release` covers the
  whole RHEL family further back — `internal/probe/centos.go` reads that
  instead, with a pattern that deliberately excludes CentOS Stream's own
  `/etc/redhat-release` text ("CentOS Stream release 9") so a Stream
  instance is never misidentified as this product.
- `proxmox` probe unblocked the same day it was written up as deferred:
  the user provided a real, disposable test VM (Proxmox VE 9.2.2) with
  an API token. Confirmed live: `GET /api2/json/version` needs auth (401
  without it), and the API token shape is exactly documented —
  `Authorization: PVEAPIToken=user@realm!tokenid=secret`, which needs no
  new `AuthKind` since it's a plain `Authorization` header value and
  `AuthTokenHeader` already defaults to that header. The username/password
  ticket flow (session cookie + CSRF token) is not supported — same
  heavier shape D22 already rejected for Redmine, and Proxmox's own docs
  recommend the token for unattended automation anyway.
- `truenas` probe (`internal/probe/truenas.go`) went through two versions
  the same day. First SSH-based (`/etc/version` → `"25.10.7"`, not part
  of `osReleaseFamilyProbe` since TrueNAS's own `/etc/os-release` reports
  the underlying Debian 12 base instead — the same D9 gap `astra-linux`'s
  messy `VERSION_ID` had). Then the user put a real API key on the same
  test box, and `GET /api/v2.0/system/info` was confirmed live: 401
  without auth, 200 with `Authorization: Bearer <api-key>` — no new
  `AuthKind` needed, `AuthBearer` already does exactly that. The HTTP
  version replaced the SSH one outright: this project has no
  per-product dual-transport fallback (D2 — one product, one probe), so
  once the better-fitting shape was verified there was no reason to keep
  both.
- `synology-dsm` probe (`internal/probe/synologydsm.go`) — a new request,
  the user's own real NAS (home and work devices both). This is the one
  HTTP probe in this tree needing a real login step: confirmed live that
  `SYNO.DSM.Info` always answers `{"error":{"code":119}}` ("no session")
  without both a session id (`_sid`, from `SYNO.API.Auth`'s `login`
  method) and, when the target has CSRF protection enabled (both the
  user's own devices did), a `SynoToken` too — there's no static API key
  option (checked: DSM has none). Accepted despite D22's rejection of
  exactly this shape for Redmine because it's genuinely lighter: a plain
  JSON API taking `account`/`passwd` as normal query parameters and
  handing back the session id as a normal JSON field, not an HTML page to
  scrape a CSRF token out of, and no cookie jar needed either (`_sid`
  travels as a query parameter on every call). Reads `version_string`
  ("DSM 7.3.2-86009 Update 4") rather than the bare `version` field
  (`"86009"`, missing the DSM release number). No `DefaultResolver`:
  endoflife.date has no calendar for it (confirmed 404 under
  `synology-dsm`/`synology`/`dsm`). A best-effort logout follows the
  version read so repeated collection runs don't accumulate open
  sessions on the NAS.
- Found while debugging a real production run: resolver errors
  (`kitsu`, `vaultwarden`) showed only `resolver_error` in the table
  with the real cause invisible; `cmd/enodia/pipeline.go`'s `assess` now
  warns with the actual error on stderr instead. `resolver.New` also
  never had a way to pass a GitHub token, so every GitHub lookup was
  capped at 60/hour unauthenticated, per source IP — it now takes a
  `githubToken` and the CLI passes `GITHUB_TOKEN` from the environment.
  `pgadmin` got a real `DefaultResolver`: `pgadmin-org/pgadmin4` has no
  GitHub Releases at all (confirmed: empty array), only tags shaped
  `REL-9_17` — a new `resolver.githubTagsSource` (`Type: "github-tags"`)
  converts that to `9.17` and picks the highest-parsing tag from the
  page rather than trusting list order, since the tags endpoint
  documents no ordering guarantee. See `docs/DECISIONS.md` D24.
- `sonarqube` was resolving against the wrong lifecycle calendar for a
  real production instance ("SonarQube Server") despite collecting its
  version fine: SonarSource split "SonarQube" into "SonarQube Server"
  (calendar-versioned `2025.x`/`2026.x`) and "SonarQube Community
  Build" (`24.x`/`25.x`/`26.x`, two-digit year) at the end of 2024,
  confirmed as two distinct `endoflife.date` pages with genuinely
  different cycle data. `probe.Observation` gained a `Resolver
  ResolverRef` field a probe can set to override its product's static
  `Meta().DefaultResolver` for one observation — `sonarqubeProbe` now
  picks `sonarqube-server` vs `sonarqube-community` from the version
  string's leading year alone, no operator-declared variant needed. See
  `docs/DECISIONS.md` D25.
- `debian` was reporting bare `13`, not `13.6` — a real production host's
  point release. Debian's own `/etc/os-release` `VERSION_ID` never
  carries one (confirmed live, even on a fully patched install); the
  point release lives only in `/etc/debian_version`, which a real Ubuntu
  24.04 image was also confirmed live to ship (inherited, meaningless
  content: `"trixie/sid"`) — so `debian` moved off the shared
  `osReleaseFamilyProbe` into its own `debianProbe`, reading both files
  in one SSH round trip and only trusting `debian_version` after
  checking `ID=debian` and that its content is a plain dotted number.
  See `docs/DECISIONS.md` D26.
- `ubuntu` had the same gap: `VERSION_ID` never changes after a release
  ships (confirmed live, 14.04 through 24.10), so a fully patched 22.04
  host reported bare `22.04`, not `22.04.5`. `ubuntu` moved off
  `osReleaseFamilyProbe` into its own `ubuntuProbe`, preferring the
  point release from os-release's own `VERSION` field when it's
  strictly more precise. Every other `osReleaseFamilyProbe` product was
  audited the same way — none of the rest have this gap. See
  `docs/DECISIONS.md` D27.
- `p4d` (Perforce Helix Core Server) and `p4p` (Perforce Proxy) —
  reached over Perforce's own undocumented RPC protocol, fully
  reverse-engineered live (`tcpdump` plus the real `p4` binary against
  a real production proxy) and confirmed working end-to-end with a
  hand-built client... except real direct p4d servers silently drop
  that exact same, byte-verified-correct handshake, for a reason not
  visible from the client side (TLS and rate-limiting both ruled out
  live). Both probes shell out to the operator's own `p4` binary
  instead (`p4 -Ztag -p <address> info`) — the first probe in this
  tree to run an external process rather than speak a wire protocol
  directly, via a new `options.binary` config field (`Target.Options`,
  previously unused). No `DefaultResolver` for either: Perforce is
  proprietary, no public lifecycle calendar exists. See
  `docs/DECISIONS.md` D28.
- `p4d`/`p4p`: `runP4Info` now clamps to `t.Timeout` (falling back to
  `defaultTCPReadTimeout`) before running the `p4` subprocess — it
  didn't before, so a process stuck dialing an unresponsive target hung
  the whole collection run. Reported from a real production hang.
- The CDN-mode HTML report's dismissible warning alert now remembers
  being dismissed: closing it sets a per-viewer `localStorage` flag
  (keyed by the alert's own `data-dismiss-key`, "cdn-warning" today),
  and a matching alert in any later-generated report checks that flag
  on load and skips re-showing itself — the same per-viewer-memory
  mechanism the theme picker already uses (D19), just for a second kind
  of state. Verified end to end in a real JS engine (Node), not just a
  Go string-match test: dismiss → flag set → simulated fresh page load
  → alert removed on load with no click needed; a viewer who never
  dismissed anything still sees it. The key is generic
  (`data-dismiss-key` on any `.alert`) so a future second dismissible
  alert doesn't need its own copy of this script.
- Third-party package manager submissions, outside this repo — noted
  here since neither is enodia's own release pipeline and neither is
  live yet, so there's nowhere else this status would otherwise live:
  - **Chocolatey**: `/opt/git/chocolatey/chocolatey/enodia` (the
    user's own local checkout) has `enodia.nuspec`/`CHANGELOG.md`/
    `tools/*.ps1` built for `1.0.0`, `1.1.0`, `1.1.1`, `1.2.0` and
    `1.2.1`, one folder per version. `1.0.0` is submitted and awaiting
    moderator review; newer versions can't be pushed to the Chocolatey
    community feed until that review clears.
  - **winget**: `/opt/git/winget-pkgs` is the user's fork of
    `microsoft/winget-pkgs` (`origin`), with `microsoft/winget-pkgs`
    itself as `upstream`. Six PRs open against upstream, one branch
    each (`EpicMorg.<Package>-<version>` naming), all pushed from a
    fork `master` kept in sync with upstream first:
    - `EpicMorg.Enodia` — [1.0.0](https://github.com/microsoft/winget-pkgs/pull/432884),
      [1.1.0](https://github.com/microsoft/winget-pkgs/pull/432892),
      [1.1.1](https://github.com/microsoft/winget-pkgs/pull/432893),
      [1.2.0](https://github.com/microsoft/winget-pkgs/pull/432894),
      [1.2.1](https://github.com/microsoft/winget-pkgs/pull/432895)
      — the `1.0.0` manifest was originally copy-pasted from a
      MikroTik WinBox manifest the user used to maintain on winget-pkgs
      (`Mikrotik.Winbox`) and needed a full rewrite: wrong
      `PackageIdentifier`, MikroTik's own publisher/license/
      description text untouched in all 5 locales
      (en-US/ru-RU/uk-UA/be-BY/sr-RS), `RelativeFilePath: Enodia.exe`
      capitalized wrong (the real binary inside the release zip is
      lowercase `enodia.exe`, confirmed by downloading and inspecting
      it directly), and a missing `arm64` installer entry. Every
      `InstallerSha256` was cross-checked against that version's own
      real `checksums.txt` from the GitHub release, not trusted as-is.
    - `EpicMorg.AtlassianDownloader` —
      [2.0.0.9](https://github.com/microsoft/winget-pkgs/pull/432897)
      — a brand new manifest (no prior winget presence), for
      [EpicMorg/atlassian-downloader](https://github.com/EpicMorg/atlassian-downloader),
      a separate C#/.NET console app (MIT license) also already on
      Chocolatey. That repo has 20 releases going back to 2021 with
      three different Windows asset-naming conventions over time
      (`win7-x64`/`win81-arm` under net5.0/net6.0 → `win-x64`/
      `win-arm64` under net8.0+/dotnet10.0) — deliberately only the
      latest release got a manifest; backfilling the other 19 is a
      separate, explicitly-deferred decision, not an oversight.
    - Every manifest's `winget validate`/`winget install` checklist
      box only gets checked in a PR after the user confirms they
      actually ran it on their own Windows machine — Claude has no
      Windows environment to run either tool itself. See the
      `feedback_winget_pr_checklist` memory note for the exact rule.
- `fortios` — unblocked once the user got real test credentials to a
  live FortiGate 601E appliance, closing D23's "no freely obtainable
  test image" gap directly. Confirmed live exactly what D23 predicted:
  `GET /api/v2/monitor/system/status` with a plain `Authorization:
  Bearer <token>` (a REST API Admin's own API key), no session/CSRF —
  `AuthBearer` already covers it, no new `AuthKind`. `DefaultResolver`
  is `endoflife:fortios` (confirmed live to exist); that page has no
  `latest` field on any cycle at all, so `check --view drift` correctly
  shows `LATEST: -`/`PATCH: unknown` rather than inventing a
  comparison. See `docs/DECISIONS.md` D29.
- CVE correlation, via an operator-supplied БДУ ФСТЭК export — reopens
  the "Later" bullet below, but through `bdu.fstec.ru`
  (`vulxml.zip`, FSTEC's full export) rather than OSV.dev, which stays
  rejected for the reasons D18 already gives. The operator places the
  export file themselves and points `cve.bdu.path` at it in
  `enodia.yaml`; enodia never polls FSTEC on its own. New
  `internal/cve` package: a streaming XML parser (615MB real export,
  ~19s/~83MB peak RSS), a version-range parser pinned against two real
  CVEs (CVE-2023-22515, CVE-2021-44228) for BDU's "до X"/"до X
  включительно" semantics, and a disk cache keyed by the source file's
  own mtime+size (no TTL — the operator alone controls when it
  changes). `check`'s compact view gained a CVES column (a bare count;
  severity is not yet wired into `OverallSeverity`). Product mapping
  starts small (confluence/jira/keycloak/postgresql) and grows
  incrementally like `probe/registry.go` does. See `docs/DECISIONS.md`
  D30 for the full design and its accepted limitations.
- CVE correlation, second source: NIST NVD, via its yearly downloadable
  JSON exports (`cve.nvd.path`, a file or a directory of them — not the
  live API). Combined with BDU by `cve.MergeIndex`, either/both/neither
  configurable independently. NVD's own CPE-match version ranges
  (`versionStart`/`EndIncluding`/`Excluding`) carry both bounds per
  branch, so they don't share BDU's overlapping-sibling-branch
  limitation for the same CVEs. `bduRange` was generalized into a
  source-neutral `versionRange` to fit NVD's numeric bound fields
  without a second matching engine; the on-disk cache was generalized
  from one file's mtime+size to a set of file signatures, so a
  directory of yearly archives invalidates correctly when a file is
  added or removed, not just changed. Verified live against two full
  real yearly exports (2023+2024, ~40,000 CVEs, ~40MB compressed): ~7s
  parse, ~26MB peak RSS. See `docs/DECISIONS.md` D31.
- CVE detail modal in `check`/`export --format html`'s compact view —
  the CVES column's info icon opens a per-row popup listing each
  finding, linked to its CVE's `nvd.nist.gov` page and, for a
  `bdu`-sourced finding, its own real `bdu.fstec.ru/vul/<id>` page too
  (confirmed live once curl was told to trust FSTEC's own TLS cert with
  `-k` — the site was never actually unreachable, just presenting a CA
  a default trust store rejects). Pure CSS (`:target` pseudo-class), no
  JavaScript in either Assets mode — an early `<dialog>`+JS version was
  reverted specifically to keep `TestHTMLIsSelfContained`'s
  zero-`<script>` guarantee for the default inline report (D19) intact.
  See `docs/DECISIONS.md` D32.
- CVE mapping extended from 4 products to 53 — every probe with usable
  data in NVD or BDU, each vendor/product pair verified verbatim
  against the full real exports before being added. BDU now matches on
  (vendor, name); `ssh` splits into OpenSSH vs Dropbear by banner;
  GitLab CE vs EE findings are filtered by the probe's own edition
  signal; NVD "no version constraint" entries are dropped (they were
  mostly decades-old CVEs); the cache now also invalidates when
  enodia's own product tables change. Distros, BSDs, Solaris,
  ESXi/vCenter and Synology DSM are deliberately left out, each for a
  stated reason. See `docs/DECISIONS.md` D33.
- CVE block now read from whichever config the run uses (`--config`,
  `$ENODIA_CONFIG` or the default search paths), not only an explicit
  `--config` — previously every auto-located setup silently showed no
  CVEs. Edition-aware matching extended from GitLab to Vault, Nextcloud
  and MongoDB, each probe now reporting its server's own edition in
  `Extra["enterprise"]`; BDU's separately listed Enterprise/Community
  products carry their edition too. See `docs/DECISIONS.md` D34.
- CVE modal shows one line per CVE (BDU and NVD merged, NVD's per-CPE
  duplicates collapsed), BDU's Russian text when available, a short
  `CRITICAL · CVSS 3.1 9.8` rating parsed from both sources, most
  severe first; the CVES count now counts CVEs. See `docs/DECISIONS.md`
  D35.
- `mariadb` probe — `mysql` has always correctly rejected a MariaDB
  handshake ("this server is MariaDB …, not MySQL"), so MariaDB servers
  had no probe of their own at all. Same `Protocol::HandshakeV10` the
  two share (the packet-framing logic is now a shared
  `readMySQLProtocolVersion`, confirmed live again against a fresh
  `mariadb:10.11` container), own product id, own endoflife.date
  calendar (`mariadb`, confirmed live). CVE mapping deliberately not
  done yet — that's the later, dedicated CVE pass, not an oversight.
  See `docs/DECISIONS.md` D36.
- `mysql`/`mariadb` no longer get their own host blocked (ERR 1129). The
  probe used to read the greeting and hang up, which the server counts as
  an aborted pre-auth connection; `max_connect_errors` of those blocks the
  host until `FLUSH HOSTS`. The probe now answers the greeting with a
  throwaway login (a HandshakeResponse41 for a fixed made-up user
  `enodia`, empty password) and reads the Access-denied reply, so the
  connection is a rejected authentication instead — which does not count
  towards the block. MySQL 8's caching_sha2_password sends an
  AuthSwitchRequest first; an empty response reaches the same rejection.
  The version still comes from the greeting; no credential is used.
  Confirmed live against MySQL 8.0 and MariaDB 10.11/11.4: the probe reads
  the version and `Aborted_connects_preauth` does not move, where a
  read-and-close raised it. Real authenticated login was not needed for
  this and is not implemented.
- `postgresql` probe asks for the `postgres` database by default, not one
  named after the login user. The server defaults an omitted database to
  the username, so a login-only role (the least privilege that still
  reveals the version) failed with `database "<user>" does not exist`
  unless an admin created an empty database per server. `postgres` exists
  everywhere and grants CONNECT to PUBLIC; `options: {database: ...}`
  overrides it for a server that doesn't. Confirmed live: a login-only
  role now returns the version with no database of its own.
- `pfsense` probe (Community Edition) — confirmed live against three
  real dev hosts: SSH in, read `/etc/version` and `/etc/platform` in
  one round trip. Netgate's commercial pfSense Plus is a different
  product with its own calendar-based version scheme; rejected by
  platform string on documentation alone (no Plus instance to confirm
  live against). No `DefaultResolver`: no endoflife.date page under any
  slug tried. See `docs/DECISIONS.md` D37.
- Bug fix: a real, patched vCenter/ESXi 8.0 host (`8.0.3`) showed
  `ahead` instead of `current` against the calendar's own `8.0 U3k` /
  `8.0 Update 3k` latest — `version.Clean` folds VMware's "Update N"
  shorthand into the numeric spine now (`8.0 U3k` → `8.0.3`); the
  trailing patch letter is dropped, not folded in, since a live host's
  own version string has nothing to compare it against either way. Two
  older, already-EOL cycles use different, unhandled VMware shorthands
  and are deliberately left alone. See `docs/DECISIONS.md` D38.
- Bug fix: GitHub-release resolvers showed the raw tag verbatim in the
  report's LATEST/CYCLE columns (`v2026.9.1`, `v1.0.68`), inconsistent
  with every `endoflife`-resolved product's already-clean cycle names.
  `Evaluate` now applies `version.Clean` before storing
  `MatchedCycle`/`LatestInCycle`, the same cleaning `evaluatePatch`
  already did internally just for comparison. See `docs/DECISIONS.md`
  D39.
- `supermicro-bmc`, `dell-idrac`, `hp-ilo4` — the first hardware BMC
  probes, all confirmed live against four real controllers across three
  vendors (two Supermicro generations, one Dell 12G iDRAC, one HP iLO
  4), all HTTPS + Basic auth over Redfish (or, for iLO 4, a close
  pre-Redfish HP precursor API). No `DefaultResolver` for any of the
  three: BMC firmware has no public lifecycle calendar. A Dell CMC
  (chassis-level, not per-server) was also found live but deliberately
  not built — no Redfish endpoint at all, would need RACADM or HTML
  scraping. iLO 5 (fully Redfish-compliant, unlike iLO 4) also not
  built: no controller available to confirm its real shape live. See
  `docs/DECISIONS.md` D40.
- Bug fix: `config validate` did not check that `cve.bdu.path` /
  `cve.nvd.path` exist, so a typo only surfaced at `check`/`serve`
  time. It now fails with the offending key named. See
  `docs/DECISIONS.md` D41.
- Package-level CVE correlation for Debian (revisits D33). The `debian`
  probe now also reads the installed source packages (`dpkg-query`) and
  the running kernel (`uname -v`) in its one SSH round trip. They are
  matched against the Debian Security Tracker's JSON export
  (`cve.debian.path`, operator-downloaded), and only CVEs Debian has
  already fixed in a newer version than the installed one are reported,
  one finding per source package. Confirmed on a live trixie host: 1327
  CVEs (1314 kernel, pending reboot or upgrade to 6.12.111-1; 13 openssl),
  matching a separate python3-apt check exactly. See `docs/DECISIONS.md`
  D42.
- Package-level CVE correlation for Ubuntu, Linux Mint, RHEL, Rocky,
  AlmaLinux and Oracle Linux from the vendors' own OVAL files
  (`cve.oval.path`). The `ubuntu` probe and the four RHEL-family
  registrations read installed packages (with AppStream module streams on
  rpm) and the running kernel in their one SSH round trip. Validated
  against `oscap oval eval` (Ubuntu 56/56 advisories, RHEL 128/128, Alma
  197/197, Oracle 22/22) and `dnf updateinfo`. Rocky's own OVAL proved
  unusable (13 of 130 advisories), so Rocky hosts are matched against
  RHEL's. Also: Debian's `linux` is now matched only against a running
  Debian kernel (Proxmox VE runs its own). See `docs/DECISIONS.md` D43.
- Package-level CVE correlation for Alpine from secdb (`cve.alpine.path`),
  keyed by origin package, with apk-tools' own version comparison
  (checked against `apk version -t` on ~5300 pairs). On alpine:3.20.0 it
  gives the same 4 packages and 34 CVEs as a reference run of
  `apk version -t` over secdb. See `docs/DECISIONS.md` D44.
- `freeradius` — SSH probe running the server's own `-v`, with
  `options.container` for a FreeRADIUS in Docker/Podman (confirmed live:
  3.2.10 in Docker). Lifecycle from a new `github-tag-branches` resolver
  (one cycle per major.minor from GitHub tags, since 3.0.x and 3.2.x ship
  side by side); CVEs from NVD and BDU. See `docs/DECISIONS.md` D45.
- Package-level CVE correlation for Astra Linux SE 1.7/1.8 and RED OS
  7.3/8.0 from the vendors' own OVAL (`cve.oval.path`): their packages
  are rebuilds with their own versions, so Debian's/Red Hat's data can't
  be applied. Validated against `oscap oval eval` (Astra 1.7 205/205 CVEs,
  1.8 48/48, RED OS 7.3 53/53, 8.0 60/60). See `docs/DECISIONS.md` D46.

- `memcached`, `rabbitmq`, `cassandra` probes — memcached's text
  `version` command; RabbitMQ's management API `/api/overview` (Basic);
  Cassandra over the CQL native protocol v4 with optional SASL PLAIN.
  Each verified live (memcached 1.6.45; RabbitMQ 4.3.6 and 3.8.34;
  Cassandra 3.11.19, and 5.0.9 with PasswordAuthenticator). See
  `docs/DECISIONS.md` D51.

- `weblate` probe — the anonymous "Powered by Weblate" footer on
  `/about/`, verified live (2026.10); GitHub resolver, whose release tags
  ("weblate-2026.10") now lose their repo-name prefix. See
  `docs/DECISIONS.md` D52.

- `onlyoffice` and `euro-office` probes — one probe for ONLYOFFICE Docs
  and its Euro-Office fork: version from the anonymous `/index.html`,
  brand from `/welcome/`, each on its own GitHub release line. Verified
  live (ONLYOFFICE 9.4.0, Euro-Office 9.3.1 from Nextcloud AIO). See
  `docs/DECISIONS.md` D53.

- `zookeeper` and `ghost` probes — ZooKeeper's `srvr` four-letter word
  (the one allowed by default), Ghost's anonymous Admin API
  `/ghost/api/admin/site/` (major.minor). Verified live (ZooKeeper 3.9.6,
  Ghost 6.69). See `docs/DECISIONS.md` D54.

- `sentry` probe — self-hosted Sentry's anonymous login page
  (`window.__initialData.version`), resolver getsentry/self-hosted.
  Verified live on a production 26.2.1. See `docs/DECISIONS.md` D55.

- `minio` probe — `minio --version` over SSH (MinIO's network surfaces
  give no version without an admin key or bearer token), optionally in a
  container; `RELEASE.<timestamp>` names fold into comparable versions.
  Verified live on an in-house build. See `docs/DECISIONS.md` D56.

- `wapt` probe — the WAPT server's anonymous `/ping` (version, build from
  git_hash, edition). No lifecycle source. Verified live (1.8.2.7334). See
  `docs/DECISIONS.md` D57.

- `uptime-kuma` probe — logs in over socket.io (Engine.IO long-polling)
  and reads the version from the post-login `info` event; nothing
  anonymous carries it. Verified live on 1.23.17 and 2.5.5. See
  `docs/DECISIONS.md` D58.

- `posthog` probe — self-hosted PostHog has no numbered releases; the
  login page's `POSTHOG_APP_CONTEXT.commit_sha` is its version. Inventory
  only. See `docs/DECISIONS.md` D59.

- `netbox` and `greenbone` probes — NetBox's anonymous login page
  (`data-netbox-version`), and gsad's `<envelope><version>` on `/gmp`, in
  its 401 too (aliases `openvas`, `gsad`). Verified live (NetBox 4.3.3,
  gsad 24.12.0). See `docs/DECISIONS.md` D60.

- `doxygen` and `qbittorrent` probes — the generator mark Doxygen puts
  on every page it writes, and qBittorrent's Web UI API after a form
  login. The `github` resolver now reads "Release_1_18_0" and
  "release-5.2.4" tags as versions. See `docs/DECISIONS.md` D61.

- `home-assistant` and `openhab` probes — Home Assistant's `/api/config`
  with a long-lived token (nothing anonymous has the version), openHAB's
  anonymous REST root. The `github` resolver skips tags named as
  pre-releases (openHAB's "5.3.0.M2"). See `docs/DECISIONS.md` D62.

- `kafka` probe — the broker's own `kafka_<scala>-<version>.jar` over
  SSH (optionally in a container), `kafka-topics --version` as fallback;
  Confluent builds reported on their own line. Unblocks what D21 left
  waiting on JMX. See `docs/DECISIONS.md` D63.

- `netdata`, `libretranslate`, `torrserver` probes — each from an
  anonymous endpoint: Netdata's `/api/v1/info`, LibreTranslate's OpenAPI
  `/spec`, TorrServer's `/echo`. Verified live. See `docs/DECISIONS.md`
  D64.

- `phpipam` and `domainmod` probes — phpIPAM's login page (footer and
  `?v=` asset suffix), DomainMOD's CHANGELOG served from its web root.
  Verified live. See `docs/DECISIONS.md` D65.

- `code-server` probe — the login page's coder-options meta
  (`codeServerVersion`). Verified live (4.141.0). See
  `docs/DECISIONS.md` D66.

- `splunk` probe — splunkd's `/services/server/info` on the management
  port (8089) with a Splunk user or token. Verified live (10.6.0.5; a
  production 9.4.1 for the unauthenticated shape). See
  `docs/DECISIONS.md` D67.

- `enodia cve update` — downloads every configured `cve.*.path`, the
  releases on disk and those `--from` inventories need;
  If-Modified-Since, checked by the loaders before it replaces anything.
  TLS against the system roots plus `cve.update.ca_file`/`ca_dir`, or
  `cve.update.tls_skip_verify`. Verified live against all nine sources.
  The EpicMorg images for 2.0/2.1 dropped their baked-in databases for
  a shell script. See `docs/DECISIONS.md` D73.

## Next


Everything found running 2.0 against a real ~600-target fleet is done
(see above). Requests from a second, ~90-target fleet:

- CVEs for `mariadb` — the probe shipped (D36, D47) with no CVE mapping,
  so its CVES column is always `-`. NVD has CPE `mariadb:mariadb`, BDU
  lists MariaDB under its own vendor name; both go into
  `internal/cve/productmap.go` like `mysql`, checked against a real
  10.5/10.11/11.4 the way other mappings were. MariaDB's own "Security
  fixes by version" page (CVE → first fixed release per branch) is a
  candidate second source if NVD's ranges turn out too coarse
- CVEs for a database running from a Docker image — the distro's OVAL
  sees the host's packages, not what's inside a container, so such a
  server only gets the product-level (NVD/BDU) match above. Nothing more
  is planned until a container-aware source is worth it
- `nginx` behind a rewritten `Server` header (headers-more's
  `more_set_headers`) — the probe reports `not_supported`, which is right
  when the version is hidden on purpose. But with `server_tokens on`,
  nginx's own error pages still print `nginx/<version>` in the body, so
  a fallback that reads a 404 page's footer may find it. `stub_status`
  carries no version and doesn't help. Seen on a real host with
  `server_tokens off` + `more_set_headers`: the 404 body is a bare
  `<h1>404 Not Found</h1>`, nothing to read — `not_supported` stays right
  there. Still unchecked against `server_tokens on` with a rewritten header

Raised in the 2026-10-30 Habr discussion (article 1101784); each confirmed
against the code before being written down here:

- A "not covered by feed" status for packages, plus package provenance. The
  OVAL/tracker matching reduces every definition to "source/binary package NAME
  older than FIXED" (D42, D43), so a package no feed names — anything from EPEL,
  remi or a vendor repo like nginx.org — produces no finding at all,
  indistinguishable from "clean". And a third-party package that happens to
  share a distribution package's name is compared against the distribution's
  feed as if it were the distribution's (D43, the signature-blind note). Two
  fixes: mark packages absent from the applicable feed as "not covered" rather
  than silently clean, and read where each package came from (apt
  `Origin`/`Component`, rpm `vendor`/`packager`) so a third-party package is not
  judged against a feed that never described it. The nginx.org case is concrete:
  a `nginx` source package `1.26.2-1~bookworm` reads as newer than Debian's
  fixed `1.22.x`, so the package axis stays silent (a false negative); today
  only a separately-configured `nginx` service target catches it, via
  nginx.org/NVD/BDU upstream advisories.

- Flag Ubuntu ESM fixes as Pro-only. Confirmed against the real
  `com.ubuntu.noble.usn.oval.xml` (1061 ESM references): ESM USNs carry `+esm`
  fixed versions behind a single package-version criterion, with no gate on
  whether `esm-apps`/Pro is enabled, so `internal/cve/oval.go` reads the `+esm`
  version out of the state evr like any other fix and a host without Ubuntu Pro
  is reported vulnerable with a fix it cannot install. The verdict is correct
  (the package really is unpatched), but the finding should say the fix needs
  Ubuntu Pro — detect the `+esm` version suffix and label it, or at least
  document it.

- Architecture-scoped CVEs on the service axis. Package-level OVAL already
  respects architecture (Oracle's x86_64/aarch64 branches: `internal/cve/oval.go`
  `Arch`, filtered in `internal/cve/packages.go`), but the product-level NVD/BDU
  match reads only CPE vendor/product (`cpeName` — the CPE `target_hw` field is
  not parsed) and BDU vendor/name, so a CVE a source tags for one architecture
  only matches a service on any host. BDU in particular mislabels some as a
  single arch when the bug is cross-platform, and the reverse, so this is a
  filter to offer (read CPE `target_hw` against the host arch already collected
  over SSH), not to apply blindly on a source whose arch tag is itself
  unreliable.

- Downgrade-aware drift. Admins roll a package or service back when a new
  version misbehaves; the drift/diff view should read a version moving backwards
  as a rollback, not only forward upgrades.

- Active notification, Zabbix-style. Beyond the live Prometheus exporter
  (→ Grafana) that exists today, push an alert to the service owner when a host
  goes vulnerable, carrying the CVSS, the date first seen, and an escalation as
  a fix goes overdue. A Zabbix-shaped integration is the likely form.

- Document the service/package axis split as guidance, not just behaviour. The
  two axes are deliberately not reconciled: the service axis reads the upstream
  banner version and will flag CVEs a distribution has already backport-patched
  (a false positive the project prefers over a miss), while the package axis is
  authoritative for distribution-packaged software. This stance is settled; it
  should be written up so operators configure both target kinds knowingly.

## Later

- CVE correlation via OSV.dev specifically — investigated twice,
  deferred both times, and stays closed for the reasons in DECISIONS.md
  D18 (proprietary-product coverage, distro-package epoch mismatches).
  CVE correlation itself is no longer blocked: see Done above and
  DECISIONS.md D30 for the БДУ ФСТЭК-based implementation
- `redmine` probe — nowhere anonymous discloses the version at all
  (confirmed live: not the homepage, not headers, not the Atom feeds'
  own `<generator>` tag, which — unlike `wordpress`'s — carries no
  version attribute). The one page that does, `/admin/info`, needs a
  session cookie from an actual form login with a CSRF token, which no
  existing `AuthKind` represents and no probe in this tree does today —
  see DECISIONS.md D22 for what was tried and why HTTP Basic against
  that page doesn't work either
- `android/amd64`, `android/386`, `android/arm` — Go hard-requires cgo
  against an Android NDK cross-compiler for these three (confirmed live;
  only `android/arm64` supports pure internal linking), and this
  project's build image carries no NDK today. Revisit if/when the shared
  `ghcr.io/epicmorg/debian:trixie-develop` image gains one (same pattern
  as `mingw-w64`/`llvm-mingw` for the Windows builds) — see DECISIONS.md
  D20. Low urgency: `arm64` alone covers essentially every real Android
  device in current use
- `nixos` — installer-only, no bootable pre-installed VM/cloud image the
  way FreeBSD's own VM-IMAGES program has, and no vmactions equivalent
  either (unlike `openbsd`/`netbsd`/`oracle-solaris`/`opnsense`, now
  implemented — see Done above). Revisit if a real target becomes
  available, or if unattended-install support lands in this tree for its
  own reasons — see DECISIONS.md D23
- `cisco-ios-xe` — dropped, not deferred. Cisco's platform/OS zoo
  (IOS, IOS-XE, IOS-XR, NX-OS, ASA, each with its own management API and
  versioning) makes one probe meaningless, and there's no test hardware
  to verify any of them against — see DECISIONS.md D34
- `tails` — a live, amnesic OS deliberately designed to resist
  unattended persistent access. Ruled out on principle, not a tooling
  gap — the user confirmed this one stays crossed off entirely, not
  merely deferred — see DECISIONS.md D23

## Deliberately not planned

- A dedicated Percona Server probe. Percona tracks MySQL's exact version
  numbering (`8.0.36-28` is MySQL 8.0.36, Percona release 28), unlike
  MariaDB's own scheme, so the `mysql` probe already reads the right
  version from the greeting anonymously and maps it to MySQL's
  endoflife.date calendar — a close-enough proxy. Telling Percona apart
  needs `@@version_comment`, an authenticated query the probe doesn't do,
  and would only add a vendor label and a slightly more exact EOL. Not
  worth a real login path, especially with no Percona in the fleet.
  Revisit only if a Percona server turns up and its precise EOL matters.
- Narrowing PostgreSQL CVE counts on EOL majors. Investigated 2026-10-27:
  the report already de-dupes to distinct CVE IDs, and NVD is accurate
  (~9 bounded records on 12.22, no driver/extension CPE leakage). A server
  on the last patch of an EOL branch (12.22, 13.21) still shows ~60 CVEs
  because BDU lists one upper-bound-only range per maintenance branch, so a
  CVE fixed in 12.9 (and later 13.5/14.1) matches 12.22 through its
  sibling-branch ranges — the documented BDU limitation (D31/D50), biased
  towards a false positive over a miss. Left as is: the counts are honest
  for an EOL database (it genuinely carries many unfixable CVEs), and the
  only correction (per-major vendor pages + widened `vendorCovers`) would
  risk a miss on incomplete EOL data, which is the wrong side of D31.
- Hosted SaaS
- A refresh button that triggers collection
- Any growth of the generic probe's vocabulary
- Built-in authentication for `serve`
