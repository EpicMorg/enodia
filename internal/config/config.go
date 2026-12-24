// SPDX-License-Identifier: AGPL-3.0-or-later

// Package config loads enodia.yaml: schema validation, ${VAR} interpolation,
// the credential store, and config-file discovery.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/EpicMorg/enodia/internal/probe"
)

// SchemaVersion is the highest config shape this build understands. A config
// declaring a newer version is refused rather than parsed optimistically —
// the same rule D5 applies to the inventory format, and for the same reason.
const SchemaVersion = 1

// defaultTimeout applies when neither a target nor Defaults sets one.
const defaultTimeout = 10 * time.Second

// Config is the parsed content of enodia.yaml, before credentials are
// resolved.
type Config struct {
	SchemaVersion   int                       `yaml:"schemaVersion"`
	CredentialsFile string                    `yaml:"credentials_file,omitempty"`
	Defaults        Defaults                  `yaml:"defaults,omitempty"`
	Credentials     map[string]CredentialSpec `yaml:"credentials,omitempty"`
	Targets         []TargetSpec              `yaml:"targets,omitempty"`
	CVE             CVESpec                   `yaml:"cve,omitempty"`

	// path is where this config was loaded from. Kept so error messages can
	// name the file and so credentials_file/cve.bdu.path resolve relative to
	// it rather than to the process's working directory.
	path string
}

// CVESpec configures vulnerability correlation. See docs/DECISIONS.md D30
// for why this lives in enodia.yaml (data that affects evaluation, per D19)
// rather than settings.yaml (display preferences). Only `enodia cve
// update` downloads the files the paths name (D73); every other command
// reads them offline.
type CVESpec struct {
	BDU        BDUSpec        `yaml:"bdu,omitempty"`
	NVD        NVDSpec        `yaml:"nvd,omitempty"`
	Debian     DebianSpec     `yaml:"debian,omitempty"`
	OVAL       OVALSpec       `yaml:"oval,omitempty"`
	Alpine     AlpineSpec     `yaml:"alpine,omitempty"`
	MariaDB    MariaDBSpec    `yaml:"mariadb,omitempty"`
	Atlassian  AtlassianSpec  `yaml:"atlassian,omitempty"`
	PostgreSQL PostgreSQLSpec `yaml:"postgresql,omitempty"`
	Nginx      NginxSpec      `yaml:"nginx,omitempty"`
	Update     CVEUpdateSpec  `yaml:"update,omitempty"`
}

// BDUSpec points at a local copy of FSTEC's БДУ export. Path may be a raw .xml file, a .zip (BDU's own
// publication format), or a .tar.gz, and may be relative to the config
// file, the same convention CredentialsFile already uses.
type BDUSpec struct {
	Path string `yaml:"path,omitempty"`
}

// NVDSpec points at a local copy of NIST NVD's yearly CVE exports (see
// docs/DECISIONS.md D31). Path may be a
// single file (.json, .json.gz, or .json.zip — NVD's own publication
// formats) or a directory containing any number of them, and may be
// relative to the config file, the same convention BDUSpec.Path uses.
type NVDSpec struct {
	Path string `yaml:"path,omitempty"`
}

// DebianSpec points at a local copy of the Debian Security Tracker's JSON
// export (https://security-tracker.debian.org/tracker/data/json) —
// package-level CVE matching for debian targets, see docs/DECISIONS.md D42. Path may be .json, .json.gz or
// .json.zip, and may be relative to the config file, like BDUSpec.Path.
type DebianSpec struct {
	Path string `yaml:"path,omitempty"`
}

// OVALSpec points at vendor OVAL files — package-level CVE matching for ubuntu, linuxmint, rhel, rocky-linux,
// almalinux and oracle-linux targets, see docs/DECISIONS.md D43. Path is
// one file or a directory of them (.xml or the vendors' own .xml.bz2),
// one per release, relative to the config file like BDUSpec.Path.
type OVALSpec struct {
	Path string `yaml:"path,omitempty"`
}

// AlpineSpec points at Alpine's secdb JSON files (https://secdb.alpinelinux.org/<branch>/main.json and
// community.json) — package-level CVE matching for alpine-linux targets,
// see docs/DECISIONS.md D44. Path is one file or a directory of them,
// relative to the config file like BDUSpec.Path.
type AlpineSpec struct {
	Path string `yaml:"path,omitempty"`
}

// MariaDBSpec points at MariaDB's own fixed-CVE table
// (https://mariadb.com/docs/server/security/cve/community-server.md) —
// the vendor's per-series fix versions for mariadb targets, merged with
// BDU and NVD, see docs/DECISIONS.md D50. Relative to the config file like
// BDUSpec.Path.
type MariaDBSpec struct {
	Path string `yaml:"path,omitempty"`
}

// AtlassianSpec points at Atlassian's vulnerability transparency export
// (https://api.atlassian.com/vuln-transparency/v1/products) — per-release
// CVE status for jira, confluence, bitbucket and bamboo targets, merged
// with BDU and NVD, see docs/DECISIONS.md D69. Relative to the config file
// like BDUSpec.Path.
type AtlassianSpec struct {
	Path string `yaml:"path,omitempty"`
}

// PostgreSQLSpec points at the PostgreSQL project's security table
// (https://www.postgresql.org/support/security/,
// optionally with the per-major pages beside it in a directory) — the
// fix release per major for postgresql targets, merged with BDU and NVD,
// see docs/DECISIONS.md D71. Relative to the config file like
// BDUSpec.Path.
type PostgreSQLSpec struct {
	Path string `yaml:"path,omitempty"`
}

// NginxSpec points at nginx's security advisories page (https://nginx.org/en/security_advisories.html) — vulnerable
// and fixed releases per branch for nginx targets, merged with BDU and
// NVD, see docs/DECISIONS.md D71. Relative to the config file like
// BDUSpec.Path.
type NginxSpec struct {
	Path string `yaml:"path,omitempty"`
}

// CVEUpdateSpec configures `enodia cve update`, the one command that
// downloads the files the cve.*.path entries name (see docs/DECISIONS.md
// D73). TLS is verified against the system's trusted roots plus CAFile
// and every certificate in CADir — bdu.fstec.ru's chain ends at the
// Russian Trusted Root CA, which most systems don't carry.
// TLSSkipVerify turns verification off for every download instead.
type CVEUpdateSpec struct {
	TLSSkipVerify bool   `yaml:"tls_skip_verify,omitempty"`
	CAFile        string `yaml:"ca_file,omitempty"`
	CADir         string `yaml:"ca_dir,omitempty"`
}

// UpdateCAFile is BDUPath's counterpart for cve.update.ca_file.
func (c *Config) UpdateCAFile() (path string, ok bool) {
	return resolvePathRelativeToConfig(c.path, c.CVE.Update.CAFile)
}

// UpdateCADir is BDUPath's counterpart for cve.update.ca_dir.
func (c *Config) UpdateCADir() (path string, ok bool) {
	return resolvePathRelativeToConfig(c.path, c.CVE.Update.CADir)
}

// BDUPath returns the configured BDU export path, resolved relative to
// the config file's own directory if it isn't already absolute — the same
// rule resolveCredentialsFile applies to CredentialsFile. ok is false when
// cve.bdu.path was never set, which is the normal case for most installs.
func (c *Config) BDUPath() (path string, ok bool) {
	return resolvePathRelativeToConfig(c.path, c.CVE.BDU.Path)
}

// NVDPath is BDUPath's counterpart for cve.nvd.path.
func (c *Config) NVDPath() (path string, ok bool) {
	return resolvePathRelativeToConfig(c.path, c.CVE.NVD.Path)
}

// DebianPath is BDUPath's counterpart for cve.debian.path.
func (c *Config) DebianPath() (path string, ok bool) {
	return resolvePathRelativeToConfig(c.path, c.CVE.Debian.Path)
}

// OVALPath is BDUPath's counterpart for cve.oval.path.
func (c *Config) OVALPath() (path string, ok bool) {
	return resolvePathRelativeToConfig(c.path, c.CVE.OVAL.Path)
}

// AlpinePath is BDUPath's counterpart for cve.alpine.path.
func (c *Config) AlpinePath() (path string, ok bool) {
	return resolvePathRelativeToConfig(c.path, c.CVE.Alpine.Path)
}

// MariaDBPath is BDUPath's counterpart for cve.mariadb.path.
func (c *Config) MariaDBPath() (path string, ok bool) {
	return resolvePathRelativeToConfig(c.path, c.CVE.MariaDB.Path)
}

// AtlassianPath is BDUPath's counterpart for cve.atlassian.path.
func (c *Config) AtlassianPath() (path string, ok bool) {
	return resolvePathRelativeToConfig(c.path, c.CVE.Atlassian.Path)
}

// PostgreSQLPath is BDUPath's counterpart for cve.postgresql.path.
func (c *Config) PostgreSQLPath() (path string, ok bool) {
	return resolvePathRelativeToConfig(c.path, c.CVE.PostgreSQL.Path)
}

// NginxPath is BDUPath's counterpart for cve.nginx.path.
func (c *Config) NginxPath() (path string, ok bool) {
	return resolvePathRelativeToConfig(c.path, c.CVE.Nginx.Path)
}

func resolvePathRelativeToConfig(configPath, p string) (path string, ok bool) {
	if p == "" {
		return "", false
	}
	if !filepath.IsAbs(p) && configPath != "" {
		p = filepath.Join(filepath.Dir(configPath), p)
	}
	return p, true
}

// Defaults apply to every target that does not override them.
type Defaults struct {
	Timeout     Duration `yaml:"timeout,omitempty"`
	Concurrency int      `yaml:"concurrency,omitempty"`
	Retries     int      `yaml:"retries,omitempty"`
	Backoff     Duration `yaml:"backoff,omitempty"`
	Owner       string   `yaml:"owner,omitempty"` // for targets that name none
}

// TLSSpec is the on-disk shape of probe.TLSSettings.
type TLSSpec struct {
	CAFile     string   `yaml:"ca_file,omitempty"`
	PinSHA256  []string `yaml:"pin_sha256,omitempty"`
	ServerName string   `yaml:"server_name,omitempty"`
	MinVersion string   `yaml:"min_version,omitempty"`
	Insecure   bool     `yaml:"insecure,omitempty"`
}

// CredentialSpec is one named credential, sourced from either enodia.yaml's
// own credentials: map or the separate credentials_file.
type CredentialSpec struct {
	Kind     string `yaml:"kind"`
	Value    string `yaml:"value,omitempty"`
	Header   string `yaml:"header,omitempty"`
	Username string `yaml:"username,omitempty"`
	Password string `yaml:"password,omitempty"`

	// PrivateKeyFile and Passphrase are for kind: ssh-key.
	PrivateKeyFile string `yaml:"private_key_file,omitempty"`
	Passphrase     string `yaml:"passphrase,omitempty"`

	// ClientID, ClientSecret and Realm are for kind: client-credentials.
	ClientID     string `yaml:"client_id,omitempty"`
	ClientSecret string `yaml:"client_secret,omitempty"`
	Realm        string `yaml:"realm,omitempty"`
}

// TargetSpec is one service entry from config.
type TargetSpec struct {
	ID      string `yaml:"id"`
	Name    string `yaml:"name,omitempty"`
	Product string `yaml:"product"`
	Address string `yaml:"address"`

	// Owner is the team that acts on this target's findings. Only passed
	// through, to the report and the metrics' "owner" label.
	Owner string `yaml:"owner,omitempty"`

	// Credentials names an entry in the credential store. Empty means the
	// target is probed without credentials.
	Credentials string `yaml:"credentials,omitempty"`

	TLS                    TLSSpec           `yaml:"tls,omitempty"`
	AllowInsecureTransport bool              `yaml:"allow_insecure_transport,omitempty"`
	Timeout                Duration          `yaml:"timeout,omitempty"`
	Path                   string            `yaml:"path,omitempty"`
	Method                 string            `yaml:"method,omitempty"`
	Headers                map[string]string `yaml:"headers,omitempty"`

	// Parser is probe.ParserSpec directly: the generic probe's vocabulary is
	// frozen (D3), and this package must not fork a second definition of it.
	Parser *probe.ParserSpec `yaml:"parser,omitempty"`

	Options map[string]string `yaml:"options,omitempty"`
}

// Load reads, interpolates and validates the config file at path. It does
// not resolve credentials or build probe.Target values — call LoadCredentials
// and Build for that, once a warn sink is available.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config %s: %w", path, err)
	}

	c, err := parse(raw, path)
	if err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func parse(raw []byte, path string) (*Config, error) {
	// Parse the file first, then expand ${VAR} in the resulting scalars, so a
	// variable's value can never break the YAML it lands in (see
	// interpolateNode). An empty file unmarshals to a zero Node (no content);
	// Validate then reports the missing schemaVersion.
	// An empty file leaves c zero; Validate reports the missing schemaVersion.
	var c Config
	if err := decodeInterpolated(raw, path, &c); err != nil {
		return nil, err
	}
	c.path = path
	return &c, nil
}

// decodeInterpolated parses raw YAML, expands ${VAR} in its scalars (see
// interpolateNode), re-emits the tree so substituted values are quoted
// correctly, and decodes the result into out with KnownFields on. An empty or
// comment-only file leaves out untouched. Errors are wrapped with path.
func decodeInterpolated(raw []byte, path string, out any) error {
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return fmt.Errorf("parsing %s: %w", path, err)
	}
	if root.Kind == 0 {
		return nil
	}
	if err := interpolateNode(&root, envLookup); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	interpolated, err := yaml.Marshal(&root)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(interpolated))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("parsing %s: %w", path, err)
	}
	return nil
}

// Validate checks the schema version and every target for the errors that
// would otherwise only surface as a confusing failure deep in collection.
func (c *Config) Validate() error {
	switch {
	case c.SchemaVersion == 0:
		return fmt.Errorf("%s: missing schemaVersion; add \"schemaVersion: %d\"", c.path, SchemaVersion)
	case c.SchemaVersion > SchemaVersion:
		return fmt.Errorf("%s: schemaVersion %d is newer than this build understands (max %d) — upgrade enodia",
			c.path, c.SchemaVersion, SchemaVersion)
	}

	for key, p := range map[string]string{
		"cve.bdu.path":        c.CVE.BDU.Path,
		"cve.nvd.path":        c.CVE.NVD.Path,
		"cve.debian.path":     c.CVE.Debian.Path,
		"cve.oval.path":       c.CVE.OVAL.Path,
		"cve.alpine.path":     c.CVE.Alpine.Path,
		"cve.mariadb.path":    c.CVE.MariaDB.Path,
		"cve.atlassian.path":  c.CVE.Atlassian.Path,
		"cve.postgresql.path": c.CVE.PostgreSQL.Path,
		"cve.nginx.path":      c.CVE.Nginx.Path,
		"cve.update.ca_file":  c.CVE.Update.CAFile,
		"cve.update.ca_dir":   c.CVE.Update.CADir,
	} {
		if strings.ContainsFunc(p, unicode.IsControl) {
			return fmt.Errorf("%s: %s %q contains a control character — a Windows path in double quotes "+
				"turns \\t, \\n into a tab and a newline; write it unquoted, in single quotes, or with forward slashes",
				c.path, key, p)
		}
	}

	seen := make(map[string]bool, len(c.Targets))
	for i, t := range c.Targets {
		if t.ID == "" {
			return fmt.Errorf("%s: target %d: missing id", c.path, i)
		}
		if seen[t.ID] {
			return fmt.Errorf("%s: duplicate target id %q", c.path, t.ID)
		}
		seen[t.ID] = true
		if t.Product == "" {
			return fmt.Errorf("%s: target %q: missing product", c.path, t.ID)
		}
		if t.Address == "" {
			return fmt.Errorf("%s: target %q: missing address", c.path, t.ID)
		}
	}
	return nil
}

// Build resolves every target against the credential store and TLS settings,
// producing what internal/collect needs to run. warn receives non-fatal
// notices (a permissive credentials_file, e.g.) the same way
// collect.Options.Warn does; it may be nil.
func (c *Config) Build(warn func(string)) ([]probe.Target, error) {
	store, err := c.LoadCredentials(warn)
	if err != nil {
		return nil, err
	}

	timeout := time.Duration(c.Defaults.Timeout)
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	out := make([]probe.Target, 0, len(c.Targets))
	for _, ts := range c.Targets {
		creds, err := resolveCredential(ts.Credentials, store)
		if err != nil {
			return nil, fmt.Errorf("target %q: %w", ts.ID, err)
		}
		if err := checkCredentialKind(ts, creds); err != nil {
			return nil, fmt.Errorf("target %q: %w", ts.ID, err)
		}

		tt := timeout
		if ts.Timeout > 0 {
			tt = time.Duration(ts.Timeout)
		}

		tls := probe.TLSSettings{
			CAFile:     ts.TLS.CAFile,
			PinSHA256:  ts.TLS.PinSHA256,
			ServerName: ts.TLS.ServerName,
			MinVersion: ts.TLS.MinVersion,
			Insecure:   ts.TLS.Insecure,
		}
		client, err := probe.NewHTTPClient(tls, tt)
		if err != nil {
			return nil, fmt.Errorf("target %q: %w", ts.ID, err)
		}

		name := ts.Name
		if name == "" {
			name = ts.ID
		}
		owner := ts.Owner
		if owner == "" {
			owner = c.Defaults.Owner
		}

		out = append(out, probe.Target{
			ID:                     ts.ID,
			Name:                   name,
			Owner:                  owner,
			Product:                ts.Product,
			Address:                ts.Address,
			Creds:                  creds,
			TLS:                    tls,
			Timeout:                tt,
			AllowInsecureTransport: ts.AllowInsecureTransport,
			Path:                   ts.Path,
			Method:                 ts.Method,
			Headers:                ts.Headers,
			Parser:                 ts.Parser,
			Options:                ts.Options,
			HTTP:                   client,
		})
	}
	return out, nil
}

// checkCredentialKind rejects a credential its target's probe would never
// send: each probe reads only the kinds its Meta().Auth lists (an HTTP
// probe applies basic/bearer/token-header, an SSH one password/ssh-key), and
// any other kind used to be dropped without a word. An unknown product is
// left alone here — collect reports that per target, as it always has.
func checkCredentialKind(ts TargetSpec, creds probe.Credentials) error {
	if ts.Credentials == "" || creds.Kind == probe.AuthNone {
		return nil
	}
	p, err := probe.Get(ts.Product)
	if err != nil {
		return nil
	}
	meta := p.Meta()
	if meta.Auth.Accepts(creds.Kind) {
		return nil
	}
	accepted := make([]string, 0, len(meta.Auth.Kinds))
	for _, k := range meta.Auth.Kinds {
		if k != probe.AuthNone {
			accepted = append(accepted, string(k))
		}
	}
	if len(accepted) == 0 {
		return fmt.Errorf("%w: credential %q is kind %s, but %s takes no credentials",
			ErrCredentialKind, ts.Credentials, creds.Kind, meta.Product)
	}
	return fmt.Errorf("%w: credential %q is kind %s, but %s accepts %s",
		ErrCredentialKind, ts.Credentials, creds.Kind, meta.Product, strings.Join(accepted, ", "))
}
