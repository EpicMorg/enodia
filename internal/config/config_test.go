// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadMissingSchemaVersionErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enodia.yaml")
	writeFile(t, path, `
targets:
  - id: jira
    product: jira
    address: https://jira.example.com
`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for a missing schemaVersion")
	}
}

func TestLoadFutureSchemaVersionErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enodia.yaml")
	writeFile(t, path, "schemaVersion: 999\n")
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for a schemaVersion newer than this build supports")
	}
}

func TestLoadDuplicateTargetIDErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enodia.yaml")
	writeFile(t, path, `
schemaVersion: 1
targets:
  - id: dup
    product: jira
    address: https://a.example.com
  - id: dup
    product: jira
    address: https://b.example.com
`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for duplicate target ids")
	}
}

func TestLoadTargetMissingRequiredFieldsErrors(t *testing.T) {
	cases := []string{
		"schemaVersion: 1\ntargets:\n  - product: jira\n    address: https://a.example.com\n",
		"schemaVersion: 1\ntargets:\n  - id: a\n    address: https://a.example.com\n",
		"schemaVersion: 1\ntargets:\n  - id: a\n    product: jira\n",
	}
	for i, content := range cases {
		dir := t.TempDir()
		path := filepath.Join(dir, "enodia.yaml")
		writeFile(t, path, content)
		if _, err := Load(path); err == nil {
			t.Fatalf("case %d: expected an error", i)
		}
	}
}

func TestLoadUnknownFieldErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enodia.yaml")
	writeFile(t, path, `
schemaVersion: 1
this_is_not_a_real_field: true
targets: []
`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for an unknown top-level field (typo protection)")
	}
}

func TestLoadValidMinimalConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enodia.yaml")
	writeFile(t, path, `
schemaVersion: 1
targets:
  - id: jira
    product: jira
    address: https://jira.example.com
`)
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.Targets) != 1 || c.Targets[0].ID != "jira" {
		t.Fatalf("got %+v", c.Targets)
	}
}

func TestLoadGenericParserCleanRegexUsesSnakeCase(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enodia.yaml")
	writeFile(t, path, `
schemaVersion: 1
targets:
  - id: svc
    product: generic
    address: https://svc.example.com
    parser:
      type: regex
      regex: 'version="([\d.]+)"'
      clean_regex: '^(\d+\.\d+\.\d+)'
`)
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	ps := c.Targets[0].Parser
	if ps == nil || ps.CleanRegex != `^(\d+\.\d+\.\d+)` {
		t.Fatalf("clean_regex did not decode into ParserSpec.CleanRegex: %+v", ps)
	}
}

func TestLoadGenericParserCleanRegexCamelCaseRejected(t *testing.T) {
	// cleanRegex (camelCase) is not the documented spelling (D3): it must be
	// rejected by KnownFields(true), not silently accepted or silently
	// dropped, so a config author gets a typo error instead of a parser
	// that quietly never cleans anything.
	dir := t.TempDir()
	path := filepath.Join(dir, "enodia.yaml")
	writeFile(t, path, `
schemaVersion: 1
targets:
  - id: svc
    product: generic
    address: https://svc.example.com
    parser:
      type: regex
      regex: 'version="([\d.]+)"'
      cleanRegex: '^(\d+\.\d+\.\d+)'
`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for the camelCase cleanRegex spelling")
	}
}

func TestLoadInterpolatesBeforeParsing(t *testing.T) {
	t.Setenv("ENODIA_TEST_ADDRESS", "jira.example.com")
	dir := t.TempDir()
	path := filepath.Join(dir, "enodia.yaml")
	writeFile(t, path, `
schemaVersion: 1
targets:
  - id: jira
    product: jira
    address: https://${ENODIA_TEST_ADDRESS}
`)
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got, want := c.Targets[0].Address, "https://jira.example.com"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestLoadInterpolatesValueVerbatim(t *testing.T) {
	// A password with characters that break YAML tokenisation (a backslash, a
	// '#', a ': ' and a leading '*') must survive interpolation unchanged,
	// because it is substituted into the parsed tree, not the raw file text.
	const pw = `p@ss\w#1: *x`
	t.Setenv("ENODIA_TEST_PW", pw)
	dir := t.TempDir()
	path := filepath.Join(dir, "enodia.yaml")
	writeFile(t, path, `
schemaVersion: 1
credentials:
  db:
    kind: password
    username: enodia
    password: ${ENODIA_TEST_PW}
targets:
  - id: pg
    product: postgresql
    address: db.example.com:5432
    credentials: db
`)
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	store, err := c.LoadCredentials(func(string) {})
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if got := store["db"].Password; got != pw {
		t.Fatalf("password got %q, want %q", got, pw)
	}
}

func TestLoadInterpolationErrorMentionsVariable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enodia.yaml")
	writeFile(t, path, `
schemaVersion: 1
targets:
  - id: jira
    product: jira
    address: https://${ENODIA_MISSING_VAR}
`)
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "ENODIA_MISSING_VAR") {
		t.Fatalf("got %v, want an error naming ENODIA_MISSING_VAR", err)
	}
}

func TestLoadMissingConfigFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope.yaml")); err == nil {
		t.Fatal("expected an error for a missing config file")
	}
}

func TestBuildAppliesDefaultTimeout(t *testing.T) {
	dir := t.TempDir()
	c := loadConfig(t, dir, `
schemaVersion: 1
targets:
  - id: a
    product: generic
    address: https://a.example.com
`)
	targets, err := c.Build(nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if targets[0].Timeout != 10*time.Second {
		t.Fatalf("got %v, want 10s default", targets[0].Timeout)
	}
}

func TestBuildTargetTimeoutOverridesDefault(t *testing.T) {
	dir := t.TempDir()
	c := loadConfig(t, dir, `
schemaVersion: 1
defaults:
  timeout: 20s
targets:
  - id: a
    product: generic
    address: https://a.example.com
    timeout: 5s
`)
	targets, err := c.Build(nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if targets[0].Timeout != 5*time.Second {
		t.Fatalf("got %v, want 5s (target override)", targets[0].Timeout)
	}
}

func TestBuildDefaultsTimeoutAppliesAcrossTargets(t *testing.T) {
	dir := t.TempDir()
	c := loadConfig(t, dir, `
schemaVersion: 1
defaults:
  timeout: 20s
targets:
  - id: a
    product: generic
    address: https://a.example.com
`)
	targets, err := c.Build(nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if targets[0].Timeout != 20*time.Second {
		t.Fatalf("got %v, want 20s (defaults.timeout)", targets[0].Timeout)
	}
}

func TestBuildTargetNameDefaultsToID(t *testing.T) {
	dir := t.TempDir()
	c := loadConfig(t, dir, `
schemaVersion: 1
targets:
  - id: svc-a
    product: generic
    address: https://a.example.com
`)
	targets, err := c.Build(nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if targets[0].Name != "svc-a" {
		t.Fatalf("got %q, want %q", targets[0].Name, "svc-a")
	}
}

func TestBuildInvalidDurationErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enodia.yaml")
	writeFile(t, path, `
schemaVersion: 1
targets:
  - id: a
    product: generic
    address: https://a.example.com
    timeout: not-a-duration
`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error for an invalid duration")
	}
}

func TestBuildOwnerFallsBackToDefaults(t *testing.T) {
	c := &Config{
		SchemaVersion: 1,
		Defaults:      Defaults{Owner: "platform"},
		Targets: []TargetSpec{
			{ID: "a", Product: "jira", Address: "https://a.example.com"},
			{ID: "b", Product: "jira", Address: "https://b.example.com", Owner: "billing"},
		},
	}
	targets, err := c.Build(nil)
	if err != nil {
		t.Fatal(err)
	}
	if targets[0].Owner != "platform" || targets[1].Owner != "billing" {
		t.Fatalf("got owners %q and %q", targets[0].Owner, targets[1].Owner)
	}
}
