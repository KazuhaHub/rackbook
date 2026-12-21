package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const reservedBase = "collections:\n  a: {file: a.yml, schema: s.json}\n"

func TestInfraDirectoryIsOffLimitsToEveryConfigPath(t *testing.T) {
	t.Parallel()
	for name, extra := range map[string]string{
		"a note":         "notes:\n  - {title: N, file: infra/n.yml, path: x}\n",
		"a same_set":     "rules:\n  - same_set:\n      left: {collection: a, field: name}\n      right: {file: Infra/hosts.yml, path: all, take: keys}\n",
		"the logo":       "branding: {logo: infra/l.svg}\n",
		"the favicon":    "branding: {favicon: infra/f.ico}\n",
		"the data dir":   "types: {data_dir: infra/data}\n",
		"the schema dir": "types: {schema_dir: ./infra}\n",
	} {
		_, err := Parse([]byte(reservedBase+extra), "/r/rackbook.yml")
		if err == nil || !strings.Contains(err.Error(), "infra") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a name that only starts like it is fine
	if _, err := Parse([]byte(reservedBase+"notes:\n  - {title: N, file: infrastructure/n.yml, path: x}\n"), "/r/rackbook.yml"); err != nil {
		t.Fatal(err)
	}
}

func TestReserveDirsRefusesTheConfiguredDirectory(t *testing.T) {
	t.Parallel()
	for name, src := range map[string]string{
		"a collection file": "collections:\n  a: {file: ops/x/a.yml, schema: s.json}\n",
		"a schema":          "collections:\n  a: {file: a.yml, schema: OPS/x/s.json}\n",
		"a note":            reservedBase + "notes:\n  - {title: N, file: ops/x/n.yml, path: x}\n",
		"a same_set":        reservedBase + "rules:\n  - same_set:\n      left: {collection: a, field: name}\n      right: {file: ops/x/hosts.yml, path: all, take: keys}\n",
		"the data dir":      reservedBase + "types: {data_dir: ops/x/data}\n",
	} {
		c, err := Parse([]byte(src), "/r/rackbook.yml")
		if err != nil {
			t.Fatalf("%s: %v", name, err) // fine without the reservation
		}
		if err := c.ReserveDirs("ops/x"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c, err := Parse([]byte(reservedBase), "/r/rackbook.yml")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ReserveDirs("ops/x"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"ops/x", "ops/x/y.yml", "OPS/X/y.yml", "./ops/x/../x/y"} {
		if _, err := c.Resolve(p); err == nil {
			t.Errorf("Resolve(%q) accepted", p)
		}
	}
	if _, err := c.Resolve("ops/xy/a.yml"); err != nil {
		t.Error(err)
	}
}

func TestASymlinkIntoTheInfraDirectoryIsRefused(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, d := range []string{"ops/x", "infra"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("ops/x", filepath.Join(dir, "link")); err != nil {
		t.Skip(err)
	}
	if err := os.Symlink("infra", filepath.Join(dir, "hosts")); err != nil {
		t.Skip(err)
	}
	cfg := filepath.Join(dir, "rackbook.yml")
	if _, err := Parse([]byte("collections:\n  a: {file: hosts/a.yml, schema: s.json}\n"), cfg); err == nil || !strings.Contains(err.Error(), "infra") {
		t.Fatalf("a link to infra/: %v", err)
	}
	c, err := Parse([]byte("collections:\n  a: {file: link/a.yml, schema: s.json}\n"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.ReserveDirs("ops/x"); err == nil || !strings.Contains(err.Error(), "infra") {
		t.Fatalf("a link to the configured directory: %v", err)
	}
}

func TestPathsGitWouldReadAsPatternsAreRefused(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"*.yml", "docs/*.yml", "a?.yml", "a[1].yml", ":(top)infra/x.yml", ":x.yml"} {
		if _, err := Parse([]byte("collections:\n  a: {file: '"+p+"', schema: s.json}\n"), "/r/rackbook.yml"); err == nil {
			t.Errorf("file %q accepted", p)
		}
		if _, err := Parse([]byte("collections:\n  a: {file: a.yml, schema: '"+p+"'}\n"), "/r/rackbook.yml"); err == nil {
			t.Errorf("schema %q accepted", p)
		}
	}
	if _, err := Parse([]byte(reservedBase+"types: {data_dir: 'd/*'}\n"), "/r/rackbook.yml"); err == nil {
		t.Error("data_dir with a wildcard accepted")
	}
}
