//go:build linux

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/kazuhahub/rackbook/modsettings"
)

func realTempDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func allow(t *testing.T, patterns ...string) *Config {
	t.Helper()
	b, _ := json.Marshal(patterns)
	c, err := parseConfig([]byte(minimalConfig + "files: {allow: " + string(b) + "}\n"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCollect(t *testing.T) {
	src, out := realTempDir(t), realTempDir(t)
	c := issue(t, nil, certSpec{cn: "a.example.org"})
	der := c.keyDER(t)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	write(t, src+"/good/fullchain.pem", c.pem())
	write(t, src+"/withkey/fullchain.pem", append(c.pem(), key...))
	write(t, src+"/big/fullchain.pem", append(c.pem(), bytes.Repeat([]byte("\n"), maxFileSize)...))
	write(t, src+"/outside/secret.pem", c.pem())
	write(t, src+"/elsewhere/dir/fullchain.pem", c.pem())
	for _, d := range []string{"link", "fifo", "isdir/fullchain.pem"} {
		if err := os.MkdirAll(filepath.Join(src, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(src+"/outside/secret.pem", src+"/link/fullchain.pem"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src+"/elsewhere/dir", src+"/linkdir"); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(src+"/fifo/fullchain.pem", 0o600); err != nil {
		t.Fatal(err)
	}
	// something already there under the name, pointing elsewhere, is replaced and not written through
	write(t, src+"/victim", []byte("untouched"))
	if err := os.Symlink(src+"/victim", out+"/"+collectedName); err != nil {
		t.Fatal(err)
	}

	cfg := allow(t, src+"/*/fullchain.pem")
	if err := collect(cfg, out); err != nil {
		t.Fatal(err)
	}
	got, err := loadCollected(out)
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]string{}
	for _, f := range got.Files {
		codes[strings.TrimPrefix(f.Path, src+"/")] = f.Error
		if f.Error != "" && f.Certs != nil {
			t.Errorf("%s: certificates of a refused file", f.Path)
		}
	}
	want := map[string]string{"good/fullchain.pem": "", "withkey/fullchain.pem": modsettings.ErrHasOtherContent,
		"big/fullchain.pem": modsettings.ErrTooLarge, "link/fullchain.pem": modsettings.ErrNotRegular,
		"linkdir/fullchain.pem": modsettings.ErrNotRegular, "fifo/fullchain.pem": modsettings.ErrNotRegular,
		"isdir/fullchain.pem": modsettings.ErrNotRegular}
	for name, code := range want {
		if c, ok := codes[name]; !ok || c != code {
			t.Errorf("%s: code %q (listed %v), want %q", name, c, ok, code)
		}
	}
	if len(codes) != len(want) {
		t.Errorf("files outside the patterns are not read: %v", codes)
	}
	raw, _ := os.ReadFile(out + "/" + collectedName)
	body := base64.StdEncoding.EncodeToString(der)
	if bytes.Contains(raw, []byte(body[20:60])) || bytes.Contains(raw, []byte("PRIVATE")) {
		t.Error("the output holds key material")
	}
	if victim, _ := os.ReadFile(src + "/victim"); string(victim) != "untouched" {
		t.Error("the collector wrote through a symlink")
	}
	st, err := os.Lstat(out + "/" + collectedName)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
		t.Errorf("files.json: %v %v", st.Mode(), err)
	}
	if left, _ := os.ReadDir(out); len(left) != 1 {
		t.Errorf("temporary files left: %v", left)
	}

	// the directory itself must not be reached through a symlink
	if err := os.Symlink(out, src+"/outlink"); err != nil {
		t.Fatal(err)
	}
	if err := collect(cfg, src+"/outlink"); err == nil {
		t.Error("wrote into a symlinked directory")
	}
	if err := collect(cfg, ""); err == nil {
		t.Error("no runtime directory must be an error")
	}
}

// The collector runs as root and the check as the unit's own user: the output
// must belong to the owner of the directory. CI runs this test with sudo and
// RACKBOOK_REQUIRE_ROOT=1.
func TestCollectOutputBelongsToTheDirectoryOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		if os.Getenv("RACKBOOK_REQUIRE_ROOT") == "1" {
			t.Fatal("RACKBOOK_REQUIRE_ROOT is set, but the test does not run as root")
		}
		t.Skip("SKIPPED: needs root, to give a directory to another user")
	}
	const uid = 65534
	src, out := realTempDir(t), realTempDir(t)
	write(t, src+"/fullchain.pem", issue(t, nil, certSpec{cn: "a.example.org"}).pem())
	if err := os.Chown(out, uid, uid); err != nil {
		t.Fatal(err)
	}
	if err := collect(allow(t, src+"/*.pem"), out); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(out + "/" + collectedName)
	if err != nil {
		t.Fatal(err)
	}
	sys := st.Sys().(*syscall.Stat_t)
	if sys.Uid != uid || sys.Gid != uid || st.Mode().Perm() != 0o600 {
		t.Fatalf("owner %d:%d mode %v", sys.Uid, sys.Gid, st.Mode())
	}
}
