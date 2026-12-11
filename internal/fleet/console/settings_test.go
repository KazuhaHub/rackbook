//go:build linux

package console

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testPin is a well-formed pin that is not the pin of any key.
func testPin(n byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = n
	}
	return "sha256//" + base64.StdEncoding.EncodeToString(b)
}

const (
	testHost = "web1"
	testHub  = "https://10.0.0.1:11883"
)

// asOwner makes the current user the owner that console.json must have (the real rule is root, and tests do not run as root).
func asOwner(t *testing.T) {
	t.Helper()
	old := settingsOwner
	settingsOwner = uint32(os.Geteuid())
	t.Cleanup(func() { settingsOwner = old })
}

func settingsJSON(extra string) string {
	return fmt.Sprintf(`{"apiVersion":"v1","host":%q,"hub":%q,"rackbookKeys":[%q],"capabilities":["actions"]%s}`, testHost, testHub, testPin(1), extra)
}

type settingsEnv struct {
	dir, path, off string
}

func newSettingsEnv(t *testing.T, content string) settingsEnv {
	t.Helper()
	asOwner(t)
	dir := t.TempDir()
	e := settingsEnv{dir: dir, path: filepath.Join(dir, "console.json"), off: filepath.Join(dir, "console.off")}
	if content != "" {
		if err := os.WriteFile(e.path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(e.path, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e settingsEnv) load() (Settings, string, error) {
	return Load(e.path, e.off, testHost, []string{"https://other:1", testHub})
}

func TestSettingsValid(t *testing.T) {
	e := newSettingsEnv(t, settingsJSON(""))
	s, reason, err := e.load()
	if err != nil || reason != "" {
		t.Fatalf("%v %q", err, reason)
	}
	if s.Host != testHost || s.Hub != testHub || len(s.RackbookKeys) != 1 || s.SessionSeconds != 1800 || s.IdleSeconds != 600 {
		t.Errorf("%+v", s)
	}
	if s.SessionLimit().Seconds() != 1800 || s.IdleLimit().Seconds() != 600 {
		t.Errorf("limits %v %v", s.SessionLimit(), s.IdleLimit())
	}
}

func TestSettingsLimitsMayOnlyBeLowered(t *testing.T) {
	for _, c := range []struct {
		extra string
		ok    bool
	}{
		{`,"sessionSeconds":60,"idleSeconds":60`, true},
		{`,"sessionSeconds":1800,"idleSeconds":600`, true},
		{`,"sessionSeconds":900`, true},
		{`,"sessionSeconds":1801`, false},
		{`,"idleSeconds":601`, false},
		{`,"sessionSeconds":59`, false},
		{`,"idleSeconds":59`, false},
		{`,"sessionSeconds":0`, false},
		{`,"idleSeconds":-5`, false},
		{`,"sessionSeconds":"900"`, false},
	} {
		e := newSettingsEnv(t, settingsJSON(c.extra))
		_, _, err := e.load()
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v", c.extra, err)
		}
	}
	e := newSettingsEnv(t, settingsJSON(`,"sessionSeconds":120,"idleSeconds":90`))
	s, _, _ := e.load()
	if s.SessionSeconds != 120 || s.IdleSeconds != 90 {
		t.Errorf("%+v", s)
	}
}

func TestSettingsRefusals(t *testing.T) {
	keys := func(n int) string {
		var ks []string
		for i := 0; i < n; i++ {
			ks = append(ks, fmt.Sprintf("%q", testPin(byte(i+1))))
		}
		return strings.Join(ks, ",")
	}
	cases := map[string]string{
		"unknown field":      settingsJSON(`,"extra":1`),
		"trailing data":      settingsJSON("") + "\n{}",
		"trailing garbage":   settingsJSON("") + " x",
		"not json":           "host=web1",
		"empty object":       "{}",
		"api version":        strings.Replace(settingsJSON(""), `"v1"`, `"v2"`, 1),
		"host mismatch":      strings.Replace(settingsJSON(""), `"web1"`, `"web2"`, 1),
		"hub not in token":   strings.Replace(settingsJSON(""), testHub, "https://10.9.9.9:11883", 1),
		"hub with a path":    strings.Replace(settingsJSON(""), testHub, testHub+"/", 1),
		"read":               strings.Replace(settingsJSON(""), `["actions"]`, `["read"]`, 1),
		"actions and read":   strings.Replace(settingsJSON(""), `["actions"]`, `["actions","read"]`, 1),
		"no capabilities":    strings.Replace(settingsJSON(""), `["actions"]`, `[]`, 1),
		"actions twice":      strings.Replace(settingsJSON(""), `["actions"]`, `["actions","actions"]`, 1),
		"bad pin":            strings.Replace(settingsJSON(""), testPin(1), "sha256//abc", 1),
		"pin without prefix": strings.Replace(settingsJSON(""), "sha256//", "", 1),
		"no keys":            strings.Replace(settingsJSON(""), fmt.Sprintf("%q", testPin(1)), "", 1),
		"five keys":          strings.Replace(settingsJSON(""), fmt.Sprintf("%q", testPin(1)), keys(5), 1),
		"duplicate key":      strings.Replace(settingsJSON(""), fmt.Sprintf("%q", testPin(1)), keys(1)+","+keys(1), 1),
		"too large":          settingsJSON(`,"x":"` + strings.Repeat("a", 17<<10) + `"`),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			e := newSettingsEnv(t, content)
			s, reason, err := e.load()
			if err == nil || reason == "" || errors.Is(err, ErrMissing) || errors.Is(err, ErrSwitchedOff) {
				t.Fatalf("accepted: %+v (%v)", s, err)
			}
		})
	}
	// Four keys are fine.
	e := newSettingsEnv(t, strings.Replace(settingsJSON(""), fmt.Sprintf("%q", testPin(1)), keys(4), 1))
	if s, _, err := e.load(); err != nil || len(s.RackbookKeys) != 4 {
		t.Errorf("four keys: %v", err)
	}
}

func TestSettingsFileChecks(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		e := newSettingsEnv(t, "")
		target := filepath.Join(e.dir, "real.json")
		os.WriteFile(target, []byte(settingsJSON("")), 0o644)
		if err := os.Symlink(target, e.path); err != nil {
			t.Fatal(err)
		}
		if _, _, err := e.load(); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Errorf("err %v", err)
		}
	})
	t.Run("directory", func(t *testing.T) {
		e := newSettingsEnv(t, "")
		os.Mkdir(e.path, 0o755)
		if _, _, err := e.load(); err == nil || errors.Is(err, ErrMissing) {
			t.Errorf("err %v", err)
		}
	})
	t.Run("other owner", func(t *testing.T) {
		e := newSettingsEnv(t, settingsJSON(""))
		settingsOwner = uint32(os.Geteuid()) + 1 // restored by asOwner's cleanup
		if _, _, err := e.load(); err == nil || !strings.Contains(err.Error(), "not owned") {
			t.Errorf("err %v", err)
		}
	})
	for _, mode := range []os.FileMode{0o664, 0o646, 0o666, 0o622, 0o620} {
		t.Run(fmt.Sprintf("mode %04o", mode), func(t *testing.T) {
			e := newSettingsEnv(t, settingsJSON(""))
			os.Chmod(e.path, mode)
			if _, _, err := e.load(); err == nil || !strings.Contains(err.Error(), "writable") {
				t.Errorf("err %v", err)
			}
		})
	}
	for _, mode := range []os.FileMode{0o600, 0o640, 0o644, 0o444, 0o400} {
		t.Run(fmt.Sprintf("mode %04o ok", mode), func(t *testing.T) {
			e := newSettingsEnv(t, settingsJSON(""))
			os.Chmod(e.path, mode)
			if _, _, err := e.load(); err != nil {
				t.Errorf("err %v", err)
			}
		})
	}
}

func TestSettingsMissingAndOff(t *testing.T) {
	e := newSettingsEnv(t, "")
	_, reason, err := e.load()
	if !errors.Is(err, ErrMissing) || reason == "" {
		t.Fatalf("missing: %v %q", err, reason)
	}
	// The switch on a host with no console.json is still a host without a console.
	os.WriteFile(e.off, nil, 0o644)
	if _, _, err := e.load(); !errors.Is(err, ErrMissing) {
		t.Errorf("off and missing: %v", err)
	}
	os.WriteFile(e.path, []byte(settingsJSON("")), 0o644)
	os.Chmod(e.path, 0o644)
	if _, reason, err := e.load(); !errors.Is(err, ErrSwitchedOff) || reason == "" {
		t.Errorf("off: %v %q", err, reason)
	}
	// Any kind of file switches it off: a directory, a symlink (even a dangling one).
	os.Remove(e.off)
	os.Mkdir(e.off, 0o755)
	if _, _, err := e.load(); !errors.Is(err, ErrSwitchedOff) {
		t.Errorf("off directory: %v", err)
	}
	os.Remove(e.off)
	os.Symlink(filepath.Join(e.dir, "nowhere"), e.off)
	if _, _, err := e.load(); !errors.Is(err, ErrSwitchedOff) {
		t.Errorf("off dangling symlink: %v", err)
	}
	os.Remove(e.off)
	if _, _, err := e.load(); err != nil {
		t.Errorf("switch removed: %v", err)
	}
}

func TestSettingsSameBytes(t *testing.T) {
	e := newSettingsEnv(t, settingsJSON(""))
	a, _, _ := e.load()
	b, _, _ := e.load()
	if !a.Same(b) {
		t.Error("the same file is not the same")
	}
	os.WriteFile(e.path, []byte(settingsJSON("")+"\n"), 0o644)
	c, _, err := e.load()
	if err != nil {
		t.Fatal(err)
	}
	if a.Same(c) {
		t.Error("a changed file is the same")
	}
}
