//go:build linux

package console

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// stubs are shell scripts that stand in for systemctl, journalctl, apt-get and dpkg. Each call appends its arguments
// and environment to one record file, then runs the control snippet of that program (if there is one) and prints a line.
type stubs struct {
	t     *testing.T
	dir   string
	rec   string
	paths Paths
}

const stubScript = `#!/bin/sh
{
  echo "CALL $0"
  for a in "$@"; do printf 'ARG %s\n' "$a"; done
  env | while IFS= read -r l; do printf 'ENV %s\n' "$l"; done
  echo END
} >> '@REC@'
if [ -f '@CTRL@' ]; then . '@CTRL@'; fi
echo "stub @NAME@ ok"
`

func newStubs(t *testing.T) *stubs {
	t.Helper()
	dir := t.TempDir()
	s := &stubs{t: t, dir: dir, rec: filepath.Join(dir, "record")}
	mk := func(name string) string {
		p := filepath.Join(dir, name)
		body := strings.NewReplacer("@REC@", s.rec, "@CTRL@", s.ctrlPath(name), "@NAME@", name).Replace(stubScript)
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	s.paths = Paths{Systemctl: mk("systemctl"), Journalctl: mk("journalctl"), AptGet: mk("apt-get"), Dpkg: mk("dpkg")}
	return s
}

func (s *stubs) ctrlPath(name string) string { return filepath.Join(s.dir, name+".ctrl") }

// ctrl sets the shell snippet that the stub called name runs after it recorded the call.
func (s *stubs) ctrl(name, snippet string) {
	s.t.Helper()
	if err := os.WriteFile(s.ctrlPath(name), []byte(snippet+"\n"), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

// call is one recorded run of a stub.
type call struct {
	Prog string // the base name of the stub
	Args []string
	Env  map[string]string
}

// calls returns the recorded calls, oldest first.
func (s *stubs) calls() []call {
	s.t.Helper()
	f, err := os.Open(s.rec)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		s.t.Fatal(err)
	}
	defer f.Close()
	var out []call
	var cur *call
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "CALL "):
			cur = &call{Prog: filepath.Base(strings.TrimPrefix(line, "CALL ")), Env: map[string]string{}}
		case line == "END":
			out = append(out, *cur)
			cur = nil
		case cur != nil && strings.HasPrefix(line, "ARG "):
			cur.Args = append(cur.Args, strings.TrimPrefix(line, "ARG "))
		case cur != nil && strings.HasPrefix(line, "ENV "):
			k, v, _ := strings.Cut(strings.TrimPrefix(line, "ENV "), "=")
			switch k {
			case "PWD", "OLDPWD", "SHLVL", "_":
			default:
				cur.Env[k] = v
			}
		}
	}
	return out
}

// processGone reports whether pid is gone (a zombie that nobody reaped counts as gone).
func processGone(pid int) bool {
	if err := syscall.Kill(pid, 0); err != nil {
		return true
	}
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	// "pid (comm) S ...": the state follows the last closing parenthesis.
	if i := strings.LastIndexByte(string(data), ')'); i >= 0 && i+2 < len(data) {
		return data[i+2] == 'Z' || data[i+2] == 'X'
	}
	return false
}

// waitFor polls cond for up to d.
func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
