//go:build linux

package console

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/fleet/agent"
)

type testRunner struct {
	*runner
	st       *stubs
	lockPath string
}

func newTestRunner(t *testing.T) *testRunner {
	t.Helper()
	st := newStubs(t)
	lock := filepath.Join(t.TempDir(), "infra", "lock")
	g := newGuard(context.Background())
	t.Cleanup(func() { g.cancel() })
	r := &runner{paths: st.paths, infraLock: lock, now: time.Now, g: g, killGrace: 300 * time.Millisecond,
		timeouts: map[string]time.Duration{}}
	return &testRunner{runner: r, st: st, lockPath: lock}
}

// do prepares and runs an action and returns its outcome and its output.
func (r *testRunner) do(t *testing.T, ctx context.Context, name, args string) (outcome, string) {
	t.Helper()
	p, e := r.prepare(name, []byte(args))
	if e != nil {
		t.Fatalf("%s %s: %v", name, args, e)
	}
	var mu sync.Mutex
	var out strings.Builder
	o := r.run(ctx, p, func(s string) {
		mu.Lock()
		out.WriteString(s)
		mu.Unlock()
	}, nil)
	mu.Lock()
	defer mu.Unlock()
	return o, out.String()
}

func TestArgumentValidation(t *testing.T) {
	r := &runner{paths: DefaultPaths()}
	long := func(n int) string { return strings.Repeat("a", n) + ".service" }
	cases := []struct {
		action, args string
		code         string // "" means valid
	}{
		{ActionUnitStatus, `{"unit":"nginx.service"}`, ""},
		{ActionUnitStatus, `{"unit":"user@1000.service"}`, ""},
		{ActionUnitStatus, `{"unit":"sshd.socket"}`, ""},
		{ActionUnitStatus, `{"unit":"x.timer"}`, ""},
		{ActionUnitStatus, `{"unit":"-x.service"}`, codeBadRequest},
		{ActionUnitStatus, `{"unit":"a\\x2d.service"}`, codeBadRequest},
		{ActionUnitStatus, `{"unit":"../x"}`, codeBadRequest},
		{ActionUnitStatus, `{"unit":"x.service; reboot"}`, codeBadRequest},
		{ActionUnitStatus, `{"unit":"x.conf"}`, codeBadRequest},
		{ActionUnitStatus, `{"unit":""}`, codeBadRequest},
		{ActionUnitStatus, `{}`, codeBadRequest},
		{ActionUnitStatus, ``, codeBadRequest},
		{ActionUnitStatus, `{"unit":"` + long(200) + `"}`, ""},
		{ActionUnitStatus, `{"unit":"` + long(201) + `"}`, codeBadRequest},
		{ActionUnitStatus, `{"unit":"a.service","extra":1}`, codeBadRequest},
		{ActionUnitStatus, `{"unit":"a.service"} {}`, codeBadRequest},
		{ActionUnitStatus, `{"unit":5}`, codeBadRequest},
		{ActionUnitStatus, `{"unit":"infra-agent.service"}`, ""}, // looking is fine
		{ActionUnitRestart, `{"unit":"nginx.service"}`, ""},
		{ActionUnitRestart, `{"unit":"infra-agent.service"}`, codeDenied},
		{ActionUnitRestart, `{"unit":"x.timer"}`, codeBadRequest},
		{ActionUnitRestart, `{"unit":"-x.service"}`, codeBadRequest},
		{ActionJournalTail, ``, ""},
		{ActionJournalTail, `null`, ""},
		{ActionJournalTail, `{}`, ""},
		{ActionJournalTail, `{"lines":1}`, ""},
		{ActionJournalTail, `{"lines":1000}`, ""},
		{ActionJournalTail, `{"lines":0}`, codeBadRequest},
		{ActionJournalTail, `{"lines":1001}`, codeBadRequest},
		{ActionJournalTail, `{"lines":-1}`, codeBadRequest},
		{ActionJournalTail, `{"lines":"5"}`, codeBadRequest},
		{ActionJournalTail, `{"lines":1.5}`, codeBadRequest},
		{ActionJournalTail, `{"priority":"err"}`, ""},
		{ActionJournalTail, `{"priority":"7"}`, ""},
		{ActionJournalTail, `{"priority":"8"}`, codeBadRequest},
		{ActionJournalTail, `{"priority":"ERR"}`, codeBadRequest},
		{ActionJournalTail, `{"priority":"err --follow"}`, codeBadRequest},
		{ActionJournalTail, `{"unit":"ssh.service"}`, ""},
		{ActionJournalTail, `{"unit":"--output=json"}`, codeBadRequest},
		{ActionJournalTail, `{"output":"json"}`, codeBadRequest},
		{ActionAptUpdate, `{}`, ""},
		{ActionAptUpdate, `{"x":1}`, codeBadRequest},
		{ActionAptList, ``, ""},
		{ActionAptUpgrade, `{"packages":["a"]}`, codeBadRequest},
		{ActionRepair, `{}`, ""},
		{ActionReboot, `{}`, ""},
		{ActionReboot, `{"force":true}`, codeBadRequest},
		{"unit.stop", `{"unit":"a.service"}`, codeNotFound},
		{"", `{}`, codeNotFound},
	}
	for _, c := range cases {
		t.Run(c.action+" "+c.args, func(t *testing.T) {
			p, e := r.prepare(c.action, []byte(c.args))
			switch {
			case c.code == "" && e != nil:
				t.Fatalf("refused: %v", e)
			case c.code != "" && e == nil:
				t.Fatalf("accepted: %v", p.argv)
			case c.code != "" && e.Code != c.code:
				t.Fatalf("code %q, want %q (%s)", e.Code, c.code, e.Message)
			}
		})
	}
}

func TestActionArgv(t *testing.T) {
	r := newTestRunner(t)
	cases := []struct {
		action, args, prog string
		want               []string
	}{
		{ActionUnitStatus, `{"unit":"nginx.service"}`, "systemctl", []string{"status", "--no-pager", "--full", "--lines=20", "--", "nginx.service"}},
		{ActionUnitRestart, `{"unit":"nginx.service"}`, "systemctl", []string{"restart", "--", "nginx.service"}},
		{ActionJournalTail, `{}`, "journalctl", []string{"--no-pager", "--output=short-iso", "--lines=200"}},
		{ActionJournalTail, `{"lines":5,"unit":"ssh.service","priority":"err"}`, "journalctl",
			[]string{"--no-pager", "--output=short-iso", "--lines=5", "--unit=ssh.service", "--priority=err"}},
		{ActionAptUpdate, `{}`, "apt-get", []string{"--quiet", "-o", "DPkg::Lock::Timeout=120", "update"}},
		{ActionAptList, `{}`, "apt-get", []string{"--simulate", "--quiet", "--with-new-pkgs", "upgrade"}},
		{ActionAptUpgrade, `{}`, "apt-get", []string{"--quiet", "--yes", "--with-new-pkgs", "-o", "DPkg::Lock::Timeout=120",
			"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "upgrade"}},
		{ActionRepair, `{}`, "dpkg", []string{"--configure", "-a", "--force-confdef", "--force-confold"}},
	}
	for _, c := range cases {
		before := len(r.st.calls())
		o, _ := r.do(t, context.Background(), c.action, c.args)
		if !o.ok || o.err != nil {
			t.Fatalf("%s: %+v", c.action, o)
		}
		calls := r.st.calls()
		want := 1
		if c.action == ActionUnitRestart { // the canonical name of the unit is asked for first
			want = 2
			if first := calls[before]; first.Prog != "systemctl" || strings.Join(first.Args, " ") != "show -p Id --value -- nginx.service" {
				t.Errorf("restart: first call %s %q", first.Prog, first.Args)
			}
		}
		if len(calls) != before+want {
			t.Fatalf("%s: %d calls recorded, want %d", c.action, len(calls)-before, want)
		}
		got := calls[len(calls)-1]
		if got.Prog != c.prog || !reflect.DeepEqual(got.Args, c.want) {
			t.Errorf("%s: ran %s %q, want %s %q", c.action, got.Prog, got.Args, c.prog, c.want)
		}
	}
}

func envKeys(m map[string]string) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func TestActionEnvironment(t *testing.T) {
	r := newTestRunner(t)
	t.Setenv("INFRA_AGENT_TOKEN", "must-not-leak")
	t.Setenv("SOPS_AGE_KEY_FILE", "/must/not/leak")
	base := map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "HOME": "/root", "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": ""}
	r.do(t, context.Background(), ActionUnitStatus, `{"unit":"a.service"}`)
	r.do(t, context.Background(), ActionAptUpgrade, `{}`)
	r.do(t, context.Background(), ActionRepair, `{}`)
	calls := r.st.calls()
	if got := calls[0].Env; !reflect.DeepEqual(got, base) {
		t.Errorf("status environment %v, want %v", got, base)
	}
	want := map[string]string{"DEBIAN_FRONTEND": "noninteractive", "APT_LISTCHANGES_FRONTEND": "none", "UCF_FORCE_CONFFOLD": "1", "NEEDRESTART_MODE": "l"}
	for k, v := range base {
		want[k] = v
	}
	for _, i := range []int{1, 2} {
		if got := calls[i].Env; !reflect.DeepEqual(got, want) {
			t.Errorf("%s environment %v, want %v", calls[i].Prog, envKeys(got), envKeys(want))
		}
	}
}

func TestNoShellInterpretation(t *testing.T) {
	r := newTestRunner(t)
	// A name that the validation refuses never reaches a process; a valid one is one argument after "--".
	p, e := r.prepare(ActionUnitStatus, []byte(`{"unit":"$(touch pwned).service"}`))
	if e == nil {
		t.Fatalf("accepted %v", p.argv)
	}
	o, _ := r.do(t, context.Background(), ActionUnitStatus, `{"unit":"a@b.service"}`)
	if !o.ok {
		t.Fatalf("%+v", o)
	}
	args := r.st.calls()[0].Args
	if args[len(args)-2] != "--" || args[len(args)-1] != "a@b.service" {
		t.Errorf("arguments %q: the unit is not last, after --", args)
	}
}

func TestUnitStatusExitCodes(t *testing.T) {
	r := newTestRunner(t)
	for _, c := range []struct {
		exit int
		ok   bool
		code string
	}{{0, true, ""}, {1, true, ""}, {3, true, ""}, {4, false, codeNotFound}, {5, false, codeFailed}} {
		r.st.ctrl("systemctl", "echo status-out; exit "+strconv.Itoa(c.exit))
		o, out := r.do(t, context.Background(), ActionUnitStatus, `{"unit":"a.service"}`)
		if o.ok != c.ok || o.exit != c.exit || (c.code != "" && (o.err == nil || o.err.Code != c.code)) || (c.ok && o.err != nil) {
			t.Errorf("exit %d: %+v", c.exit, o)
		}
		if !strings.Contains(out, "status-out") {
			t.Errorf("exit %d: output %q", c.exit, out)
		}
	}
	// Other actions accept exit 0 only.
	r.st.ctrl("apt-get", "exit 100")
	if o, _ := r.do(t, context.Background(), ActionAptUpdate, `{}`); o.ok || o.err == nil || o.err.Code != codeFailed || o.exit != 100 {
		t.Errorf("apt exit 100: %+v", o)
	}
}

func TestOutputIsCappedAndTheProcessKeepsRunning(t *testing.T) {
	r := newTestRunner(t)
	marker := filepath.Join(t.TempDir(), "finished")
	r.st.ctrl("systemctl", "head -c 300000 /dev/zero | tr '\\0' x; touch "+marker)
	o, out := r.do(t, context.Background(), ActionUnitStatus, `{"unit":"a.service"}`)
	if !o.ok || !o.truncated {
		t.Fatalf("%+v", o)
	}
	if len(out) != 256<<10 {
		t.Errorf("%d bytes of output, want %d", len(out), 256<<10)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("the process was cut off: %v", err)
	}
	// Below the cap nothing is marked.
	r.st.ctrl("systemctl", "echo short")
	if o, _ := r.do(t, context.Background(), ActionUnitStatus, `{"unit":"a.service"}`); o.truncated {
		t.Errorf("truncated without reason")
	}
}

func TestOutputIsValidUTF8(t *testing.T) {
	r := newTestRunner(t)
	r.st.ctrl("systemctl", `printf 'caf\303\251 \377 end\n'`)
	_, out := r.do(t, context.Background(), ActionUnitStatus, `{"unit":"a.service"}`)
	if !strings.HasPrefix(out, "café � end\n") {
		t.Errorf("output %q", out)
	}
	// A character that arrives in two reads is not damaged.
	r.st.ctrl("systemctl", `printf 'a\303'; sleep 0.3; printf '\251b\n'`)
	_, out = r.do(t, context.Background(), ActionUnitStatus, `{"unit":"a.service"}`)
	if !strings.Contains(out, "aéb\n") {
		t.Errorf("output %q", out)
	}
}

func TestTimeoutKillsTheProcessGroup(t *testing.T) {
	r := newTestRunner(t)
	pidFile := filepath.Join(t.TempDir(), "pid")
	// The stub ignores SIGTERM and so does its child: only SIGKILL after the grace time ends them.
	r.st.ctrl("systemctl", "trap '' TERM; sleep 300 & echo $! > "+pidFile+"; wait")
	r.timeouts[ActionUnitStatus] = 3 * time.Second // the stub must have written its pid file before the timeout comes
	start := time.Now()
	o, _ := r.do(t, context.Background(), ActionUnitStatus, `{"unit":"a.service"}`)
	if o.ok || o.err == nil || o.err.Code != codeTimeout || !strings.Contains(o.err.Message, "timed out") {
		t.Fatalf("%+v", o)
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("took %v", d)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(data)))
	waitFor(t, 30*time.Second, "the child of the stub to die", func() bool { return processGone(pid) })
}

func TestRestartTimeoutSaysSystemdCarriesOn(t *testing.T) {
	r := newTestRunner(t)
	// Only the restart hangs: the lookup of the canonical name before it must answer.
	r.st.ctrl("systemctl", `if [ "$1" = restart ]; then sleep 60; fi`)
	r.timeouts[ActionUnitRestart] = 3 * time.Second // long enough for the lookup of the canonical name that comes first
	o, _ := r.do(t, context.Background(), ActionUnitRestart, `{"unit":"a.service"}`)
	if o.err == nil || o.err.Code != codeTimeout || !strings.Contains(o.err.Message, "carries on") {
		t.Fatalf("%+v", o)
	}
}

func TestCancelStopsTheAction(t *testing.T) {
	r := newTestRunner(t)
	r.st.ctrl("journalctl", "sleep 60")
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(200 * time.Millisecond); cancel() }()
	start := time.Now()
	o, _ := r.do(t, ctx, ActionJournalTail, `{}`)
	if o.ok || o.err == nil || o.err.Message != "cancelled" {
		t.Fatalf("%+v", o)
	}
	if time.Since(start) > 30*time.Second {
		t.Error("the action was not stopped")
	}
}

func TestCancellableFlags(t *testing.T) {
	r := &runner{paths: DefaultPaths()}
	for name, want := range map[string]bool{ActionUnitStatus: true, ActionUnitRestart: true, ActionJournalTail: true, ActionAptUpdate: true,
		ActionAptList: true, ActionAptUpgrade: false, ActionRepair: false, ActionReboot: false} {
		args := `{}`
		if name == ActionUnitStatus || name == ActionUnitRestart {
			args = `{"unit":"a.service"}`
		}
		p, e := r.prepare(name, []byte(args))
		if e != nil {
			t.Fatal(e)
		}
		if p.cancellable != want {
			t.Errorf("%s: cancellable %v, want %v", name, p.cancellable, want)
		}
	}
}

func TestMutatingActionsTakeTheInfraLock(t *testing.T) {
	r := &runner{paths: DefaultPaths()}
	for name, want := range map[string]bool{ActionUnitStatus: false, ActionJournalTail: false, ActionAptList: false,
		ActionUnitRestart: true, ActionAptUpdate: true, ActionAptUpgrade: true, ActionRepair: true, ActionReboot: true} {
		args := `{}`
		if name == ActionUnitStatus || name == ActionUnitRestart {
			args = `{"unit":"a.service"}`
		}
		p, e := r.prepare(name, []byte(args))
		if e != nil {
			t.Fatal(e)
		}
		if p.lock != want {
			t.Errorf("%s: lock %v, want %v", name, p.lock, want)
		}
	}
}

func TestMutatingActionRefusedWhileAConfigurationRunHoldsTheLock(t *testing.T) {
	r := newTestRunner(t)
	other, err := agent.LockFile(context.Background(), r.lockPath, 0) // another descriptor, as the apply cycle's
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ action, args string }{{ActionAptUpgrade, `{}`}, {ActionAptUpdate, `{}`}, {ActionRepair, `{}`}, {ActionUnitRestart, `{"unit":"a.service"}`}} {
		o, _ := r.do(t, context.Background(), c.action, c.args)
		if o.ok || o.err == nil || o.err.Code != codeRefused || o.err.Message != "a configuration run is in progress" {
			t.Errorf("%s: %+v", c.action, o)
		}
	}
	if n := len(r.st.calls()); n != 0 {
		t.Errorf("%d programs ran while the lock was held", n)
	}
	// The reboot is refused the same way.
	if _, e := r.lock(context.Background()); e == nil || e.Code != codeRefused {
		t.Errorf("reboot lock: %v", e)
	}
	// Reading is not refused.
	if o, _ := r.do(t, context.Background(), ActionUnitStatus, `{"unit":"a.service"}`); !o.ok {
		t.Errorf("status: %+v", o)
	}
	if o, _ := r.do(t, context.Background(), ActionAptList, `{}`); !o.ok {
		t.Errorf("upgradable: %+v", o)
	}
	other.Close()
	if o, _ := r.do(t, context.Background(), ActionAptUpdate, `{}`); !o.ok {
		t.Errorf("after the lock was let go: %+v", o)
	}
}

func TestLockIsHeldWhileTheActionRuns(t *testing.T) {
	r := newTestRunner(t)
	since := filepath.Join(filepath.Dir(r.lockPath), "lock.since")
	seen := filepath.Join(t.TempDir(), "seen")
	r.st.ctrl("apt-get", "if [ -f '"+since+"' ]; then cat '"+since+"' > "+seen+"; fi")
	fixed := time.Unix(1700000000, 0)
	r.now = func() time.Time { return fixed }
	if o, _ := r.do(t, context.Background(), ActionAptUpgrade, `{}`); !o.ok {
		t.Fatalf("%+v", o)
	}
	data, err := os.ReadFile(seen)
	if err != nil || strings.TrimSpace(string(data)) != "1700000000" {
		t.Errorf("lock.since during the run: %q, %v", data, err)
	}
	if _, err := os.Stat(since); !os.IsNotExist(err) {
		t.Errorf("lock.since is left behind: %v", err)
	}
	// The lock is free again.
	l, err := agent.LockFile(context.Background(), r.lockPath, 0)
	if err != nil {
		t.Fatalf("the lock is still held: %v", err)
	}
	l.Close()
}

func TestUpgradeTimeoutIsBelowTheCycleLockWait(t *testing.T) {
	if !(UpgradeTimeout < agent.DefaultLockTimeout) {
		t.Fatalf("%v is not below %v", UpgradeTimeout, agent.DefaultLockTimeout)
	}
	r := &runner{paths: DefaultPaths()}
	for _, name := range []string{ActionAptUpgrade, ActionRepair} {
		p, _ := r.prepare(name, []byte(`{}`))
		if p.timeout != UpgradeTimeout {
			t.Errorf("%s: timeout %v", name, p.timeout)
		}
	}
}

func TestAptUpgradableResult(t *testing.T) {
	r := newTestRunner(t)
	r.st.ctrl("apt-get", `cat <<'EOF'
Reading package lists...
Inst libc6 [2.35-0ubuntu3.7] (2.35-0ubuntu3.8 Ubuntu:22.04/jammy-updates [amd64])
Conf libc6 (2.35-0ubuntu3.8 Ubuntu:22.04/jammy-updates [amd64])
EOF`)
	o, _ := r.do(t, context.Background(), ActionAptList, `{}`)
	res, _ := o.result.(map[string]any)
	pk, _ := res["packages"].([]upgradable)
	if len(pk) != 1 || pk[0] != (upgradable{"libc6", "2.35-0ubuntu3.7", "2.35-0ubuntu3.8", "Ubuntu:22.04/jammy-updates"}) {
		t.Errorf("result %+v", o.result)
	}
}

func TestEveryActionHasAValidName(t *testing.T) {
	for _, n := range ActionNames() {
		if !actionNameRe.MatchString(n) {
			t.Errorf("%q does not match the action name form", n)
		}
	}
	if len(ActionNames()) != 8 {
		t.Errorf("%d actions", len(ActionNames()))
	}
}

func TestRestartAsksForTheCanonicalNameFirst(t *testing.T) {
	r := newTestRunner(t)
	show := `if [ "$1" = show ]; then %s; fi`
	// An alias of the agent's own unit is refused, and nothing is restarted.
	r.st.ctrl("systemctl", fmt.Sprintf(show, "echo infra-agent.service"))
	o, _ := r.do(t, context.Background(), ActionUnitRestart, `{"unit":"alias.service"}`)
	if o.ok || o.err == nil || o.err.Code != codeDenied {
		t.Errorf("an alias of the agent: %+v", o)
	}
	if calls := r.st.calls(); len(calls) != 1 || strings.Join(calls[0].Args, " ") != "show -p Id --value -- alias.service" {
		t.Errorf("calls %+v", calls)
	}
	// A lookup that fails is a refusal: not knowing which unit it is is no reason to restart it.
	r.st.ctrl("systemctl", fmt.Sprintf(show, "exit 1"))
	o, _ = r.do(t, context.Background(), ActionUnitRestart, `{"unit":"other.service"}`)
	if o.ok || o.err == nil || o.err.Code != codeDenied {
		t.Errorf("a failed lookup: %+v", o)
	}
	if n := len(r.st.calls()); n != 2 {
		t.Errorf("%d calls: the unit was restarted", n)
	}
	// Any other unit is restarted, with the lock held for the restart only.
	r.st.ctrl("systemctl", fmt.Sprintf(show, "echo nginx.service"))
	o, _ = r.do(t, context.Background(), ActionUnitRestart, `{"unit":"web.service"}`)
	if !o.ok {
		t.Errorf("a plain restart: %+v", o)
	}
	calls := r.st.calls()
	if len(calls) != 4 || calls[3].Args[0] != "restart" {
		t.Errorf("calls %+v", calls)
	}
}

// After the console let go of the infra lock it does not take it again at once: a configuration run that waits for the
// lock (it tries a few times a second) gets its turn.
func TestLockIsNotTakenAgainAtOnce(t *testing.T) {
	r := newTestRunner(t)
	r.cool = 4 * time.Second // the checks that the lock is not taken again start when the first action is done
	r.st.ctrl("apt-get", "sleep 1")
	first := make(chan outcome, 1)
	go func() {
		o, _ := r.do(t, context.Background(), ActionAptUpdate, `{}`)
		first <- o
	}()
	waitFor(t, 10*time.Second, "the first action to run", func() bool { return len(r.st.calls()) == 1 })

	// The configuration run waits for the lock.
	type got struct {
		release func()
		err     error
		at      time.Time
	}
	cycle := make(chan got, 1)
	go func() {
		rel, err := agent.HoldInfraLock(context.Background(), r.lockPath, 10*time.Second, time.Now)
		cycle <- got{rel, err, time.Now()}
	}()
	if o := <-first; !o.ok {
		t.Fatalf("first action: %+v", o)
	}
	// The console tries again at once and is refused; the waiting run gets the lock.
	o, _ := r.do(t, context.Background(), ActionAptUpdate, `{}`)
	if o.ok || o.err == nil || o.err.Code != codeRefused || !strings.Contains(o.err.Message, "may be waiting") {
		t.Errorf("second action: %+v", o)
	}
	if n := len(r.st.calls()); n != 1 {
		t.Errorf("%d programs ran", n)
	}
	select {
	case c := <-cycle:
		if c.err != nil {
			t.Fatalf("the waiting run did not get the lock: %v", c.err)
		}
		c.release()
	case <-time.After(60 * time.Second):
		t.Fatal("the waiting run did not get the lock")
	}
	// Reading is not held back, and once the pause is over the lock is available again.
	if o, _ := r.do(t, context.Background(), ActionUnitStatus, `{"unit":"a.service"}`); !o.ok {
		t.Errorf("status: %+v", o)
	}
	time.Sleep(r.cool)
	if o, _ := r.do(t, context.Background(), ActionAptUpdate, `{}`); !o.ok {
		t.Errorf("after the pause: %+v", o)
	}
}
