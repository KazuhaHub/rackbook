//go:build linux

package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/kazuhahub/rackbook/internal/fleet/agent"
)

// Names of the actions.
const (
	ActionReboot      = "system.reboot"
	ActionUnitStatus  = "unit.status"
	ActionUnitRestart = "unit.restart"
	ActionJournalTail = "journal.tail"
	ActionAptUpdate   = "apt.update"
	ActionAptList     = "apt.upgradable"
	ActionAptUpgrade  = "apt.upgrade"
	ActionRepair      = "packages.repair"
)

// actionOrder is the order the actions are listed in ready.
var actionOrder = []string{ActionUnitStatus, ActionJournalTail, ActionAptList, ActionUnitRestart, ActionAptUpdate, ActionAptUpgrade, ActionRepair, ActionReboot}

// Paths are the programs the actions run (replaceable so that tests run stubs).
type Paths struct {
	Systemctl, Journalctl, AptGet, Dpkg string
}

// DefaultPaths are the programs of a Debian or Ubuntu host.
func DefaultPaths() Paths {
	return Paths{Systemctl: "/usr/bin/systemctl", Journalctl: "/usr/bin/journalctl", AptGet: "/usr/bin/apt-get", Dpkg: "/usr/bin/dpkg"}
}

// Times of the actions that tests look at.
const (
	// UpgradeTimeout bounds apt.upgrade and packages.repair. Like every action timeout it stays below the 30 minutes
	// that a configuration run waits for the infra lock (agent.DefaultLockTimeout), so that a waiting run never gives up
	// because of the console.
	UpgradeTimeout = 20 * time.Minute

	killGrace = 10 * time.Second
	// pumpGrace is how long the output is read after the process is gone (a child that escaped its group may still hold
	// the pipe).
	pumpGrace = 2 * time.Second

	// StopWait is how long the agent waits for the console after it asked it to stop: an action that cannot be
	// cancelled gets SIGTERM, then SIGKILL after killGrace, its output is read for pumpGrace more, and its result line is
	// written; the rest is a margin.
	StopWait = killGrace + pumpGrace + 3*time.Second
)

var (
	unitAnyRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,199}\.(service|socket|timer|mount|target|path)$`)
	unitServiceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,199}\.service$`)
	priorityRe    = regexp.MustCompile(`^(emerg|alert|crit|err|warning|notice|info|debug|[0-7])$`)

	// deniedRestart is what unit.restart refuses: the agent itself. Restarting it would cut the session and could start
	// an apply. The name in the request is checked first, and systemd's canonical name (an alias resolves to it) before
	// the restart.
	deniedRestart = map[string]bool{"infra-agent.service": true}

	// idLookupTimeout bounds the lookup of a unit's canonical name; idLookupCap is how much of its output is read.
	idLookupTimeout = 10 * time.Second
	idLookupCap     = 4 << 10
)

// plan is one validated action, ready to run.
type plan struct {
	name        string
	argv        []string
	env         []string
	timeout     time.Duration
	outCap      int
	lock        bool
	cancellable bool
	reboot      bool
	// args are the validated arguments (for the audit line).
	args any
	// exitErr turns an exit code into an answer: nil means success. A nil exitErr accepts only 0.
	exitErr func(code int) *wireError
	// result builds the optional result from the (capped) output.
	result func(out []byte) any
	// timeoutNote is added to a timeout answer.
	timeoutNote string
	// pre runs once the lock is held (if the action takes it), before the process starts; an answer from it refuses the
	// action and the lock is let go.
	pre func(ctx context.Context) *wireError
}

var baseEnv = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "HOME=/root", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER="}

// aptEnv is added for the actions that install packages: nothing asks a question, the old version of a changed
// configuration file stays, and Ubuntu's needrestart only lists services (it must never restart infra-agent in the
// middle of an upgrade).
var aptEnv = []string{"DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "UCF_FORCE_CONFFOLD=1", "NEEDRESTART_MODE=l"}

func env(extra ...string) []string {
	return append(append([]string{}, baseEnv...), extra...)
}

// decodeArgs decodes the arguments of an action strictly: an unknown field is a bad request. A missing or null object
// is an empty one.
func decodeArgs(raw json.RawMessage, v any) *wireError {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	if err := decodeStrict(raw, v); err != nil {
		return werr(codeBadRequest, "arguments: "+err.Error())
	}
	return nil
}

type none struct{}

type unitArgs struct {
	Unit string `json:"unit"`
}

type journalArgs struct {
	Lines    *int   `json:"lines,omitempty"`
	Unit     string `json:"unit,omitempty"`
	Priority string `json:"priority,omitempty"`
}

// ActionNames are the names of the actions, in the order ready lists them.
func ActionNames() []string { return append([]string{}, actionOrder...) }

// prepare validates the arguments of an action and builds what to run.
func (r *runner) prepare(name string, raw json.RawMessage) (*plan, *wireError) {
	p := &plan{name: name, env: env(), cancellable: true}
	switch name {
	case ActionReboot:
		var a none
		if e := decodeArgs(raw, &a); e != nil {
			return nil, e
		}
		p.args = a
		p.argv = []string{r.paths.Systemctl, "reboot"}
		p.timeout, p.outCap, p.lock, p.cancellable, p.reboot = 30*time.Second, 16<<10, true, false, true
	case ActionUnitStatus:
		var a unitArgs
		if e := decodeArgs(raw, &a); e != nil {
			return nil, e
		}
		if !unitAnyRe.MatchString(a.Unit) {
			return nil, werr(codeBadRequest, "unit is not a unit name")
		}
		p.args = a
		p.argv = []string{r.paths.Systemctl, "status", "--no-pager", "--full", "--lines=20", "--", a.Unit}
		p.timeout, p.outCap = 30*time.Second, 256<<10
		// systemctl status exits 0 (active), 3 (not running) and 1 or 2 for some inactive states; 4 is "no such unit".
		p.exitErr = func(code int) *wireError {
			switch {
			case code >= 0 && code <= 3:
				return nil
			case code == 4:
				return werr(codeNotFound, "no such unit")
			}
			return werr(codeFailed, fmt.Sprintf("systemctl exited with status %d", code))
		}
	case ActionUnitRestart:
		var a unitArgs
		if e := decodeArgs(raw, &a); e != nil {
			return nil, e
		}
		if !unitServiceRe.MatchString(a.Unit) {
			return nil, werr(codeBadRequest, "unit is not a service name")
		}
		if deniedRestart[a.Unit] {
			return nil, werr(codeDenied, a.Unit+" cannot be restarted from the console")
		}
		p.args = a
		p.argv = []string{r.paths.Systemctl, "restart", "--", a.Unit}
		p.timeout, p.outCap, p.lock = 120*time.Second, 64<<10, true
		p.timeoutNote = "systemd's restart job carries on"
		// The name may be an alias of the agent's own unit: systemd's canonical name decides.
		p.pre = func(ctx context.Context) *wireError { return r.checkRestartable(ctx, a.Unit) }
	case ActionJournalTail:
		var a journalArgs
		if e := decodeArgs(raw, &a); e != nil {
			return nil, e
		}
		lines := 200
		if a.Lines != nil {
			lines = *a.Lines
		}
		if lines < 1 || lines > 1000 {
			return nil, werr(codeBadRequest, "lines must be 1 to 1000")
		}
		a.Lines = &lines
		argv := []string{r.paths.Journalctl, "--no-pager", "--output=short-iso", "--lines=" + strconv.Itoa(lines)}
		if a.Unit != "" {
			if !unitAnyRe.MatchString(a.Unit) {
				return nil, werr(codeBadRequest, "unit is not a unit name")
			}
			argv = append(argv, "--unit="+a.Unit)
		}
		if a.Priority != "" {
			if !priorityRe.MatchString(a.Priority) {
				return nil, werr(codeBadRequest, "priority is not a journal priority")
			}
			argv = append(argv, "--priority="+a.Priority)
		}
		p.args, p.argv = a, argv
		p.timeout, p.outCap = 30*time.Second, 1<<20
	case ActionAptUpdate:
		var a none
		if e := decodeArgs(raw, &a); e != nil {
			return nil, e
		}
		p.args = a
		p.argv = []string{r.paths.AptGet, "--quiet", "-o", "DPkg::Lock::Timeout=120", "update"}
		p.timeout, p.outCap, p.lock = 10*time.Minute, 1<<20, true
	case ActionAptList:
		var a none
		if e := decodeArgs(raw, &a); e != nil {
			return nil, e
		}
		p.args = a
		p.argv = []string{r.paths.AptGet, "--simulate", "--quiet", "--with-new-pkgs", "upgrade"}
		p.timeout, p.outCap = 2*time.Minute, 1<<20
		p.result = func(out []byte) any { return upgradableResult(parseUpgradable(out)) }
	case ActionAptUpgrade:
		var a none
		if e := decodeArgs(raw, &a); e != nil {
			return nil, e
		}
		p.args = a
		p.argv = []string{r.paths.AptGet, "--quiet", "--yes", "--with-new-pkgs", "-o", "DPkg::Lock::Timeout=120",
			"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "upgrade"}
		p.env = env(aptEnv...)
		p.timeout, p.outCap, p.lock, p.cancellable = UpgradeTimeout, 1<<20, true, false
	case ActionRepair:
		var a none
		if e := decodeArgs(raw, &a); e != nil {
			return nil, e
		}
		p.args = a
		p.argv = []string{r.paths.Dpkg, "--configure", "-a", "--force-confdef", "--force-confold"}
		p.env = env(aptEnv...)
		p.timeout, p.outCap, p.lock, p.cancellable = UpgradeTimeout, 1<<20, true, false
	default:
		return nil, werr(codeNotFound, "no such action")
	}
	if o, ok := r.timeouts[name]; ok {
		p.timeout = o
	}
	return p, nil
}

// outcome is how an action ended.
type outcome struct {
	ok        bool
	exit      int
	took      time.Duration
	truncated bool
	result    any
	err       *wireError
}

// runner runs actions: the process, its limits, and the infra lock.
type runner struct {
	paths     Paths
	infraLock string
	now       func() time.Time
	g         *guard

	// locks is shared by the runners of all sessions of one console: what the console holds, and when it last let go.
	locks     *lockState
	locksOnce sync.Once
	// cool is how long after the console let go of the infra lock it refuses to take it again (zero: no pause). A
	// configuration run polls for the lock a few times a second, and two console actions in a row could keep it out.
	cool time.Duration
	// rebootHold is how long the lock of a reboot is kept once systemctl reboot returned (zero: the default).
	rebootHold time.Duration

	// For tests: shorter limits, and a function called before an action runs.
	timeouts  map[string]time.Duration
	killGrace time.Duration
	hook      func(name string)
}

// Defaults of the runner.
const (
	// DefaultLockCool is the pause after the console let go of the infra lock.
	DefaultLockCool = 2 * time.Second
	// DefaultRebootHold is how long a reboot keeps the infra lock when the host does not go down.
	DefaultRebootHold = 10 * time.Minute
)

// lockState is what the console knows about its own use of the infra lock, across sessions.
type lockState struct {
	mu   sync.Mutex
	held int
	last time.Time
}

func (r *runner) lockState() *lockState {
	r.locksOnce.Do(func() {
		if r.locks == nil {
			r.locks = &lockState{}
		}
	})
	return r.locks
}

func (r *runner) rebootWait() time.Duration {
	if r.rebootHold > 0 {
		return r.rebootHold
	}
	return DefaultRebootHold
}

func (r *runner) grace() time.Duration {
	if r.killGrace > 0 {
		return r.killGrace
	}
	return killGrace
}

// lock takes the infra lock without waiting: an apply that holds it is a reason to refuse (there is no override). It
// also refuses for a moment after the console let go of the lock, so that a waiting configuration run gets its turn.
// release may be called more than once.
func (r *runner) lock(ctx context.Context) (release func(), e *wireError) {
	ls := r.lockState()
	ls.mu.Lock()
	if r.cool > 0 && ls.held == 0 && !ls.last.IsZero() && time.Since(ls.last) < r.cool {
		ls.mu.Unlock()
		return nil, werr(codeRefused, "the infra lock was let go a moment ago; a configuration run may be waiting for it, try again in a few seconds")
	}
	ls.mu.Unlock()
	rel, err := agent.HoldInfraLock(ctx, r.infraLock, 0, r.now)
	if err != nil {
		if errors.Is(err, agent.ErrLockTimeout) {
			ls.mu.Lock()
			mine := ls.held > 0
			ls.mu.Unlock()
			if mine {
				return nil, werr(codeRefused, "another console action is still running")
			}
			return nil, werr(codeRefused, "a configuration run is in progress")
		}
		return nil, werr(codeInternal, "cannot take the infra lock")
	}
	ls.mu.Lock()
	ls.held++
	ls.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			rel()
			ls.mu.Lock()
			ls.held--
			ls.last = time.Now()
			ls.mu.Unlock()
		})
	}, nil
}

// run takes the lock (for an action that needs it) and runs the process; the lock is let go as soon as the process has
// ended, whether or not its output was delivered. A reboot is not run here: the session does its steps in order. gone
// is closed when the connection to the peer is dead (nil: never).
func (r *runner) run(ctx context.Context, p *plan, emit func(string), gone <-chan struct{}) outcome {
	if r.hook != nil {
		r.hook(p.name)
	}
	// The lock comes first: while a configuration run holds it nothing at all runs, not even the lookup of pre. The
	// lock is let go again when pre refuses.
	var release func()
	if p.lock {
		var e *wireError
		release, e = r.lock(ctx)
		if e != nil {
			return outcome{exit: -1, err: e}
		}
		defer release()
	}
	if p.pre != nil {
		if e := p.pre(ctx); e != nil {
			return outcome{exit: -1, err: e}
		}
	}
	return r.exec(ctx, p, emit, release, gone)
}

// checkRestartable refuses a unit that systemd knows as the agent's own service, whatever name it was asked for by. It
// also refuses when the name cannot be resolved: not knowing is not a reason to restart.
func (r *runner) checkRestartable(ctx context.Context, unit string) *wireError {
	q := &plan{name: "unit.id", env: env(), timeout: idLookupTimeout, outCap: idLookupCap,
		argv:   []string{r.paths.Systemctl, "show", "-p", "Id", "--value", "--", unit},
		result: func(out []byte) any { return string(out) }}
	o := r.exec(ctx, q, func(string) {}, nil, nil)
	if ctx.Err() != nil {
		return werr(codeFailed, "cancelled")
	}
	text, _ := o.result.(string)
	if !o.ok || strings.TrimSpace(text) == "" {
		return werr(codeDenied, "cannot tell which unit "+unit+" is, so it is not restarted")
	}
	for _, line := range strings.Split(text, "\n") {
		if deniedRestart[strings.TrimSpace(line)] {
			return werr(codeDenied, unit+" is the agent's own service and cannot be restarted from the console")
		}
	}
	return nil
}

// killGroup sends sig to a process group, unless the group no longer exists (the id might belong to something new).
func killGroup(pgid int, sig syscall.Signal) {
	if err := syscall.Kill(-pgid, 0); errors.Is(err, syscall.ESRCH) {
		return
	}
	_ = syscall.Kill(-pgid, sig)
}

// exec runs the process of p: no shell, its own process group, no input, a clean environment, stdout and stderr in one
// pipe. Output beyond the cap is read and dropped. On timeout or cancel the group gets SIGTERM, and SIGKILL after the
// grace time. afterWait (if set) is called as soon as the process has been waited for, before the rest of its output is
// delivered. gone is closed when nobody is left to receive output (the connection is dead): exec then stops waiting for
// the output and drops what is left; the process itself is always waited for.
func (r *runner) exec(ctx context.Context, p *plan, emit func(string), afterWait func(), gone <-chan struct{}) outcome {
	started := time.Now()
	finish := func(o outcome) outcome {
		o.took = time.Since(started)
		return o
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return finish(outcome{exit: -1, err: werr(codeInternal, "cannot make a pipe")})
	}
	cmd := exec.Command(p.argv[0], p.argv[1:]...)
	cmd.Env = p.env
	cmd.Dir = "/"
	cmd.Stdin = nil
	cmd.Stdout, cmd.Stderr = pw, pw
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		pw.Close()
		pr.Close()
		return finish(outcome{exit: -1, err: werr(codeFailed, "cannot start "+p.argv[0])})
	}
	pw.Close()
	pgid := cmd.Process.Pid

	tctx, tcancel := context.WithTimeout(ctx, p.timeout)
	defer tcancel()
	exited := make(chan struct{})
	var killedByUs atomic.Bool
	goSafe(r.g, func() {
		select {
		case <-exited:
			return
		case <-tctx.Done():
		}
		killedByUs.Store(true)
		killGroup(pgid, syscall.SIGTERM)
		t := time.NewTimer(r.grace())
		defer t.Stop()
		select {
		case <-exited:
		case <-t.C:
			killGroup(pgid, syscall.SIGKILL)
		}
	})

	var (
		kept      bytes.Buffer
		truncated bool
		pumped    = make(chan struct{})
	)
	goSafe(r.g, func() {
		defer close(pumped)
		truncated = pump(pr, p.outCap, &kept, emit)
	})
	waitErr := cmd.Wait()
	close(exited)
	if afterWait != nil {
		afterWait()
	}
	select {
	case <-pumped:
	case <-time.After(pumpGrace):
	}
	pr.Close() // the read ends, unless it is stuck in emit
	allRead := true
	select {
	case <-pumped:
	default:
		select {
		case <-pumped:
		case <-gone:
			allRead = false
		}
	}

	exit := cmd.ProcessState.ExitCode()
	o := outcome{exit: exit}
	if allRead { // truncated and kept belong to the pump until it has ended
		o.truncated = truncated
	}
	switch {
	case ctx.Err() != nil:
		o.err = werr(codeFailed, "cancelled")
	case killedByUs.Load():
		msg := "timed out after " + p.timeout.String()
		if p.timeoutNote != "" {
			msg += "; " + p.timeoutNote
		}
		o.err = werr(codeTimeout, msg)
	case waitErr == nil:
		o.ok = true
	case p.exitErr != nil:
		o.err = p.exitErr(exit)
		o.ok = o.err == nil
	default:
		o.err = werr(codeFailed, fmt.Sprintf("%s exited with status %d", baseName(p.argv[0]), exit))
	}
	if o.ok && p.result != nil && allRead {
		o.result = p.result(kept.Bytes())
	}
	return finish(o)
}

func baseName(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// pump reads the process's output and hands it to emit as it comes, in valid UTF-8 chunks of at most outputChunk bytes
// (after invalid bytes were replaced by U+FFFD, which is longer). At most limit bytes of the process's output are
// passed on (and kept); the rest is read and dropped, and the result is true.
func pump(r *os.File, limit int, keep *bytes.Buffer, emit func(string)) (truncated bool) {
	buf := make([]byte, outputChunk-4)
	var carry []byte
	total := 0
	pass := func(b []byte) {
		if total+len(b) > limit {
			b = b[:limit-total]
			truncated = true
		}
		total += len(b)
		if len(b) == 0 {
			return
		}
		keep.Write(b)
		str := strings.ToValidUTF8(string(b), "�")
		for len(str) > outputChunk {
			cut := outputChunk
			for cut > 0 && !utf8.RuneStart(str[cut]) {
				cut--
			}
			emit(str[:cut])
			str = str[cut:]
		}
		emit(str)
	}
	for {
		n, err := r.Read(buf)
		data := append(carry, buf[:n]...)
		carry = nil
		if err == nil {
			if cut := incompleteTail(data); cut > 0 {
				carry = append([]byte{}, data[len(data)-cut:]...)
				data = data[:len(data)-cut]
			}
		}
		if len(data) > 0 {
			if total >= limit {
				truncated = true
			} else {
				pass(data)
			}
		}
		if err != nil {
			return truncated
		}
	}
}

// incompleteTail is the number of bytes at the end of b that start a UTF-8 sequence that is not complete yet.
func incompleteTail(b []byte) int {
	for i := len(b) - 1; i >= 0 && i >= len(b)-3; i-- {
		if utf8.RuneStart(b[i]) {
			if utf8.FullRune(b[i:]) {
				return 0
			}
			return len(b) - i
		}
	}
	return 0
}
