//go:build linux

package console

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/fleet/agent"
)

// fastTiming shortens every wait of the console.
func fastTiming() timing {
	return timing{
		offWait: 100 * time.Millisecond, gap: 50 * time.Millisecond,
		errMin: 100 * time.Millisecond, errMax: 400 * time.Millisecond,
		failMin: 150 * time.Millisecond, failMax: 600 * time.Millisecond,
		noConsoleMin: 5 * time.Second, noConsoleMax: 5 * time.Second, faultWait: 200 * time.Millisecond,
		// The waits that guard a step of a slow runner are long (they cost nothing when it is not slow); the pauses between two
		// passes are short, because the tests need many of them.
		handshake: 15 * time.Second, authWait: 10 * time.Second, settings: 100 * time.Millisecond,
		witness: 15 * time.Second, witnessRetry: 100 * time.Millisecond, watchdog: 15 * time.Second,
	}
}

// logCapture installs a default logger that records everything, for the length of the test.
func logCapture(t *testing.T, level slog.Level) *syncBuf {
	t.Helper()
	buf := &syncBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: level})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return buf
}

func (s *syncBuf) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// runEnv is the console's loop under test, with a fake hub and a fake Rackbook.
type runEnv struct {
	t      *testing.T
	st     *stubs
	rb     *fakeRB
	hub    *fakeHub
	se     settingsEnv
	audit  *syncBuf
	opts   Options
	tune   *tuning
	cancel context.CancelFunc
	done   <-chan struct{}
}

func newRunEnv(t *testing.T, writeSettings bool) *runEnv {
	t.Helper()
	asOwner(t)
	id, rec := newHostIdentity(t)
	rb := newFakeRB(t, id, rec)
	hub := newFakeHub(t, rec)
	dir := t.TempDir()
	se := settingsEnv{dir: dir, path: filepath.Join(dir, "console.json"), off: filepath.Join(dir, "console.off")}
	e := &runEnv{t: t, st: newStubs(t), rb: rb, hub: hub, se: se, audit: &syncBuf{}}
	if writeSettings {
		e.writeSettings()
	}
	e.tune = &tuning{timing: fastTiming(), killGrace: 300 * time.Millisecond, timeouts: map[string]time.Duration{}}
	e.opts = Options{Host: testHost, Hubs: []string{hub.URL}, Pins: []string{hub.Pin}, ID: id, InfraLock: filepath.Join(dir, "infra", "lock"),
		SettingsPath: se.path, OffPath: se.off, Paths: e.st.paths, Audit: slog.New(slog.NewJSONHandler(e.audit, nil)), tune: e.tune}
	return e
}

func (e *runEnv) writeSettings() {
	content := fmt.Sprintf(`{"apiVersion":"v1","host":%q,"hub":%q,"rackbookKeys":[%q],"capabilities":["actions"]}`, testHost, e.hub.URL, e.rb.pin)
	if err := os.WriteFile(e.se.path, []byte(content), 0o644); err != nil {
		e.t.Fatal(err)
	}
	os.Chmod(e.se.path, 0o644)
}

func (e *runEnv) start() {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.done = Start(ctx, e.opts)
	e.t.Cleanup(e.stop)
}

func (e *runEnv) stop() {
	e.cancel()
	select {
	case <-e.done:
	case <-time.After(30 * time.Second):
		e.t.Error("the console did not stop")
	}
}

func (e *runEnv) attachCount() int {
	return len(e.hub.attachList())
}

// nextSession waits for the hub to pair and does the TLS handshake as Rackbook.
func (e *runEnv) nextSession(streams <-chan *pairedStream) (*rbSide, *pairedStream) {
	e.t.Helper()
	select {
	case ps := <-streams:
		side, err := e.rb.accept(ps.Conn(), rbOptions{})
		if err != nil {
			e.t.Fatalf("handshake: %v", err)
		}
		return side, ps
	case <-time.After(60 * time.Second):
		e.t.Fatal("the agent did not attach")
		return nil, nil
	}
}

func TestRunWithoutConsoleJSONNeverCallsAHub(t *testing.T) {
	logs := logCapture(t, slog.LevelDebug)
	e := newRunEnv(t, false)
	e.start()
	// The loop has run once when it has said why it is off; then it is given time to do the wrong thing (several passes: the
	// pause between two is 100 ms). A slow runner makes that time less useful, never the test fail.
	waitFor(t, 30*time.Second, "the console to say that it is off", func() bool { return strings.Contains(logs.text(), "console.json is missing") })
	time.Sleep(500 * time.Millisecond)
	e.stop()
	if rs := e.hub.requestList(); len(rs) != 0 {
		t.Errorf("%d requests: %v", len(rs), rs)
	}
	// The journal of such a host stays as it is: only debug lines, and each reason once.
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(logs.text()), "\n") {
		if l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "level=DEBUG") || !strings.Contains(lines[0], "console.json is missing") {
		t.Errorf("log lines %q", lines)
	}
}

func TestRunWithoutConsoleJSONLogsNothingAtInfo(t *testing.T) {
	logs := logCapture(t, slog.LevelInfo)
	e := newRunEnv(t, false)
	os.WriteFile(e.se.off, nil, 0o644) // a switch without a console.json is a host without a console
	e.start()
	// Nothing is logged, so there is nothing to wait for: the pause lets several passes (100 ms apart) run. A slow runner makes
	// it less useful, never the test fail.
	time.Sleep(500 * time.Millisecond)
	e.stop()
	if txt := logs.text(); txt != "" {
		t.Errorf("log output: %q", txt)
	}
	if len(e.audit.lines(t)) != 0 {
		t.Error("audit output")
	}
}

func TestRunInvalidSettingsAreLoggedOncePerReason(t *testing.T) {
	logs := logCapture(t, slog.LevelInfo)
	e := newRunEnv(t, false)
	os.WriteFile(e.se.path, []byte(`{"apiVersion":"v1"}`), 0o644)
	os.Chmod(e.se.path, 0o644)
	e.start()
	waitFor(t, 30*time.Second, "the first warning", func() bool { return strings.Count(logs.text(), "console is off") >= 1 })
	time.Sleep(500 * time.Millisecond) // several passes: the same reason is not logged again
	if n := strings.Count(logs.text(), "console is off"); n != 1 {
		t.Errorf("%d warnings: %s", n, logs.text())
	}
	os.WriteFile(e.se.path, []byte(`{"apiVersion":"v2"}`), 0o644) // another reason: logged again
	waitFor(t, 30*time.Second, "the second warning", func() bool { return strings.Count(logs.text(), "console is off") >= 2 })
	time.Sleep(500 * time.Millisecond)
	e.stop()
	if n := strings.Count(logs.text(), "console is off"); n != 2 {
		t.Errorf("%d warnings: %s", n, logs.text())
	}
	if !strings.Contains(logs.text(), "level=WARN") || len(e.hub.requestList()) != 0 {
		t.Errorf("%s / %v", logs.text(), e.hub.requestList())
	}
}

// waitEnded waits until n sessions have ended because the other side asked for it, not because the connection was lost. The audit line
// is written after the stream is closed.
func (e *runEnv) waitEnded(n int) {
	e.t.Helper()
	waitFor(e.t, 10*time.Second, "the audit line of a session that was ended", func() bool {
		ended := 0
		for _, l := range e.audit.events(e.t, "end") {
			if l["reason"] == "ended by rackbook" {
				ended++
			}
		}
		return ended >= n
	})
}

func TestRunSessionEndToEnd(t *testing.T) {
	e := newRunEnv(t, true)
	streams := e.hub.pairWith(strings.Repeat("0f", 16))
	e.start()
	s, ps := e.nextSession(streams)
	ready := s.open(testHost, "alice@example.org", "ref-1")
	if ready["session"] != strings.Repeat("0f", 16) {
		t.Errorf("ready %v", ready)
	}
	if r := s.doAction(1, ActionUnitRestart, map[string]any{"unit": "nginx.service"}); r.Done["ok"] != true {
		t.Errorf("%+v", r)
	}
	if r := s.doAction(2, ActionJournalTail, map[string]any{"lines": 3}); r.Done["ok"] != true {
		t.Errorf("%+v", r)
	}
	s.sendEnd(map[string]any{"reason": "done"})
	s.expectEOF()
	ps.close()
	e.waitEnded(1)

	calls := e.st.calls()
	// systemctl twice (the canonical name of the unit, then the restart), then journalctl.
	if len(calls) != 3 || calls[0].Prog != "systemctl" || calls[1].Prog != "systemctl" || calls[2].Prog != "journalctl" {
		t.Errorf("calls %+v", calls)
	}
	if evs := e.hub.waitEvents(2); len(evs) != 2 {
		t.Errorf("events %v", evs)
	}
	a := e.hub.attachList()[0]
	if a.Proto != 2 || len(a.Nonce) != 64 {
		t.Errorf("attach %+v", a)
	}
	// The agent listens again after the session.
	s2, ps2 := e.nextSession(streams)
	s2.open(testHost, "bob@example.org", "ref-2")
	s2.sendEnd(nil)
	s2.expectEOF()
	ps2.close()
	e.waitEnded(2)
	if l := e.audit.events(t, "start"); len(l) != 2 || l[1]["who"] != "bob@example.org" {
		t.Errorf("start lines %v", l)
	}
}

func TestRunAttachesAgainAfterANoContent(t *testing.T) {
	e := newRunEnv(t, true)
	e.start()
	waitFor(t, 10*time.Second, "three attaches", func() bool { return e.attachCount() >= 3 })
	e.stop()
	if c := e.hub.challengeCount(); c < e.attachCount() {
		t.Errorf("%d challenges for %d attaches: a nonce is used once", c, e.attachCount())
	}
}

func gaps(ts []attachInfo) []time.Duration {
	var out []time.Duration
	for i := 1; i < len(ts); i++ {
		out = append(out, ts[i].At.Sub(ts[i-1].At))
	}
	return out
}

// The backoff tests measure the time between two attaches at the hub, which is the wait plus the round trips of the challenge and
// the attach. The waits are chosen so that a step of the backoff (a doubling) is far larger than what a slow runner adds to a
// gap, and the bounds leave room for that: the test shows that the wait grows and stops growing, not how fast the machine is.
func TestRunBacksOffAfterErrors(t *testing.T) {
	e := newRunEnv(t, true)
	e.tune.timing.errMin, e.tune.timing.errMax = 300*time.Millisecond, 1200*time.Millisecond // waits of 300, 600, 1200, 1200 ms
	e.hub.setAttachFn(func(w http.ResponseWriter, r *http.Request) { errJSON(w, http.StatusInternalServerError, "internal") })
	logCapture(t, slog.LevelError)
	e.start()
	waitFor(t, 60*time.Second, "five attaches", func() bool { return e.attachCount() >= 5 })
	e.stop()
	gs := gaps(e.hub.attachList())
	if gs[1] <= gs[0] {
		t.Errorf("the second wait (%v) is not longer than the first (%v)", gs[1], gs[0])
	}
	for _, g := range gs {
		if g < 250*time.Millisecond || g > 1320*time.Millisecond+10*time.Second {
			t.Errorf("gap %v out of range: %v", g, gs)
		}
	}
	if gs[len(gs)-1] < 1000*time.Millisecond {
		t.Errorf("the backoff did not grow to its maximum: %v", gs)
	}
}

func TestRunLeavesAnOldHubAloneForAWhile(t *testing.T) {
	e := newRunEnv(t, true)
	e.hub.setNoConsole(true)
	logs := logCapture(t, slog.LevelInfo)
	e.start()
	waitFor(t, 30*time.Second, "the first attach", func() bool { return e.hub.countRequests("/v1/console/attach/") >= 1 })
	waitFor(t, 30*time.Second, "the console to leave the hub alone", func() bool { return strings.Contains(logs.text(), "no console endpoints") })
	// The hub is left alone for noConsoleMin (5 s here); the pause lets many passes (100 ms apart) go by. A slow runner makes it
	// less useful, never the test fail.
	time.Sleep(800 * time.Millisecond)
	if n := e.hub.countRequests("/v1/console/attach/"); n != 1 {
		t.Errorf("%d attaches", n)
	}
	e.stop()
	if !strings.Contains(logs.text(), "no console endpoints") {
		t.Errorf("log: %s", logs.text())
	}
}

func TestRunSuspensionEnds(t *testing.T) {
	e := newRunEnv(t, true)
	e.tune.timing.noConsoleMin, e.tune.timing.noConsoleMax = 400*time.Millisecond, 400*time.Millisecond
	e.hub.setNoConsole(true)
	e.start()
	waitFor(t, 30*time.Second, "the first attach", func() bool { return e.hub.countRequests("/v1/console/attach/") >= 1 })
	waitFor(t, 30*time.Second, "the second attach", func() bool { return e.hub.countRequests("/v1/console/attach/") >= 2 })
}

// A hub without console endpoints is asked again soon at first and then less and less often, and the agent listens as soon as
// the hub has them: a hub that gets its console a moment after this machine got its console.json is not an hour away.
func TestRunAHubWithoutEndpointsIsAskedLessOftenAndFoundWhenItHasThem(t *testing.T) {
	e := newRunEnv(t, true)
	e.tune.timing.noConsoleMin, e.tune.timing.noConsoleMax = 300*time.Millisecond, 1200*time.Millisecond // waits of 300, 600, 1200, 1200 ms
	e.hub.setNoConsole(true)
	logs := logCapture(t, slog.LevelInfo)
	e.start()
	waitFor(t, 60*time.Second, "four refusals", func() bool { return strings.Count(logs.text(), "no console endpoints") >= 4 })
	var waits []string
	for _, l := range strings.Split(logs.text(), "\n") {
		if i := strings.Index(l, " for="); strings.Contains(l, "no console endpoints") && i >= 0 {
			waits = append(waits, strings.Fields(l[i+5:])[0])
		}
	}
	if got := strings.Join(waits[:4], ","); got != "300ms,600ms,1.2s,1.2s" {
		t.Errorf("waits %s", got)
	}
	// The hub gets its console: it accepts the next attach, and the count starts again.
	e.hub.setNoConsole(false)
	before := e.hub.countRequests("/v1/console/attach/")
	waitFor(t, 60*time.Second, "an attach that the hub accepts", func() bool { return e.hub.countRequests("/v1/console/attach/") > before })
	refusalLines := func() (out []string) {
		for _, l := range strings.Split(logs.text(), "\n") {
			if strings.Contains(l, "no console endpoints") {
				out = append(out, l)
			}
		}
		return out
	}
	refusals := len(refusalLines())
	e.hub.setNoConsole(true)
	waitFor(t, 60*time.Second, "the next refusal", func() bool { return len(refusalLines()) > refusals })
	// the first refusal after the accepted attach, whatever a slow runner let follow it
	if next := refusalLines()[refusals]; !strings.Contains(next, "for=300ms") {
		t.Errorf("the wait did not start again: %s", next)
	}
}

func TestRunFailedSessionsBackOff(t *testing.T) {
	e := newRunEnv(t, true)
	e.tune.timing.failMin, e.tune.timing.failMax = 400*time.Millisecond, 1600*time.Millisecond // waits of 400, 800, 1600 ms
	streams := e.hub.pairWith(strings.Repeat("ab", 16))
	logCapture(t, slog.LevelError)
	e.start()
	// A hub that pairs at once with something that is not Rackbook, in a loop.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case ps := <-streams:
				ps.w.Write([]byte("garbage that is not a TLS handshake\n"))
				ps.flush()
				ps.close()
			case <-stop:
				return
			}
		}
	}()
	waitFor(t, 60*time.Second, "four pairings", func() bool { return e.attachCount() >= 4 })
	e.stop()
	gs := gaps(e.hub.attachList())
	if gs[1] <= gs[0] || gs[2] <= gs[1]*9/10 {
		t.Errorf("the waits do not grow: %v", gs)
	}
	for _, g := range gs {
		if g < 100*time.Millisecond {
			t.Errorf("a pairing followed the last one after only %v: %v", g, gs)
		}
	}
	// Each failure is audited and told to the hub.
	if n := len(e.audit.events(t, "refused")); n < 3 {
		t.Errorf("%d refused lines", n)
	}
	waitFor(t, 30*time.Second, "refused events", func() bool {
		n := 0
		for _, k := range e.hub.eventKinds() {
			if k == "refused" {
				n++
			}
		}
		return n >= 3
	})
}

func TestRunStopsListeningAfterAReboot(t *testing.T) {
	e := newRunEnv(t, true)
	streams := e.hub.pairWith(strings.Repeat("cd", 16))
	e.start()
	s, ps := e.nextSession(streams)
	s.open(testHost, "alice@example.org", "r")
	s.run(1, ActionReboot, nil)
	if r := s.collect(1); r.Done["ok"] != true {
		t.Fatalf("%+v", r.Done)
	}
	s.drain()
	ps.close()
	time.Sleep(300 * time.Millisecond)
	n := e.attachCount()
	time.Sleep(700 * time.Millisecond)
	if m := e.attachCount(); m != n {
		t.Errorf("the agent attached again while the host is going down: %d -> %d", n, m)
	}
}

// A host that is still up after systemctl reboot does not leave the console deaf forever: after the hold it listens
// again.
func TestRunListensAgainWhenTheHostDoesNotGoDown(t *testing.T) {
	logCapture(t, slog.LevelError)
	e := newRunEnv(t, true)
	// The hold is long enough for the test to look at the agent while it is still on: the checks below start when the reboot is
	// done, and a runner that is slow for a second must not let the hold end before them.
	e.tune.timing.rebootHold = 4 * time.Second
	streams := e.hub.pairWith(strings.Repeat("ce", 16))
	e.start()
	s, ps := e.nextSession(streams)
	s.open(testHost, "alice@example.org", "r")
	s.run(1, ActionReboot, nil)
	if r := s.collect(1); r.Done["ok"] != true {
		t.Fatalf("%+v", r.Done)
	}
	s.drain()
	ps.close()
	time.Sleep(200 * time.Millisecond)
	n := e.attachCount()
	time.Sleep(300 * time.Millisecond)
	if m := e.attachCount(); m != n {
		t.Errorf("the agent attached again during the hold: %d -> %d", n, m)
	}
	waitFor(t, 60*time.Second, "the agent to listen again", func() bool { return e.attachCount() > n })
	// And the lock is free again for a configuration run.
	l, err := agent.LockFile(context.Background(), e.opts.InfraLock, 0)
	if err != nil {
		t.Fatalf("the lock is still held: %v", err)
	}
	l.Close()
}

// A 204 that comes long before the hold is over is not an answer to ask again at once for.
func TestRunBacksOffAfterAnEarlyNoContent(t *testing.T) {
	logCapture(t, slog.LevelError)
	e := newRunEnv(t, true)
	e.tune.timing.shortHold = 5 * time.Second                                                    // the fake hub answers 204 at once
	e.tune.timing.shortMin, e.tune.timing.shortMax = 400*time.Millisecond, 1600*time.Millisecond // waits of 400, 800, 1600 ms
	e.start()
	waitFor(t, 60*time.Second, "four attaches", func() bool { return e.attachCount() >= 4 })
	e.stop()
	gs := gaps(e.hub.attachList())
	if gs[0] < 350*time.Millisecond || gs[1] <= gs[0] || gs[2] <= gs[1]*9/10 {
		t.Errorf("the waits do not grow: %v", gs)
	}
	for _, g := range gs {
		if g > 1760*time.Millisecond+10*time.Second {
			t.Errorf("a wait of %v is above the maximum: %v", g, gs)
		}
	}
}

// A normal hold (a 204 after the whole wait) is followed by the short gap, and resets the backoff.
func TestRunNormalHoldIsNotBackedOff(t *testing.T) {
	e := newRunEnv(t, true)
	e.tune.timing.shortHold = 200 * time.Millisecond
	e.tune.timing.shortMin, e.tune.timing.shortMax = 10*time.Second, 20*time.Second // what a backoff would wait: far above the bound below
	e.hub.setAttachFn(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(300 * time.Millisecond): // the hub's hold
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		}
	})
	e.start()
	waitFor(t, 60*time.Second, "four attaches", func() bool { return e.attachCount() >= 4 })
	e.stop()
	for _, g := range gaps(e.hub.attachList()) {
		if g > 5*time.Second {
			t.Errorf("a wait of %v after a normal hold", g)
		}
	}
}

func TestRunPanicIsRecoveredAndTheLoopGoesOn(t *testing.T) {
	logs := logCapture(t, slog.LevelError)
	e := newRunEnv(t, true)
	first := true
	e.tune.hook = func(name string) {
		if first {
			first = false
			panic("forced fault in an action")
		}
	}
	streams := e.hub.pairWith(strings.Repeat("ee", 16))
	e.start()
	s, ps := e.nextSession(streams)
	s.open(testHost, "alice@example.org", "r")
	s.run(1, ActionUnitStatus, map[string]any{"unit": "a.service"})
	s.drain()
	ps.close()
	// The agent attaches again, after the fault wait, and the next action works.
	s2, ps2 := e.nextSession(streams)
	s2.open(testHost, "alice@example.org", "r")
	if r := s2.doAction(1, ActionAptList, nil); r.Done["ok"] != true {
		t.Errorf("%+v", r.Done)
	}
	s2.sendEnd(nil)
	s2.expectEOF()
	ps2.close()
	e.waitEnded(1)
	if !strings.Contains(logs.text(), "console stopped by a fault") || !strings.Contains(logs.text(), "level=ERROR") {
		t.Errorf("log: %s", logs.text())
	}
}

func TestRunReadsTheSettingsAgainBeforeEveryAttach(t *testing.T) {
	logs := logCapture(t, slog.LevelWarn)
	e := newRunEnv(t, true)
	e.start()
	waitFor(t, 30*time.Second, "an attach", func() bool { return e.attachCount() >= 2 })
	// The off switch: no more attaches. An attach that was on its way when the file was written still comes; the loop has read
	// the settings again, and so has none on its way, once it has said that it is off.
	os.WriteFile(e.se.off, nil, 0o644)
	waitFor(t, 30*time.Second, "the console to see console.off", func() bool { return strings.Count(logs.text(), "console is off") >= 1 })
	n := e.attachCount()
	time.Sleep(600 * time.Millisecond) // several passes (100 ms apart): none attaches
	if m := e.attachCount(); m != n {
		t.Errorf("attached with console.off present: %d -> %d", n, m)
	}
	os.Remove(e.se.off)
	waitFor(t, 30*time.Second, "attaching again", func() bool { return e.attachCount() > n })
	// A settings file that became invalid: the reason is a new one, and it is logged again.
	os.WriteFile(e.se.path, []byte("{}"), 0o644)
	waitFor(t, 30*time.Second, "the console to see the invalid settings", func() bool { return strings.Count(logs.text(), "console is off") >= 2 })
	n = e.attachCount()
	time.Sleep(600 * time.Millisecond)
	if m := e.attachCount(); m != n {
		t.Errorf("attached with invalid settings: %d -> %d", n, m)
	}
}

func TestRunStopsWhileHoldingARequest(t *testing.T) {
	e := newRunEnv(t, true)
	e.hub.setAttachFn(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	e.start()
	waitFor(t, 30*time.Second, "the attach", func() bool { return e.attachCount() >= 1 })
	start := time.Now()
	e.stop()
	if time.Since(start) > 10*time.Second { // below the watchdog of the held request, which would end it too
		t.Errorf("stopping took %v", time.Since(start))
	}
}

func TestRunStopsAnOpenSession(t *testing.T) {
	e := newRunEnv(t, true)
	streams := e.hub.pairWith(strings.Repeat("aa", 16))
	e.start()
	s, ps := e.nextSession(streams)
	s.open(testHost, "alice@example.org", "r")
	e.cancel()
	s.drain()
	ps.close()
	select {
	case <-e.done:
	case <-time.After(30 * time.Second):
		t.Fatal("the console did not stop")
	}
	if l := e.audit.events(t, "end"); len(l) != 1 || l[0]["reason"] != "agent stopping" {
		t.Errorf("end lines %v", l)
	}
	// The end is told to the hub even though the agent is stopping.
	e.hub.waitEvents(2)
}

func TestRunSettingsChangedWhileTheHubHeldTheRequest(t *testing.T) {
	logCapture(t, slog.LevelError)
	e := newRunEnv(t, true)
	released := make(chan struct{})
	streams := e.hub.pairWith(strings.Repeat("bb", 16))
	pair := e.hub.getAttachFn()
	e.hub.setAttachFn(func(w http.ResponseWriter, r *http.Request) {
		<-released
		pair(w, r)
	})
	e.start()
	waitFor(t, 30*time.Second, "the attach", func() bool { return e.attachCount() >= 1 })
	os.WriteFile(e.se.off, nil, 0o644) // switched off while the hub holds the request
	close(released)
	select {
	case ps := <-streams:
		// The agent must not run a session now: it closes the stream.
		buf := make([]byte, 1)
		done := make(chan struct{})
		go func() { ps.r.Read(buf); close(done) }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Error("the agent kept the stream open")
		}
		ps.close()
	case <-time.After(30 * time.Second):
		t.Fatal("not paired")
	}
	if n := len(e.audit.events(t, "start")); n != 0 {
		t.Errorf("%d sessions started", n)
	}
}

func TestOptionsDefaults(t *testing.T) {
	c := newConsole(context.Background(), Options{Host: "h"})
	if c.o.SettingsPath != DefaultSettingsPath || c.o.OffPath != DefaultOffPath || c.o.Paths != DefaultPaths() {
		t.Errorf("%+v", c.o)
	}
	if DefaultPaths().Systemctl != "/usr/bin/systemctl" || DefaultPaths().AptGet != "/usr/bin/apt-get" ||
		DefaultPaths().Dpkg != "/usr/bin/dpkg" || DefaultPaths().Journalctl != "/usr/bin/journalctl" {
		t.Errorf("%+v", DefaultPaths())
	}
}

// The peer is lost while an upgrade runs: the agent stays in that session until the program has finished, does not
// listen meanwhile, holds the lock until then and writes the result; only then does it listen again.
func TestRunLostPeerDuringAnUpgradeKeepsTheSessionUntilItIsDone(t *testing.T) {
	e := newRunEnv(t, true)
	dir := t.TempDir()
	gate := filepath.Join(dir, "gate")
	e.st.ctrl("apt-get", "while [ ! -e '"+gate+"' ]; do sleep 0.05; done")
	streams := e.hub.pairWith(strings.Repeat("ab", 16))
	e.start()
	s, ps := e.nextSession(streams)
	s.open(testHost, "alice@example.org", "r")
	s.run(1, ActionAptUpgrade, nil)
	if m := s.recvMap(); m["type"] != "started" {
		t.Fatalf("%v", m)
	}
	waitFor(t, 20*time.Second, "the apt-get stub", func() bool {
		for _, c := range e.st.calls() {
			if c.Prog == "apt-get" {
				return true
			}
		}
		return false
	})
	ps.close() // the peer is gone
	time.Sleep(300 * time.Millisecond)
	n := e.attachCount()
	time.Sleep(500 * time.Millisecond)
	if m := e.attachCount(); m != n {
		t.Errorf("the agent listened again while the upgrade runs: %d -> %d", n, m)
	}
	if l, err := agent.LockFile(context.Background(), e.opts.InfraLock, 0); err == nil {
		l.Close()
		t.Error("the lock was let go while the upgrade runs")
	}
	if n := len(e.audit.events(t, "result")); n != 0 {
		t.Errorf("%d result lines before the upgrade ended", n)
	}
	if n := len(e.audit.events(t, "end")); n != 0 {
		t.Errorf("%d end lines before the upgrade ended", n)
	}
	if err := os.WriteFile(gate, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "the result line", func() bool { return len(e.audit.events(t, "result")) == 1 })
	if r := e.audit.events(t, "result")[0]; r["ok"] != true || r["action"] != ActionAptUpgrade || r["exit"] != 0.0 {
		t.Errorf("result line %v", r)
	}
	waitFor(t, 20*time.Second, "the end line", func() bool { return len(e.audit.events(t, "end")) == 1 })
	if r := e.audit.events(t, "end")[0]["reason"]; r != "connection closed" {
		t.Errorf("end reason %v", r)
	}
	waitFor(t, 20*time.Second, "the agent to listen again", func() bool { return e.attachCount() > n })
	l, err := agent.LockFile(context.Background(), e.opts.InfraLock, 0)
	if err != nil {
		t.Fatalf("the lock is still held: %v", err)
	}
	l.Close()
}

func TestStopWaitCoversTheKillAndTheOutput(t *testing.T) {
	if StopWait < killGrace+pumpGrace+time.Second {
		t.Errorf("StopWait %v leaves no margin after %v + %v", StopWait, killGrace, pumpGrace)
	}
	if StopWait > 20*time.Second {
		t.Errorf("StopWait %v does not fit the agent's stop time", StopWait)
	}
}
