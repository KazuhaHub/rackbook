//go:build linux

package console

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/fleet/agent"
	"github.com/kazuhahub/rackbook/internal/fleet/agenttest"
	"github.com/kazuhahub/rackbook/internal/fleet/console/consoletest"
	"github.com/kazuhahub/rackbook/internal/fleet/state"
)

// These tests run the whole thing but Rackbook itself: real hubs (internal/fleet/httpsapi with its console broker and
// its unix socket), the real console loop of the agent, shell stubs for systemctl and the others, and consoletest
// as the Rackbook that connects to the socket.

const e2eWho, e2eRef = "alice@example.org", "audit-17"

// e2eEnv is one host with its hubs, its console and its Rackbook.
type e2eEnv struct {
	t      *testing.T
	w      *agenttest.World
	hubs   []*agenttest.Hub
	socket string
	cfg    agent.Config
	id     *agent.Identity
	rb     *consoletest.Rackbook
	// pin is what console.json lists in rackbookKeys when it is not consoletest's key: the key of the Rackbook client of
	// internal/infraconsole (rackbook_e2e_test.go).
	pin    string
	st     *stubs
	se     settingsEnv
	audit  *syncBuf
	cancel context.CancelFunc
	done   <-chan struct{}
}

// newE2E builds the world and the hubs that mkHubs starts (the first one is the console hub), and writes console.json
// for the first hub. The console is not started yet.
func newE2E(t *testing.T, mode string, mkHubs func(w *agenttest.World, socket string) []*agenttest.Hub) *e2eEnv {
	t.Helper()
	asOwner(t)
	w := agenttest.NewWorld(t)
	dir, err := os.MkdirTemp("", "c") // a unix socket path must be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	e := &e2eEnv{t: t, w: w, socket: filepath.Join(dir, "s"), st: newStubs(t), audit: &syncBuf{}}
	e.hubs = mkHubs(w, e.socket)
	var urls, pins []string
	for _, h := range e.hubs {
		urls = append(urls, h.URL)
		if !contains(pins, h.Pin) {
			pins = append(pins, h.Pin)
		}
	}
	e.cfg, err = agent.FromValues(map[string]string{
		"INFRA_AGENT_TOKEN":             agenttest.Token(t, pins, urls),
		"INFRA_AGENT_HOST":              agenttest.Host,
		"INFRA_AGENT_AGE_KEY":           w.AgeKeyPath,
		"INFRA_AGENT_SIGSTORE_REPO_ID":  "1462297697",
		"INFRA_AGENT_SIGSTORE_OWNER_ID": "165913136",
		"INFRA_AGENT_MODE":              mode,
		"INFRA_AGENT_STATE_DIR":         w.StateDir,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e.id, err = e.cfg.CheckFiles(); err != nil {
		t.Fatal(err)
	}
	e.rb = consoletest.New(t, w.AgeID.Recipient())
	cdir := t.TempDir()
	e.se = settingsEnv{dir: cdir, path: filepath.Join(cdir, "console.json"), off: filepath.Join(cdir, "console.off")}
	return e
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// writeSettings writes console.json for the first hub and Rackbook's key.
func (e *e2eEnv) writeSettings() {
	e.t.Helper()
	pin := e.rb.Pin()
	if e.pin != "" {
		pin = e.pin
	}
	content := fmt.Sprintf(`{"apiVersion":"v1","host":%q,"hub":%q,"rackbookKeys":[%q],"capabilities":["actions"]}`,
		agenttest.Host, e.hubs[0].URL, pin)
	if err := os.WriteFile(e.se.path, []byte(content), 0o644); err != nil {
		e.t.Fatal(err)
	}
	os.Chmod(e.se.path, 0o644)
}

// agent is an agent for the world's host, as the cycle tests build it.
func (e *e2eEnv) agent() *agent.Agent {
	e.t.Helper()
	a, err := agent.New(e.cfg, e.id)
	if err != nil {
		e.t.Fatal(err)
	}
	a.Ansible = e.w.Stub
	a.SigstoreRoot = e.w.Sigstore.TrustedMaterial()
	a.InfraLock = e.lockPath()
	a.InfraApplied = filepath.Join(e.w.Dir, "infra-applied")
	a.LockTimeout = 20 * time.Second
	a.Out = io.Discard
	return a
}

func (e *e2eEnv) lockPath() string { return filepath.Join(e.w.Dir, "infra", "lock") }

// startConsole runs the console of the agent, as agentapp does, with the stubs for the programs.
func (e *e2eEnv) startConsole() {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	// The real timings, but for the pause after the console let go of the infra lock: the tests run actions back to back.
	tm := defaultTiming()
	tm.lockCool = 0
	e.done = Start(ctx, Options{
		Host: agenttest.Host, Hubs: e.cfg.Token.Hubs, Pins: e.cfg.Token.Pins, ID: e.id, InfraLock: e.lockPath(),
		SettingsPath: e.se.path, OffPath: e.se.off, Paths: e.st.paths,
		Audit: slog.New(slog.NewJSONHandler(e.audit, nil)),
		tune:  &tuning{timing: tm},
	})
	e.t.Cleanup(e.stopConsole)
}

func (e *e2eEnv) stopConsole() {
	if e.cancel == nil {
		return
	}
	e.cancel()
	select {
	case <-e.done:
	case <-time.After(30 * time.Second):
		e.t.Error("the console did not stop")
	}
	e.cancel = nil
}

// listening reports whether the hub's socket says that the host has an agent waiting.
func (e *e2eEnv) listening() bool {
	hosts, err := consoletest.Hosts(e.socket)
	return err == nil && contains(hosts, agenttest.Host)
}

// open waits for the agent to listen, connects as Rackbook and goes through authentication, hello and ready.
func (e *e2eEnv) open(opts consoletest.Options) *consoletest.Session {
	e.t.Helper()
	waitFor(e.t, 60*time.Second, "the agent to listen at the hub", e.listening)
	var s *consoletest.Session
	var err error
	// The agent listens again after each hold, and is not listed for a moment between two: a connect that comes then is told
	// not_listening, and tries again.
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if s, err = e.rb.Dial(e.socket, agenttest.Host, opts); err == nil {
			break
		}
		if se, ok := err.(*consoletest.SocketError); !ok || se.Code != "not_listening" {
			break
		}
	}
	if err != nil {
		e.t.Fatalf("dial: %v", err)
	}
	e.t.Cleanup(func() { s.Close() })
	if _, err := s.Open(agenttest.Host, e2eWho, e2eRef); err != nil {
		e.t.Fatalf("open: %v", err)
	}
	return s
}

func (e *e2eEnv) run(s *consoletest.Session, action string, args any) consoletest.Result {
	e.t.Helper()
	r, err := s.Run(action, args)
	if err != nil {
		e.t.Fatalf("%s: %v", action, err)
	}
	return r
}

func eventKinds(evs []state.ConsoleEvent) []string {
	var ks []string
	for _, ev := range evs {
		ks = append(ks, ev.Kind)
	}
	return ks
}

// waitEvents waits until the hub holds an event of each of the kinds, and returns all events.
func waitEvents(t *testing.T, h *agenttest.Hub, kinds ...string) []state.ConsoleEvent {
	t.Helper()
	var evs []state.ConsoleEvent
	waitFor(t, 30*time.Second, fmt.Sprintf("events %v at a hub", kinds), func() bool {
		evs = h.ConsoleEvents(t)
		have := eventKinds(evs)
		for _, k := range kinds {
			if !contains(have, k) {
				return false
			}
		}
		return true
	})
	return evs
}

func consoleHubs(w *agenttest.World, socket string) []*agenttest.Hub {
	return []*agenttest.Hub{w.StartHubConsole(socket)}
}

// 1 and 2: a full session, and its audit lines in the journal.
func TestE2EFullSessionAndAuditLines(t *testing.T) {
	e := newE2E(t, agent.ModeVerify, consoleHubs)
	e.st.ctrl("apt-get", `case "$*" in *--simulate*) echo 'Inst foo [1.0] (2.0 Debian:12/stable [amd64])';; esac`)
	e.writeSettings()
	e.startConsole()
	s := e.open(consoletest.Options{})

	r := e.run(s, "unit.status", map[string]any{"unit": "nginx.service"})
	if !r.OK() || !r.Started || !strings.Contains(r.Output, "stub systemctl ok") {
		t.Errorf("unit.status: %+v", r)
	}
	if r := e.run(s, "unit.restart", map[string]any{"unit": "nginx.service"}); !r.OK() {
		t.Errorf("unit.restart: %+v", r)
	}
	if r := e.run(s, "journal.tail", map[string]any{"lines": 5, "unit": "nginx.service"}); !r.OK() || !strings.Contains(r.Output, "stub journalctl ok") {
		t.Errorf("journal.tail: %+v", r)
	}
	r = e.run(s, "apt.upgradable", nil)
	pkgs, _ := r.Done["result"].(map[string]any)["packages"].([]any)
	if !r.OK() || len(pkgs) != 1 || pkgs[0].(map[string]any)["name"] != "foo" || pkgs[0].(map[string]any)["candidate"] != "2.0" {
		t.Errorf("apt.upgradable: %+v", r)
	}
	if r := e.run(s, "apt.upgrade", nil); !r.OK() {
		t.Errorf("apt.upgrade: %+v", r)
	}
	// A refused request is answered, and the session goes on.
	if r := e.run(s, "unit.restart", map[string]any{"unit": "infra-agent.service"}); r.OK() || r.ErrorCode() == "" {
		t.Errorf("restarting the agent itself was not refused: %+v", r)
	}
	if err := s.End("done"); err != nil {
		t.Error(err)
	}

	// The stubs saw exactly what the table of actions says, and nothing else.
	var got []string
	for _, c := range e.st.calls() {
		got = append(got, c.Prog+" "+strings.Join(c.Args, " "))
	}
	want := []string{
		"systemctl status --no-pager --full --lines=20 -- nginx.service",
		"systemctl show -p Id --value -- nginx.service", // before a restart: the canonical name of the unit
		"systemctl restart -- nginx.service",
		"journalctl --no-pager --output=short-iso --lines=5 --unit=nginx.service",
		"apt-get --simulate",
		"apt-get --quiet --yes",
	}
	if len(got) != len(want) {
		t.Fatalf("calls %q", got)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("call %d is %q, want it to start with %q", i, got[i], want[i])
		}
	}

	// The journal: one start, an action and a result per run, one end; every line names the administrator.
	waitFor(t, 30*time.Second, "the end line", func() bool { return len(e.audit.events(t, "end")) == 1 })
	for ev, n := range map[string]int{"start": 1, "action": 5, "result": 6, "end": 1} {
		lines := e.audit.events(t, ev)
		if len(lines) != n {
			t.Errorf("%d %q lines, want %d", len(lines), ev, n)
		}
		for _, l := range lines {
			if l["who"] != e2eWho || l["ref"] != e2eRef || l["hub"] != e.hubs[0].URL || l["session"] != s.HubSession {
				t.Errorf("%q line %v", ev, l)
			}
		}
	}
	for _, l := range e.audit.events(t, "action") {
		if l["action"] == "unit.status" && l["args"] != `{"unit":"nginx.service"}` {
			t.Errorf("args %v", l["args"])
		}
	}
}

// 3: both hubs hold the events, including the one that has no socket.
func TestE2EWitnessEventsAtEveryHub(t *testing.T) {
	e := newE2E(t, agent.ModeVerify, func(w *agenttest.World, socket string) []*agenttest.Hub {
		return []*agenttest.Hub{w.StartHubConsole(socket), w.StartHub()}
	})
	e.writeSettings()
	e.startConsole()
	s := e.open(consoletest.Options{})
	e.run(s, "unit.status", map[string]any{"unit": "ssh.service"})
	if err := s.End("done"); err != nil {
		t.Error(err)
	}
	for i, h := range e.hubs {
		evs := waitEvents(t, h, "start", "end")
		for _, ev := range evs {
			if ev.Who != e2eWho || ev.Ref != e2eRef || ev.Session != s.HubSession || ev.Time == "" {
				t.Errorf("hub %d: event %+v", i, ev)
			}
			if ev.Kind == "end" && (len(ev.Actions) != 1 || ev.Actions[0] != "unit.status") {
				t.Errorf("hub %d: end event %+v", i, ev)
			}
		}
	}
}

// 3b: a session that is refused is recorded too.
func TestE2ERefusedSessionIsWitnessed(t *testing.T) {
	e := newE2E(t, agent.ModeVerify, consoleHubs)
	e.writeSettings()
	e.startConsole()
	waitFor(t, 60*time.Second, "the agent to listen", e.listening)
	s, err := e.rb.Dial(e.socket, agenttest.Host, consoletest.Options{WrongKey: true})
	if err == nil {
		// The agent refuses the key while it still talks TLS; the handshake may or may not complete on this side.
		defer s.Close()
	}
	evs := waitEvents(t, e.hubs[0], "refused")
	for _, ev := range evs {
		if ev.Kind == "refused" && ev.Reason != "pin" {
			t.Errorf("refused event %+v", ev)
		}
	}
	waitFor(t, 30*time.Second, "a refused line", func() bool { return len(e.audit.events(t, "refused")) >= 1 })
}

// 4: the end event reaches the hub before the host is told to reboot.
func TestE2ERebootIsWitnessedFirst(t *testing.T) {
	e := newE2E(t, agent.ModeVerify, consoleHubs)
	gate := filepath.Join(e.se.dir, "gate")
	// The stub holds the reboot until the test has looked at the hub.
	e.st.ctrl("systemctl", `if [ "$1" = reboot ]; then while [ ! -e '`+gate+`' ]; do sleep 0.05; done; fi`)
	e.writeSettings()
	e.startConsole()
	s := e.open(consoletest.Options{})
	r := e.run(s, "system.reboot", nil)
	if !r.OK() {
		t.Fatalf("reboot: %+v", r)
	}
	waitFor(t, 30*time.Second, "the reboot command", func() bool {
		for _, c := range e.st.calls() {
			if c.Prog == "systemctl" && strings.Join(c.Args, " ") == "reboot" {
				return true
			}
		}
		return false
	})
	// The stub is still waiting: the host has not been told to go down, and the hub already has the end event. Only the
	// end is waited for before a reboot; the start event is sent without waiting, so it may still be on its way.
	evs := e.hubs[0].ConsoleEvents(t)
	if kinds := eventKinds(evs); !contains(kinds, "end") {
		t.Errorf("events when the reboot command ran: %v", kinds)
	}
	waitFor(t, 30*time.Second, "the start event", func() bool { return contains(eventKinds(e.hubs[0].ConsoleEvents(t)), "start") })
	for _, ev := range evs {
		if ev.Kind == "end" && ev.Reason != "reboot" {
			t.Errorf("end event %+v", ev)
		}
	}
	if err := os.WriteFile(gate, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

// runCycle runs one cycle of an agent in the given mode on a world that has a published bundle, with or without the
// console running beside it (without console.json), and returns what the cycle did.
func runCycle(t *testing.T, mode string, withConsole bool) (agent.Outcome, int, []string) {
	t.Helper()
	logs := logCapture(t, slog.LevelInfo)
	e := newE2E(t, mode, consoleHubs)
	e.w.Publish(agenttest.Options{})
	if withConsole {
		e.startConsole() // no console.json was written
	}
	o, err := e.agent().Cycle(context.Background())
	if err != nil {
		t.Fatalf("cycle: %v", err)
	}
	if withConsole {
		if e.listening() {
			t.Error("the agent listens at the hub without console.json")
		}
		e.stopConsole()
		if evs := e.hubs[0].ConsoleEvents(t); len(evs) != 0 {
			t.Errorf("events without a console: %v", evs)
		}
		// The capture also holds the hub's log, and this hub says once that its socket listens: every other line counts.
		for _, l := range strings.Split(logs.text(), "\n") {
			if strings.Contains(strings.ToLower(l), "console") && !strings.Contains(l, `msg="console socket listening"`) {
				t.Errorf("the log mentions the console:\n%s", logs.text())
				break
			}
		}
	}
	return o, len(e.w.StubRuns()), eventKinds(e.hubs[0].ConsoleEvents(t))
}

// 5: a host without console.json never touches the console endpoints, and its cycles are what they were.
func TestE2EWithoutSettingsNothingChanges(t *testing.T) {
	for _, mode := range []string{agent.ModeVerify, agent.ModeApply} {
		t.Run(mode, func(t *testing.T) {
			without, runsWithout, _ := runCycle(t, mode, false)
			with, runsWith, kinds := runCycle(t, mode, true)
			if without.Result != with.Result || without.Reported != with.Reported || runsWithout != runsWith || len(kinds) != 0 {
				t.Errorf("without %+v (%d ansible runs), with %+v (%d ansible runs, events %v)", without, runsWithout, with, runsWith, kinds)
			}
			wantRuns := 0
			if mode == agent.ModeApply {
				wantRuns = 1
			}
			if runsWith != wantRuns {
				t.Errorf("%d ansible runs in %s mode", runsWith, mode)
			}
		})
	}
}

// 6: a hub without the console endpoints is left alone, and the cycle does not notice.
func TestE2EOldHubIsLeftAlone(t *testing.T) {
	logs := logCapture(t, slog.LevelInfo)
	e := newE2E(t, agent.ModeVerify, func(w *agenttest.World, _ string) []*agenttest.Hub {
		return []*agenttest.Hub{w.StartHub()} // no console broker: the route falls through to 404
	})
	e.w.Publish(agenttest.Options{})
	e.writeSettings()
	e.startConsole()
	waitFor(t, 60*time.Second, "the console to give up on the hub", func() bool {
		return strings.Contains(logs.text(), "hub has no console endpoints")
	})
	o, err := e.agent().Cycle(context.Background())
	if err != nil || o.Result != agent.ResultVerified || !o.Reported {
		t.Errorf("cycle %+v, %v", o, err)
	}
	e.stopConsole()
	if strings.Contains(logs.text(), "level=ERROR") || strings.Contains(logs.text(), "level=WARN") {
		t.Errorf("an old hub is logged as a problem:\n%s", logs.text())
	}
}

// 7: while an upgrade of the console runs, a cycle waits for the infra lock and applies afterwards. The proof is the
// order of events: the upgrade leaves a marker when it is released, and the ansible that the cycle runs looks for that
// marker when it starts.
func TestE2ECycleWaitsForAnUpgrade(t *testing.T) {
	e := newE2E(t, agent.ModeApply, consoleHubs)
	e.w.Publish(agenttest.Options{})
	gate := filepath.Join(e.se.dir, "gate")
	ended := filepath.Join(e.se.dir, "upgrade-ended")
	order := filepath.Join(e.se.dir, "order")
	// Only the real upgrade (--yes) waits; the simulation does not.
	e.st.ctrl("apt-get", `case "$*" in *--yes*) while [ ! -e '`+gate+`' ]; do sleep 0.05; done; touch '`+ended+`';; esac`)
	// The cycle's ansible notes whether the upgrade had ended when it started, and then is the world's stub.
	ansible := filepath.Join(e.se.dir, "ansible-playbook")
	wrapper := "#!/bin/sh\nif [ -e '" + ended + "' ]; then echo after > '" + order + "'; else echo before > '" + order + "'; fi\nexec '" + e.w.Stub + "' \"$@\"\n"
	if err := os.WriteFile(ansible, []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	e.writeSettings()
	e.startConsole()
	s := e.open(consoletest.Options{})
	if err := s.Send(map[string]any{"type": "run", "id": 1, "action": "apt.upgrade"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 30*time.Second, "the upgrade to start", func() bool {
		for _, c := range e.st.calls() {
			if c.Prog == "apt-get" && contains(c.Args, "--yes") {
				return true
			}
		}
		return false
	})

	type cycleResult struct {
		o   agent.Outcome
		err error
	}
	res := make(chan cycleResult, 1)
	cycle := e.agent()
	cycle.Ansible = ansible
	go func() {
		o, err := cycle.Cycle(context.Background())
		res <- cycleResult{o, err}
	}()
	// The cycle does not finish while the upgrade holds the lock, and ansible has not run.
	select {
	case r := <-res:
		t.Fatalf("the cycle finished during the upgrade: %+v %v", r.o, r.err)
	case <-time.After(2 * time.Second):
	}
	if runs := e.w.StubRuns(); len(runs) != 0 {
		t.Fatalf("ansible ran during the upgrade: %v", runs)
	}
	if err := os.WriteFile(gate, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := s.Collect(1)
	if err != nil || !r.OK() {
		t.Errorf("the upgrade: %+v, %v", r, err)
	}
	select {
	case r := <-res:
		if r.err != nil || r.o.Result != agent.ResultOK {
			t.Errorf("the cycle after the upgrade: %+v %v", r.o, r.err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the cycle did not finish after the upgrade")
	}
	if runs := e.w.StubRuns(); len(runs) != 1 {
		t.Errorf("ansible runs after the upgrade: %v", runs)
	}
	// Ansible started after the upgrade had ended, so the cycle was held back by the lock and by nothing earlier.
	if got, err := os.ReadFile(order); err != nil || strings.TrimSpace(string(got)) != "after" {
		t.Errorf("ansible started %q the upgrade ended (%v)", got, err)
	}
	if err := s.End("done"); err != nil {
		t.Error(err)
	}
}
