//go:build linux

package console

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/fleet/agent"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

// lines are the JSON log lines written so far.
func (s *syncBuf) lines(t *testing.T) []map[string]any {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(s.b.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line %q: %v", l, err)
		}
		out = append(out, m)
	}
	return out
}

// events are the audit lines with the given event name.
func (s *syncBuf) events(t *testing.T, event string) []map[string]any {
	var out []map[string]any
	for _, m := range s.lines(t) {
		if m["msg"] == "console" && m["event"] == event {
			out = append(out, m)
		}
	}
	return out
}

// sessEnv is a session under test: the agent side is a real session over a net.Pipe, the other side is fakeRB.
type sessEnv struct {
	t        *testing.T
	st       *stubs
	id       *agent.Identity
	rb       *fakeRB
	hub      *fakeHub
	se       settingsEnv
	set      Settings
	audit    *syncBuf
	s        *session
	g        *guard
	ctx      context.Context
	cancel   context.CancelFunc
	lockPath string
	res      chan sessionResult
	// rootCancel stops the console itself (the agent is stopping); cancel ends only this session.
	rootCancel context.CancelFunc
}

func newSessEnv(t *testing.T) *sessEnv {
	t.Helper()
	asOwner(t)
	id, rec := newHostIdentity(t)
	rb := newFakeRB(t, id, rec)
	hub := newFakeHub(t, rec)
	dir := t.TempDir()
	se := settingsEnv{dir: dir, path: filepath.Join(dir, "console.json"), off: filepath.Join(dir, "console.off")}
	content := fmt.Sprintf(`{"apiVersion":"v1","host":%q,"hub":%q,"rackbookKeys":[%q],"capabilities":["actions"]}`, testHost, hub.URL, rb.pin)
	if err := os.WriteFile(se.path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(se.path, 0o644)
	hubs := []string{hub.URL}
	set, _, err := Load(se.path, se.off, testHost, hubs)
	if err != nil {
		t.Fatal(err)
	}
	st := newStubs(t)
	rootCtx, rootCancel := context.WithCancel(context.Background())
	g := newGuard(rootCtx)
	ctx := g.ctx
	ctx, cancel := context.WithCancel(ctx)
	hc, err := newHubClient(hub.URL, []string{hub.Pin}, testHost, id)
	if err != nil {
		t.Fatal(err)
	}
	tg := newGuard(context.Background())
	wit := &witness{hubs: []*hubClient{hc}, g: tg, host: testHost, stop: ctx, base: context.Background(), timeout: 30 * time.Second, retry: 100 * time.Millisecond}
	tm := defaultTiming()
	// The waits for the peer are long: a slow runner must not make the agent give up on a test that is only slow. The tests that
	// are about these waits set their own.
	tm.handshake, tm.authWait, tm.settings = 15*time.Second, 10*time.Second, 100*time.Millisecond
	lockPath := filepath.Join(dir, "infra", "lock")
	audit := &syncBuf{}
	r := &runner{paths: st.paths, infraLock: lockPath, now: time.Now, g: g, killGrace: 300 * time.Millisecond, timeouts: map[string]time.Duration{}}
	e := &sessEnv{t: t, st: st, id: id, rb: rb, hub: hub, se: se, set: set, audit: audit, g: g, ctx: ctx, cancel: cancel, lockPath: lockPath, res: make(chan sessionResult, 1), rootCancel: rootCancel}
	e.s = &session{host: testHost, hubURL: hub.URL, hubSession: strings.Repeat("ab", 16), id: id, set: set, settingsPath: se.path, offPath: se.off,
		hubs: hubs, runner: r, audit: &auditor{log: slog.New(slog.NewJSONHandler(audit, nil)), hub: hub.URL}, wit: wit, tm: tm, now: time.Now, g: g, root: rootCtx}
	t.Cleanup(func() {
		cancel()
		rootCancel() // an action that cannot be cancelled ends too
		g.cancel()
		g.wait(10 * time.Second)
		tg.cancel()
	})
	return e
}

// start runs the session and does the TLS handshake as Rackbook.
func (e *sessEnv) start() *rbSide {
	e.t.Helper()
	side, err := e.startWith(e.rb, rbOptions{})
	if err != nil {
		e.t.Fatalf("handshake: %v", err)
	}
	return side
}

func (e *sessEnv) startWith(rb *fakeRB, o rbOptions) (*rbSide, error) {
	a, b := net.Pipe()
	go func() { e.res <- e.s.run(e.ctx, a) }()
	side, err := rb.accept(b, o)
	if err != nil {
		b.Close()
	}
	return side, err
}

func (e *sessEnv) result() sessionResult {
	e.t.Helper()
	select {
	case r := <-e.res:
		return r
	case <-time.After(60 * time.Second):
		e.t.Fatal("the session did not end")
		return sessionResult{}
	}
}

// open starts a session and goes through authentication, hello and ready.
func (e *sessEnv) open() *rbSide {
	e.t.Helper()
	s := e.start()
	s.open(testHost, "alice@example.org", "a1b2")
	return s
}

// drain reads until the agent closes the connection and returns the messages it sent.
func (s *rbSide) drain() []map[string]any {
	s.t.Helper()
	var out []map[string]any
	for {
		line, err := s.recvLine(10 * time.Second)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				s.t.Fatal("the agent did not close the connection")
			}
			return out
		}
		var m map[string]any
		if json.Unmarshal(line, &m) == nil {
			out = append(out, m)
		}
	}
}

func lastMessage(ms []map[string]any, typ string) map[string]any {
	for i := len(ms) - 1; i >= 0; i-- {
		if ms[i]["type"] == typ {
			return ms[i]
		}
	}
	return nil
}

func TestSessionHappyPath(t *testing.T) {
	e := newSessEnv(t)
	s := e.start()
	ready := func() map[string]any {
		s.authenticate(testHost, authGood)
		s.hello("alice@example.org", "a1b2")
		return s.ready()
	}()
	if ready["host"] != testHost || ready["session"] != strings.Repeat("ab", 16) {
		t.Errorf("ready %v", ready)
	}
	if caps, _ := ready["capabilities"].([]any); len(caps) != 1 || caps[0] != "actions" {
		t.Errorf("capabilities %v", ready["capabilities"])
	}
	var names []string
	for _, a := range ready["actions"].([]any) {
		names = append(names, a.(string))
	}
	if strings.Join(names, ",") != strings.Join(ActionNames(), ",") {
		t.Errorf("actions %v", names)
	}
	if lim := ready["limits"].(map[string]any); lim["sessionSeconds"] != 1800.0 || lim["idleSeconds"] != 600.0 {
		t.Errorf("limits %v", lim)
	}
	exp, err := time.Parse(time.RFC3339, ready["expiresAt"].(string))
	if err != nil || time.Until(exp) < 29*time.Minute || time.Until(exp) > 31*time.Minute {
		t.Errorf("expiresAt %v %v", ready["expiresAt"], err)
	}

	r := s.doAction(1, ActionUnitStatus, map[string]any{"unit": "nginx.service"})
	if !r.Started || r.Done["ok"] != true || r.Done["exit"] != 0.0 || r.Done["truncated"] != false || !strings.Contains(r.Output, "stub systemctl ok") {
		t.Errorf("%+v", r)
	}
	if r.Done["error"] != nil || r.Done["tookMs"] == nil {
		t.Errorf("done %v", r.Done)
	}
	r = s.doAction(2, ActionAptList, nil)
	if r.Done["ok"] != true || r.Done["result"].(map[string]any)["packages"] == nil {
		t.Errorf("%+v", r)
	}

	s.send(map[string]any{"type": "end", "reason": "finished"})
	s.expectEOF()
	res := e.result()
	if !res.Ready || res.Refused || res.Reason != "ended by rackbook" || res.Reboot {
		t.Errorf("%+v", res)
	}

	// The journal: start, action, result, end, each with the session and who asked.
	for _, ev := range []string{"start", "action", "result", "end"} {
		lines := e.audit.events(t, ev)
		if len(lines) == 0 {
			t.Fatalf("no %s audit line", ev)
		}
		for _, l := range lines {
			if l["session"] != strings.Repeat("ab", 16) || l["who"] != "alice@example.org" || l["ref"] != "a1b2" || l["hub"] != e.hub.URL {
				t.Errorf("%s line: %v", ev, l)
			}
		}
	}
	if l := e.audit.events(t, "start")[0]; l["capabilities"] != "actions" {
		t.Errorf("start line %v", l)
	}
	acts := e.audit.events(t, "action")
	if len(acts) != 2 || acts[0]["action"] != ActionUnitStatus || acts[0]["args"] != `{"unit":"nginx.service"}` || acts[0]["id"] != 1.0 || acts[1]["args"] != `{}` {
		t.Errorf("action lines %v", acts)
	}
	if rs := e.audit.events(t, "result"); len(rs) != 2 || rs[0]["ok"] != true || rs[0]["exit"] != 0.0 || rs[0]["truncated"] != false || rs[0]["error"] != "" || rs[0]["took"] == nil {
		t.Errorf("result lines %v", rs)
	}
	if l := e.audit.events(t, "end")[0]; l["reason"] != "ended by rackbook" || l["actions"] != "unit.status,apt.upgradable" || l["seconds"] == nil {
		t.Errorf("end line %v", l)
	}

	// The hub is told about the start and the end.
	evs := e.hub.waitEvents(2)
	kinds := e.hub.eventKinds()
	if strings.Join(kinds, ",") != "start,end" && strings.Join(kinds, ",") != "end,start" {
		t.Errorf("kinds %v", kinds)
	}
	for _, ev := range evs {
		if ev["session"] != strings.Repeat("ab", 16) || ev["who"] != "alice@example.org" || ev["ref"] != "a1b2" || ev["host"] != testHost {
			t.Errorf("event %v", ev)
		}
		if ev["kind"] == "end" {
			if a, _ := ev["actions"].([]any); len(a) != 2 || a[0] != "unit.status" || ev["reason"] != "ended by rackbook" {
				t.Errorf("end event %v", ev)
			}
		}
	}
}

func TestSessionRefusals(t *testing.T) {
	t.Run("wrong rackbook key", func(t *testing.T) {
		e := newSessEnv(t)
		imposter := newFakeRB(t, e.id, e.rb.recipient)
		_, err := e.startWith(imposter, rbOptions{})
		if err == nil {
			t.Fatal("the handshake succeeded with a key that is not pinned")
		}
		res := e.result()
		if res.Ready || !res.Refused || res.Reason != "pin" {
			t.Errorf("%+v", res)
		}
		if l := e.audit.events(t, "refused"); len(l) != 1 || l[0]["reason"] != "pin" {
			t.Errorf("audit %v", l)
		}
		evs := e.hub.waitEvents(1)
		if evs[0]["kind"] != "refused" || evs[0]["reason"] != "pin" || evs[0]["session"] != strings.Repeat("ab", 16) {
			t.Errorf("event %v", evs[0])
		}
	})
	for name, mode := range map[string]authMode{
		"another session's exporter": authWrongExporter,
		"a bare 32 byte plaintext":   authBare32,
		"a hub's challenge":          authHubChallenge,
		"one byte too long":          authLong,
		"one byte too short":         authShort,
	} {
		t.Run(name, func(t *testing.T) {
			e := newSessEnv(t)
			s := e.start()
			if ans := s.authenticate(testHost, mode); ans != nil {
				t.Errorf("the agent answered %v", ans)
			}
			s.expectEOF()
			res := e.result()
			if res.Ready || !res.Refused || res.Reason != "auth" {
				t.Errorf("%+v", res)
			}
			if l := e.audit.events(t, "refused"); len(l) != 1 || l[0]["reason"] != "auth" {
				t.Errorf("audit %v", l)
			}
		})
	}
	t.Run("a challenge for another host", func(t *testing.T) {
		e := newSessEnv(t)
		other, rec := newHostIdentity(t)
		_ = other
		bad := newFakeRB(t, e.id, rec) // encrypts to a key this host does not have
		bad.cert, bad.pin = e.rb.cert, e.rb.pin
		a, b := net.Pipe()
		go func() { e.res <- e.s.run(e.ctx, a) }()
		s, err := bad.accept(b, rbOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if ans := s.authenticate(testHost, authGood); ans != nil {
			t.Errorf("answered %v", ans)
		}
		if res := e.result(); res.Reason != "auth" {
			t.Errorf("%+v", res)
		}
	})
	for name, o := range map[string]rbOptions{"no common protocol": {alpn: []string{"h2"}}, "no protocol": {alpn: []string{}}} {
		t.Run("alpn: "+name, func(t *testing.T) {
			e := newSessEnv(t)
			e.startWith(e.rb, o)
			res := e.result()
			if res.Ready || !res.Refused || res.Reason != "protocol" {
				t.Errorf("%+v", res)
			}
		})
	}
	t.Run("no auth in time", func(t *testing.T) {
		e := newSessEnv(t)
		e.s.tm.authWait = 300 * time.Millisecond
		s := e.start()
		s.expectEOF()
		if res := e.result(); res.Reason != "timeout" || !res.Refused {
			t.Errorf("%+v", res)
		}
	})
	t.Run("no hello in time", func(t *testing.T) {
		e := newSessEnv(t)
		e.s.tm.authWait = 500 * time.Millisecond
		s := e.start()
		s.authenticate(testHost, authGood)
		s.expectEOF()
		if res := e.result(); res.Reason != "timeout" || !res.Refused {
			t.Errorf("%+v", res)
		}
	})
	raw := map[string][]byte{
		"not json":                    []byte("hello\n"),
		"a hello first":               []byte(`{"type":"hello","who":"a","ref":""}` + "\n"),
		"an unknown field":            []byte(`{"type":"auth","challenge":"x","extra":1}` + "\n"),
		"no challenge type":           []byte(`{"challenge":"x"}` + "\n"),
		"a line too long":             append(bytes.Repeat([]byte("a"), MaxLine+10), '\n'),
		"a challenge that is not age": []byte(`{"type":"auth","challenge":"-----BEGIN AGE ENCRYPTED FILE-----\nAAAA\n-----END AGE ENCRYPTED FILE-----\n"}` + "\n"),
	}
	for name, line := range raw {
		t.Run("first line: "+name, func(t *testing.T) {
			e := newSessEnv(t)
			s := e.start()
			s.tc.SetWriteDeadline(time.Now().Add(5 * time.Second))
			s.tc.Write(line)
			s.expectEOF()
			res := e.result()
			if res.Ready || !res.Refused || (res.Reason != "protocol" && res.Reason != "auth") {
				t.Errorf("%+v", res)
			}
		})
	}
	hellos := map[string]map[string]any{
		"a control character":  {"type": "hello", "who": "al\x07ice", "ref": "r"},
		"a newline":            {"type": "hello", "who": "al\nice", "ref": "r"},
		"an empty who":         {"type": "hello", "who": "", "ref": "r"},
		"a leading space":      {"type": "hello", "who": " alice", "ref": "r"},
		"a trailing space":     {"type": "hello", "who": "alice ", "ref": "r"},
		"a long who":           {"type": "hello", "who": strings.Repeat("a", 257), "ref": "r"},
		"a bad ref":            {"type": "hello", "who": "alice", "ref": "a b"},
		"a long ref":           {"type": "hello", "who": "alice", "ref": strings.Repeat("r", 65)},
		"an unknown field":     {"type": "hello", "who": "alice", "ref": "r", "role": "admin"},
		"another message type": {"type": "run", "id": 1, "action": "unit.status"},
	}
	for name, h := range hellos {
		t.Run("hello with "+name, func(t *testing.T) {
			e := newSessEnv(t)
			s := e.start()
			s.authenticate(testHost, authGood)
			b, _ := json.Marshal(h)
			s.sendRaw(append(b, '\n'))
			s.expectEOF()
			res := e.result()
			if res.Ready || !res.Refused || res.Reason != "protocol" {
				t.Errorf("%+v", res)
			}
		})
	}
	t.Run("hello with a unicode name is fine", func(t *testing.T) {
		e := newSessEnv(t)
		s := e.start()
		s.open(testHost, "管理者 <ops@example.org>", "")
		s.send(map[string]any{"type": "end"})
		s.expectEOF()
		if res := e.result(); !res.Ready {
			t.Errorf("%+v", res)
		}
	})
}

func TestSessionProtocolErrorsEndTheSession(t *testing.T) {
	cases := map[string]func(s *rbSide){
		"unknown type":      func(s *rbSide) { s.send(map[string]any{"type": "exec", "cmd": "id"}) },
		"no type":           func(s *rbSide) { s.send(map[string]any{"id": 1}) },
		"not json":          func(s *rbSide) { s.sendRaw([]byte("run unit.status\n")) },
		"an empty line":     func(s *rbSide) { s.sendRaw([]byte("\n")) },
		"a line too long":   func(s *rbSide) { s.writeAsync(append(bytes.Repeat([]byte("a"), MaxLine+10), '\n')) },
		"an unknown field":  func(s *rbSide) { s.send(map[string]any{"type": "run", "id": 1, "action": "unit.status", "sudo": true}) },
		"no action":         func(s *rbSide) { s.send(map[string]any{"type": "run", "id": 1}) },
		"id zero":           func(s *rbSide) { s.send(map[string]any{"type": "run", "id": 0, "action": "apt.update"}) },
		"a negative id":     func(s *rbSide) { s.send(map[string]any{"type": "run", "id": -3, "action": "apt.update"}) },
		"an id too large":   func(s *rbSide) { s.send(map[string]any{"type": "run", "id": 1 << 31, "action": "apt.update"}) },
		"a fractional id":   func(s *rbSide) { s.sendRaw([]byte(`{"type":"run","id":1.5,"action":"apt.update"}` + "\n")) },
		"a second auth":     func(s *rbSide) { s.send(map[string]any{"type": "auth", "challenge": "x"}) },
		"a second hello":    func(s *rbSide) { s.hello("bob", "r") },
		"a cancel with bad": func(s *rbSide) { s.send(map[string]any{"type": "cancel", "id": "x"}) },
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			e := newSessEnv(t)
			s := e.open()
			bad(s)
			msgs := s.drain()
			res := e.result()
			// The peer is told "protocol" and no detail; the detail is in the agent's log.
			if !res.Ready || res.Reason != "protocol" {
				t.Errorf("%+v", res)
			}
			if end := lastMessage(msgs, "end"); end == nil || end["reason"] != "protocol" {
				t.Errorf("messages %v", msgs)
			}
			if l := e.audit.events(t, "end"); len(l) != 1 || l[0]["reason"] != "protocol" {
				t.Errorf("audit %v", l)
			}
			e.hub.waitEvents(2)
		})
	}
	t.Run("an id that does not increase", func(t *testing.T) {
		e := newSessEnv(t)
		s := e.open()
		if r := s.doAction(5, ActionAptList, nil); r.Done["ok"] != true {
			t.Fatal(r.Done)
		}
		s.run(5, ActionAptList, nil)
		msgs := s.drain()
		if end := lastMessage(msgs, "end"); end == nil || end["reason"] != "protocol" {
			t.Errorf("messages %v", msgs)
		}
		if n := len(e.st.calls()); n != 1 {
			t.Errorf("%d programs ran", n)
		}
	})
	t.Run("a lower id", func(t *testing.T) {
		e := newSessEnv(t)
		s := e.open()
		s.doAction(5, ActionAptList, nil)
		s.run(4, ActionAptList, nil)
		s.drain()
		if res := e.result(); res.Reason != "protocol" {
			t.Errorf("%+v", res)
		}
	})
	t.Run("the connection drops", func(t *testing.T) {
		e := newSessEnv(t)
		s := e.open()
		s.tc.Close()
		if res := e.result(); !res.Ready || res.Reason != "connection closed" {
			t.Errorf("%+v", res)
		}
	})
}

func TestSessionAnswersBadRequestsAndGoesOn(t *testing.T) {
	e := newSessEnv(t)
	s := e.open()
	for i, c := range []struct {
		action string
		args   any
		code   string
	}{
		{"unit.stop", map[string]any{"unit": "a.service"}, "not_found"},
		{ActionUnitStatus, map[string]any{"unit": "-x.service"}, "bad_request"},
		{ActionUnitStatus, map[string]any{"unit": "a.service", "extra": 1}, "bad_request"},
		{ActionUnitRestart, map[string]any{"unit": "infra-agent.service"}, "denied"},
		{ActionJournalTail, map[string]any{"lines": 1001}, "bad_request"},
	} {
		r := s.doAction(int64(i+1), c.action, c.args)
		errDoc, _ := r.Done["error"].(map[string]any)
		if r.Done["ok"] != false || errDoc == nil || errDoc["code"] != c.code || r.Started {
			t.Errorf("%s %v: %+v", c.action, c.args, r)
		}
	}
	if n := len(e.st.calls()); n != 0 {
		t.Errorf("%d programs ran", n)
	}
	if r := s.doAction(10, ActionUnitStatus, map[string]any{"unit": "ok.service"}); r.Done["ok"] != true {
		t.Errorf("%+v", r)
	}
	// The refused requests are audited as results, without an action line.
	if n := len(e.audit.events(t, "action")); n != 1 {
		t.Errorf("%d action lines", n)
	}
	if n := len(e.audit.events(t, "result")); n != 6 {
		t.Errorf("%d result lines", n)
	}
}

func TestSessionBusyWhileAnActionRuns(t *testing.T) {
	e := newSessEnv(t)
	e.st.ctrl("systemctl", "sleep 1")
	s := e.open()
	s.run(1, ActionUnitStatus, map[string]any{"unit": "a.service"})
	if m := s.recvMap(); m["type"] != "started" {
		t.Fatalf("%v", m)
	}
	s.run(2, ActionAptList, nil)
	var busy, done1 map[string]any
	for busy == nil || done1 == nil {
		m := s.recvMap()
		switch {
		case m["type"] == "done" && m["id"] == 2.0:
			busy = m
		case m["type"] == "done" && m["id"] == 1.0:
			done1 = m
		case m["type"] == "output":
		default:
			t.Fatalf("unexpected %v", m)
		}
	}
	if busy["ok"] != false || busy["error"].(map[string]any)["code"] != "busy" {
		t.Errorf("busy %v", busy)
	}
	if done1["ok"] != true {
		t.Errorf("first %v", done1)
	}
	if n := len(e.st.calls()); n != 1 {
		t.Errorf("%d programs ran, want 1", n)
	}
	// The refusal is audited too: a result line with the code, and no action line for it.
	var busyLine bool
	for _, r := range e.audit.events(t, "result") {
		busyLine = busyLine || (r["id"] == 2.0 && r["error"] == "busy" && r["ok"] == false)
	}
	if !busyLine || len(e.audit.events(t, "action")) != 1 {
		t.Errorf("audit: results %v, actions %v", e.audit.events(t, "result"), e.audit.events(t, "action"))
	}
}

func TestSessionCancel(t *testing.T) {
	e := newSessEnv(t)
	e.st.ctrl("journalctl", "sleep 30")
	gate, _ := holdUpgrade(e) // the upgrade runs until the test has seen the answer to the cancel
	s := e.open()
	s.run(1, ActionJournalTail, nil)
	if m := s.recvMap(); m["type"] != "started" {
		t.Fatalf("%v", m)
	}
	s.send(map[string]any{"type": "cancel", "id": 1})
	start := time.Now()
	r := s.collect(1)
	if r.Done["ok"] != false || r.Done["error"].(map[string]any)["message"] != "cancelled" || time.Since(start) > 10*time.Second {
		t.Errorf("%+v", r.Done)
	}
	// A cancel for an id that is not running.
	s.send(map[string]any{"type": "cancel", "id": 1})
	if m := s.recvMap(); m["type"] != "error" || m["code"] != "not_found" || m["id"] != 1.0 {
		t.Errorf("%v", m)
	}
	// An upgrade cannot be cancelled and runs to its end.
	s.run(2, ActionAptUpgrade, nil)
	if m := s.recvMap(); m["type"] != "started" {
		t.Fatalf("%v", m)
	}
	s.send(map[string]any{"type": "cancel", "id": 2})
	var sawErr bool
	for {
		m := s.recvMap()
		if m["type"] == "error" {
			sawErr = m["code"] == "not_cancellable" && m["id"] == 2.0
			if err := os.WriteFile(gate, nil, 0o644); err != nil { // the answer is in: the upgrade may end
				t.Fatal(err)
			}
			continue
		}
		if m["type"] == "done" {
			if m["ok"] != true {
				t.Errorf("the upgrade was cut off: %v", m)
			}
			break
		}
	}
	if !sawErr {
		t.Error("no not_cancellable answer")
	}
}

func TestSessionOutputIsSplitToFitALine(t *testing.T) {
	e := newSessEnv(t)
	// 40000 control characters become 240000 bytes of JSON escapes: no line may exceed the limit.
	e.st.ctrl("journalctl", `head -c 40000 /dev/zero | tr '\0' '\1'`)
	e.st.ctrl("systemctl", `head -c 100000 /dev/zero | tr '\0' a`)
	s := e.open()
	r := s.doAction(1, ActionJournalTail, nil)
	if got := strings.Count(r.Output, "\x01"); got != 40000 {
		t.Errorf("%d control characters came through", got)
	}
	r = s.doAction(2, ActionUnitStatus, map[string]any{"unit": "a.service"})
	if got := strings.Count(r.Output, "a"); got < 100000 {
		t.Errorf("%d bytes came through", got)
	}
	if s.longest > MaxLine {
		t.Errorf("a line of %d bytes", s.longest)
	}
}

func TestSessionIdleLimit(t *testing.T) {
	e := newSessEnv(t)
	e.s.set.IdleSeconds = 1
	s := e.open()
	start := time.Now()
	msgs := s.drain()
	// The limit is a second; the clock of the agent started a little before the one of the test, and a slow runner may delay
	// the end of the session a long way, so the bounds are loose: not at once, and not never.
	if d := time.Since(start); d < 500*time.Millisecond || d > 30*time.Second {
		t.Errorf("ended after %v", d)
	}
	if end := lastMessage(msgs, "end"); end == nil || end["reason"] != "idle" {
		t.Errorf("%v", msgs)
	}
	if res := e.result(); res.Reason != "idle" || !res.Ready {
		t.Errorf("%+v", res)
	}
}

func TestSessionIdleClockPausesWhileAnActionRuns(t *testing.T) {
	e := newSessEnv(t)
	e.s.set.IdleSeconds = 2
	e.st.ctrl("systemctl", "sleep 3") // longer than the idle limit
	s := e.open()
	r := s.doAction(1, ActionUnitStatus, map[string]any{"unit": "a.service"})
	if r.Done["ok"] != true {
		t.Fatalf("%+v", r)
	}
	// The session is alive after an action that was longer than the idle limit, and the clock starts again.
	start := time.Now()
	r = s.doAction(2, ActionAptList, nil)
	if r.Done["ok"] != true {
		t.Fatalf("%+v", r)
	}
	msgs := s.drain()
	if end := lastMessage(msgs, "end"); end == nil || end["reason"] != "idle" || time.Since(start) < 1500*time.Millisecond {
		t.Errorf("%v after %v", msgs, time.Since(start))
	}
}

func TestSessionAbsoluteLimit(t *testing.T) {
	t.Run("idle session", func(t *testing.T) {
		e := newSessEnv(t)
		e.s.set.SessionSeconds = 1
		s := e.open()
		msgs := s.drain()
		if end := lastMessage(msgs, "end"); end == nil || end["reason"] != "session time limit" {
			t.Errorf("%v", msgs)
		}
	})
	t.Run("an action that can be cancelled is cancelled", func(t *testing.T) {
		e := newSessEnv(t)
		e.s.set.SessionSeconds = 3 // the run must reach the agent before the limit does
		e.st.ctrl("journalctl", "sleep 30")
		s := e.open()
		s.run(1, ActionJournalTail, nil)
		r := s.collect(1)
		if r.Done["ok"] != false || r.Done["error"].(map[string]any)["message"] != "cancelled" {
			t.Errorf("%+v", r.Done)
		}
		msgs := s.drain()
		if end := lastMessage(msgs, "end"); end == nil || end["reason"] != "session time limit" {
			t.Errorf("%v", msgs)
		}
	})
	t.Run("an upgrade overruns and is not cut", func(t *testing.T) {
		e := newSessEnv(t)
		e.s.set.SessionSeconds = 3 // the run must reach the agent before the limit does
		e.st.ctrl("apt-get", "sleep 5")
		s := e.open()
		start := time.Now()
		s.run(1, ActionAptUpgrade, nil)
		r := s.collect(1)
		if r.Done["ok"] != true || time.Since(start) < 4500*time.Millisecond {
			t.Errorf("%+v after %v", r.Done, time.Since(start))
		}
		var gotEnd bool
		for _, m := range s.drain() {
			if m["type"] == "end" && m["reason"] == "session time limit" {
				gotEnd = true
			}
		}
		if !gotEnd {
			t.Error("no end")
		}
		if n := len(e.st.calls()); n != 1 {
			t.Errorf("%d programs ran", n)
		}
	})
}

func TestSessionWatchesTheSettings(t *testing.T) {
	cases := map[string]struct {
		change func(e *sessEnv)
		reason string
	}{
		"the bytes change": {func(e *sessEnv) {
			data, _ := os.ReadFile(e.se.path)
			os.WriteFile(e.se.path, append(data, '\n'), 0o644)
		}, "settings changed"},
		"the file becomes invalid":   {func(e *sessEnv) { os.WriteFile(e.se.path, []byte("{}"), 0o644) }, "settings changed"},
		"the file goes":              {func(e *sessEnv) { os.Remove(e.se.path) }, "settings changed"},
		"console.off appears":        {func(e *sessEnv) { os.WriteFile(e.se.off, nil, 0o644) }, "switched off"},
		"console.off is a directory": {func(e *sessEnv) { os.Mkdir(e.se.off, 0o755) }, "switched off"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newSessEnv(t)
			s := e.open()
			// While nothing changes the session goes on.
			time.Sleep(350 * time.Millisecond)
			if r := s.doAction(1, ActionAptList, nil); r.Done["ok"] != true {
				t.Fatalf("%+v", r)
			}
			c.change(e)
			msgs := s.drain()
			if end := lastMessage(msgs, "end"); end == nil || end["reason"] != c.reason {
				t.Errorf("%v", msgs)
			}
			if res := e.result(); res.Reason != c.reason {
				t.Errorf("%+v", res)
			}
		})
	}
	t.Run("an upgrade that runs is not cut off", func(t *testing.T) {
		e := newSessEnv(t)
		// The upgrade cannot end before the test lets it: console.off is there for several settings ticks while it runs.
		gate, marker := holdUpgrade(e)
		s := e.open()
		s.run(1, ActionAptUpgrade, nil)
		if m := s.recvMap(); m["type"] != "started" {
			t.Fatalf("%v", m)
		}
		e.waitCall("apt-get")
		if err := os.WriteFile(e.se.off, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		time.Sleep(600 * time.Millisecond)
		if err := os.WriteFile(gate, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		r := s.collect(1)
		if r.Done["ok"] != true {
			t.Errorf("%+v", r.Done)
		}
		if _, err := os.Stat(marker); err != nil {
			t.Errorf("the upgrade did not run to its end: %v", err)
		}
		if end := lastMessage(s.drain(), "end"); end == nil || end["reason"] != "switched off" {
			t.Errorf("end %v", end)
		}
	})
}

func TestSessionRebootOrder(t *testing.T) {
	e := newSessEnv(t)
	stamp := filepath.Join(t.TempDir(), "stamp")
	e.st.ctrl("systemctl", "echo printed by the command; date +%s%N > "+stamp)
	s := e.open()
	s.run(1, ActionReboot, nil)
	r := s.collect(1)
	if r.Done["ok"] != true || r.Done["result"].(map[string]any)["note"] != "rebooting" {
		t.Fatalf("%+v", r.Done)
	}
	msgs := s.drain()
	for _, m := range msgs {
		if m["type"] == "output" {
			t.Errorf("an output message after done of the reboot: %v", m)
		}
	}
	if end := lastMessage(msgs, "end"); end == nil || end["reason"] != "reboot" {
		t.Errorf("%v", msgs)
	}
	res := e.result()
	if !res.Reboot || res.Reason != "reboot" {
		t.Errorf("%+v", res)
	}
	calls := e.st.calls()
	if len(calls) != 1 || calls[0].Prog != "systemctl" || strings.Join(calls[0].Args, " ") != "reboot" {
		t.Fatalf("calls %+v", calls)
	}
	// The end event reached the hub before systemctl ran.
	var endAt int64
	for _, ev := range e.hub.waitEvents(2) {
		if ev["kind"] == "end" {
			endAt = ev["_at"].(int64)
			if ev["reason"] != "reboot" || ev["actions"].([]any)[0] != "system.reboot" {
				t.Errorf("end event %v", ev)
			}
		}
	}
	data, err := os.ReadFile(stamp)
	if err != nil {
		t.Fatal(err)
	}
	var ranAt int64
	fmt.Sscan(strings.TrimSpace(string(data)), &ranAt)
	if endAt == 0 || ranAt == 0 || endAt > ranAt {
		t.Errorf("the end event came at %d, systemctl ran at %d", endAt, ranAt)
	}
	// Exactly one end event, and the lock is still held.
	time.Sleep(200 * time.Millisecond)
	n := 0
	for _, k := range e.hub.eventKinds() {
		if k == "end" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d end events", n)
	}
	if _, err := agent.LockFile(context.Background(), e.lockPath, 0); err != agent.ErrLockTimeout {
		t.Errorf("the lock was let go: %v", err)
	}
	// The audit: the result line says it is done, and the end line follows.
	if rs := e.audit.events(t, "result"); len(rs) != 1 || rs[0]["ok"] != true {
		t.Errorf("results %v", rs)
	}
}

func TestSessionRebootRefusedWhileAConfigurationRunHoldsTheLock(t *testing.T) {
	e := newSessEnv(t)
	other, err := agent.LockFile(context.Background(), e.lockPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	s := e.open()
	r := s.doAction(1, ActionReboot, nil)
	errDoc, _ := r.Done["error"].(map[string]any)
	if r.Done["ok"] != false || errDoc == nil || errDoc["code"] != "refused" || errDoc["message"] != "a configuration run is in progress" {
		t.Fatalf("%+v", r.Done)
	}
	if r := s.doAction(2, ActionAptUpgrade, nil); r.Done["ok"] != false || r.Done["error"].(map[string]any)["code"] != "refused" {
		t.Errorf("upgrade %+v", r.Done)
	}
	if n := len(e.st.calls()); n != 0 {
		t.Errorf("%d programs ran", n)
	}
	// The session goes on, and a reboot is possible once the run is over.
	other.Close()
	s.run(3, ActionReboot, nil)
	if r := s.collect(3); r.Done["ok"] != true {
		t.Errorf("%+v", r.Done)
	}
	s.drain()
	if res := e.result(); !res.Reboot {
		t.Errorf("%+v", res)
	}
}

func TestSessionRebootThatFailsReleasesTheLock(t *testing.T) {
	e := newSessEnv(t)
	e.st.ctrl("systemctl", "echo the command said no; exit 1")
	s := e.open()
	s.run(1, ActionReboot, nil)
	if r := s.collect(1); r.Done["ok"] != true || r.Output != "" { // done was sent before the command ran
		t.Errorf("%+v", r)
	}
	msgs := s.drain()
	if end := lastMessage(msgs, "end"); end == nil || end["reason"] != "reboot failed" {
		t.Errorf("%v", msgs)
	}
	for _, m := range msgs {
		if m["type"] == "output" || m["type"] == "done" {
			t.Errorf("a message for the reboot after its done: %v", m)
		}
	}
	res := e.result()
	if res.Reboot || res.Reason != "reboot failed" {
		t.Errorf("%+v", res)
	}
	l, err := agent.LockFile(context.Background(), e.lockPath, 0)
	if err != nil {
		t.Fatalf("the lock is still held: %v", err)
	}
	l.Close()
	rs := e.audit.events(t, "result")
	if len(rs) != 2 || rs[0]["ok"] != true || rs[1]["ok"] != false || rs[0]["id"] != rs[1]["id"] ||
		rs[1]["error"] == "" || !strings.Contains(fmt.Sprint(rs[1]["output"]), "the command said no") {
		t.Errorf("results %v", rs)
	}
	if ends := e.audit.events(t, "end"); len(ends) != 1 || ends[0]["reason"] != "reboot failed" {
		t.Errorf("end lines %v", ends)
	}
	// The hubs were told "reboot" before the command and "reboot failed" after it.
	var reasons []string
	for _, ev := range e.hub.waitEvents(3) {
		if ev["kind"] == "end" {
			reasons = append(reasons, fmt.Sprint(ev["reason"]))
		}
	}
	sort.Strings(reasons)
	if strings.Join(reasons, ",") != "reboot,reboot failed" {
		t.Errorf("end events with reasons %v", reasons)
	}
}

func TestSessionPanicInAnActionEndsTheSession(t *testing.T) {
	e := newSessEnv(t)
	e.s.runner.hook = func(name string) {
		if name == ActionUnitStatus {
			panic("forced")
		}
	}
	s := e.open()
	s.run(1, ActionUnitStatus, map[string]any{"unit": "a.service"})
	s.drain()
	res := e.result()
	if res.Reason != "fault" || !res.Ready {
		t.Errorf("%+v", res)
	}
	if !e.g.faulted.Load() {
		t.Error("the guard does not know about the fault")
	}
	// The action still has exactly one result line, and it no longer counts as running.
	rs := e.audit.events(t, "result")
	if len(rs) != 1 || rs[0]["ok"] != false || rs[0]["error"] != "internal" || rs[0]["action"] != ActionUnitStatus {
		t.Errorf("result lines %v", rs)
	}
	if id := e.s.active.Load(); id != 0 {
		t.Errorf("the action %d is still active", id)
	}
}

// A reboot that panics after it took the lock and before its hold is armed lets the lock go and fires the signal that
// the console waits for, so that Run never waits for a reboot that is not happening.
func TestSessionRebootPanicBeforeTheHoldReleasesTheLock(t *testing.T) {
	e := newSessEnv(t)
	e.s.testAfterLock = func() { panic("forced") }
	s := e.open()
	s.run(1, ActionReboot, nil)
	s.drain()
	res := e.result()
	if res.Reason != "fault" || !res.Reboot || res.RebootEnd == nil {
		t.Fatalf("%+v", res)
	}
	select {
	case <-res.RebootEnd:
	case <-time.After(30 * time.Second):
		t.Fatal("the end of the reboot was never signalled")
	}
	waitFor(t, 30*time.Second, "the lock to be let go", func() bool { return !e.lockHeld() })
	if len(e.st.calls()) != 0 {
		t.Errorf("systemctl ran: %+v", e.st.calls())
	}
	rs := e.audit.events(t, "result")
	if len(rs) != 1 || rs[0]["ok"] != false || rs[0]["error"] != "internal" {
		t.Errorf("result lines %v", rs)
	}
	if id := e.s.active.Load(); id != 0 {
		t.Errorf("the action %d is still active", id)
	}
}

func TestSessionStopsWhenTheContextEnds(t *testing.T) {
	e := newSessEnv(t)
	s := e.open()
	e.cancel()
	s.drain()
	if res := e.result(); res.Reason != "agent stopping" {
		t.Errorf("%+v", res)
	}
}

// holdUpgrade makes the apt-get stub wait for the gate file, then leave a marker (a process that was killed does not).
func holdUpgrade(e *sessEnv) (gate, marker string) {
	dir := e.t.TempDir()
	gate, marker = filepath.Join(dir, "gate"), filepath.Join(dir, "finished")
	e.st.ctrl("apt-get", "while [ ! -e '"+gate+"' ]; do sleep 0.05; done; touch '"+marker+"'")
	return gate, marker
}

func (e *sessEnv) waitCall(prog string) {
	e.t.Helper()
	waitFor(e.t, 20*time.Second, "the "+prog+" stub to run", func() bool {
		for _, c := range e.st.calls() {
			if c.Prog == prog {
				return true
			}
		}
		return false
	})
}

func (e *sessEnv) lockHeld() bool {
	l, err := agent.LockFile(context.Background(), e.lockPath, 0)
	if err != nil {
		return true
	}
	l.Close()
	return false
}

// A peer that stops reading must not hold the infra lock: the write is given up after the write time, the process is
// waited for, the lock is let go when it ends and the audit line is written.
func TestSessionPeerThatNeverReadsDoesNotHoldTheLock(t *testing.T) {
	e := newSessEnv(t)
	e.s.tm.write = 300 * time.Millisecond
	// A lot of output, and then the command goes on for a while.
	e.st.ctrl("apt-get", `head -c 200000 /dev/zero | tr '\0' a; sleep 1`)
	s := e.open()
	s.run(1, ActionAptUpgrade, nil)
	if m := s.recvMap(); m["type"] != "started" {
		t.Fatalf("%v", m)
	}
	// From here on nothing is read: the first output write blocks.
	res := e.result()
	if !res.Ready || res.Reason != "connection closed" {
		t.Errorf("%+v", res)
	}
	waitFor(t, 20*time.Second, "the result line", func() bool { return len(e.audit.events(t, "result")) == 1 })
	if r := e.audit.events(t, "result")[0]; r["ok"] != true || r["action"] != ActionAptUpgrade || r["exit"] != 0.0 {
		t.Errorf("result line %v", r)
	}
	if e.lockHeld() {
		t.Error("the infra lock is still held")
	}
	if l := e.audit.events(t, "end"); len(l) != 1 {
		t.Errorf("end lines %v", l)
	}
}

// The same for a reboot: the audit line and the command do not wait for the peer.
func TestSessionRebootDoesNotWaitForThePeer(t *testing.T) {
	e := newSessEnv(t)
	e.s.tm.write = 300 * time.Millisecond
	e.s.runner.rebootHold = 500 * time.Millisecond
	s := e.open()
	s.run(1, ActionReboot, nil)
	if m := s.recvMap(); m["type"] != "started" {
		t.Fatalf("%v", m)
	}
	res := e.result()
	if !res.Ready || !res.Reboot {
		t.Errorf("%+v", res)
	}
	calls := e.st.calls()
	if len(calls) != 1 || strings.Join(calls[0].Args, " ") != "reboot" {
		t.Errorf("calls %+v", calls)
	}
	if rs := e.audit.events(t, "result"); len(rs) != 1 || rs[0]["ok"] != true || rs[0]["action"] != ActionReboot {
		t.Errorf("result lines %v", rs)
	}
	// The lock is kept for the hold and then let go.
	select {
	case <-res.RebootEnd:
	case <-time.After(60 * time.Second):
		t.Fatal("the hold of the reboot did not end")
	}
	if e.lockHeld() {
		t.Error("the infra lock is still held after the hold")
	}
}

// A host that is still up after systemctl reboot is not held forever: the lock is let go, an error is logged and the
// console may listen again.
func TestSessionRebootHoldEnds(t *testing.T) {
	logs := logCapture(t, slog.LevelError)
	e := newSessEnv(t)
	// The hold is long enough for the checks that it is still on: they start when the reboot is done, and a runner that is slow
	// for a second must not let the hold end before them.
	e.s.runner.rebootHold = 5 * time.Second
	s := e.open()
	s.run(1, ActionReboot, nil)
	s.collect(1)
	s.drain()
	res := e.result()
	if !res.Reboot || res.RebootEnd == nil {
		t.Fatalf("%+v", res)
	}
	select {
	case <-res.RebootEnd:
		t.Fatal("the hold was over at once")
	default:
	}
	if !e.lockHeld() {
		t.Error("the lock was let go before the hold ended")
	}
	select {
	case <-res.RebootEnd:
	case <-time.After(60 * time.Second):
		t.Fatal("the hold did not end")
	}
	if e.lockHeld() {
		t.Error("the lock is still held")
	}
	if !strings.Contains(logs.text(), "level=ERROR") || !strings.Contains(logs.text(), "still up") {
		t.Errorf("log: %s", logs.text())
	}
}

// An upgrade is not killed because the session's context ended (as it does in a fault elsewhere in the console): it
// runs to its end, holds the lock until then and its result is audited. A session that starts meanwhile cannot take
// the lock. (A peer that is lost is another case: the session then waits for the action; see
// TestRunLostPeerDuringAnUpgradeKeepsTheSessionUntilItIsDone.)
func TestSessionUpgradeOutlivesTheSessionContext(t *testing.T) {
	e := newSessEnv(t)
	gate, marker := holdUpgrade(e)
	s := e.open()
	s.run(1, ActionAptUpgrade, nil)
	if m := s.recvMap(); m["type"] != "started" {
		t.Fatalf("%v", m)
	}
	e.waitCall("apt-get")
	e.cancel() // the session's context ends; the console itself goes on
	res := e.result()
	if res.Reason != "agent stopping" {
		t.Errorf("%+v", res)
	}
	time.Sleep(300 * time.Millisecond)
	if !e.lockHeld() {
		t.Fatal("the lock was let go while the upgrade runs")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the upgrade finished by itself")
	}
	if n := len(e.audit.events(t, "result")); n != 0 {
		t.Errorf("%d result lines before the upgrade ended", n)
	}

	// A new session gets no lock while the upgrade runs, and can still look.
	s2 := e.another()
	ctx2, cancel2 := context.WithCancel(e.g.ctx)
	defer cancel2()
	res2 := make(chan sessionResult, 1)
	a, b := net.Pipe()
	go func() { res2 <- s2.run(ctx2, a) }()
	side, err := e.rb.accept(b, rbOptions{})
	if err != nil {
		t.Fatal(err)
	}
	side.open(testHost, "bob@example.org", "b1")
	r := side.doAction(1, ActionAptUpdate, nil)
	errDoc, _ := r.Done["error"].(map[string]any)
	if r.Done["ok"] != false || errDoc == nil || errDoc["code"] != "refused" || errDoc["message"] != "another console action is still running" {
		t.Errorf("update during the upgrade: %+v", r.Done)
	}
	if r := side.doAction(2, ActionUnitStatus, map[string]any{"unit": "a.service"}); r.Done["ok"] != true {
		t.Errorf("status during the upgrade: %+v", r.Done)
	}
	side.send(map[string]any{"type": "end"})
	side.expectEOF()
	<-res2

	if err := os.WriteFile(gate, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 20*time.Second, "the result of the upgrade", func() bool {
		for _, r := range e.audit.events(t, "result") {
			if r["action"] == ActionAptUpgrade {
				return true
			}
		}
		return false
	})
	for _, r := range e.audit.events(t, "result") {
		if r["action"] == ActionAptUpgrade && (r["ok"] != true || r["exit"] != 0.0) {
			t.Errorf("result line %v", r)
		}
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("the upgrade did not run to its end: %v", err)
	}
	waitFor(t, 10*time.Second, "the lock to be let go", func() bool { return !e.lockHeld() })
}

// When the agent itself stops, the upgrade gets SIGTERM (and its process may end in an orderly way).
func TestSessionUpgradeGetsSIGTERMWhenTheAgentStops(t *testing.T) {
	e := newSessEnv(t)
	e.s.runner.killGrace = 10 * time.Second // the trap needs time to run before SIGKILL
	termed := filepath.Join(t.TempDir(), "termed")
	// the stub records its call before it runs the snippet: only this file says that the trap is set
	ready := filepath.Join(t.TempDir(), "ready")
	e.st.ctrl("apt-get", `trap "touch '`+termed+`'; exit 0" TERM; touch '`+ready+`'; while true; do sleep 0.05; done`)
	s := e.open()
	s.run(1, ActionAptUpgrade, nil)
	if m := s.recvMap(); m["type"] != "started" {
		t.Fatalf("%v", m)
	}
	waitFor(t, 20*time.Second, "the trap to be set", func() bool {
		_, err := os.Stat(ready)
		return err == nil
	})
	e.rootCancel()
	waitFor(t, 20*time.Second, "the upgrade to get SIGTERM", func() bool {
		_, err := os.Stat(termed)
		return err == nil
	})
	waitFor(t, 20*time.Second, "the result line", func() bool {
		for _, r := range e.audit.events(t, "result") {
			if r["action"] == ActionAptUpgrade && r["error"] == "failed" {
				return true
			}
		}
		return false
	})
	waitFor(t, 10*time.Second, "the lock to be let go", func() bool { return !e.lockHeld() })
}

// another is a second session on the same console: it shares the runner, and with it what the console knows about the
// infra lock.
func (e *sessEnv) another() *session {
	return &session{host: e.s.host, hubURL: e.s.hubURL, hubSession: e.s.hubSession, id: e.s.id, set: e.s.set,
		settingsPath: e.s.settingsPath, offPath: e.s.offPath, hubs: e.s.hubs, runner: e.s.runner, audit: e.s.audit,
		wit: e.s.wit, tm: e.s.tm, now: e.s.now, g: e.s.g, root: e.s.root}
}

// Every line the agent writes fits the limit, however long the package list is.
func TestSessionUpgradableAnswerFitsALine(t *testing.T) {
	e := newSessEnv(t)
	e.st.ctrl("apt-get", `i=0; while [ $i -lt 1000 ]; do echo "Inst pkg$i [1.0] (2.0 Debian:12/stable [amd64])"; i=$((i+1)); done`)
	s := e.open()
	r := s.doAction(1, ActionAptList, nil)
	res, _ := r.Done["result"].(map[string]any)
	pkgs, _ := res["packages"].([]any)
	if r.Done["ok"] != true || len(pkgs) != maxUpgradable || res["total"] != 1000.0 || res["more"] != true {
		t.Errorf("%d packages, total %v, more %v, ok %v", len(pkgs), res["total"], res["more"], r.Done["ok"])
	}
	if s.longest > MaxLine {
		t.Errorf("a line of %d bytes", s.longest)
	}

	// Long texts: the list is cut by size, and the texts by length.
	long := strings.Repeat("n", 250)
	e.st.ctrl("apt-get", `i=0; while [ $i -lt 300 ]; do echo "Inst `+long+` [`+long+`] (`+long+` `+long+` [amd64])"; i=$((i+1)); done`)
	r = s.doAction(2, ActionAptList, nil)
	res, _ = r.Done["result"].(map[string]any)
	pkgs, _ = res["packages"].([]any)
	if len(pkgs) == 0 || len(pkgs) >= 100 || res["total"] != 300.0 || res["more"] != true {
		t.Errorf("%d packages, total %v, more %v", len(pkgs), res["total"], res["more"])
	}
	if name := pkgs[0].(map[string]any)["name"].(string); len(name) != upgradableField {
		t.Errorf("a name of %d bytes", len(name))
	}
	if s.longest > MaxLine {
		t.Errorf("a line of %d bytes", s.longest)
	}

	// A short list is whole.
	e.st.ctrl("apt-get", `echo "Inst a [1] (2 Debian [amd64])"`)
	r = s.doAction(3, ActionAptList, nil)
	res, _ = r.Done["result"].(map[string]any)
	if pkgs, _ = res["packages"].([]any); len(pkgs) != 1 || res["total"] != 1.0 || res["more"] != false {
		t.Errorf("%v", res)
	}
}

// The agent does not send a line that the peer would have to refuse: the session ends with the reason "internal".
func TestSessionOversizeLineEndsTheSession(t *testing.T) {
	e := newSessEnv(t)
	s := e.open()
	if err := e.s.writeLine(make([]byte, MaxLine+1)); err != errLineTooLarge {
		t.Fatalf("writeLine: %v", err)
	}
	msgs := s.drain()
	if end := lastMessage(msgs, "end"); end == nil || end["reason"] != "internal" {
		t.Errorf("messages %v", msgs)
	}
	if s.longest > MaxLine {
		t.Errorf("a line of %d bytes", s.longest)
	}
	if res := e.result(); res.Reason != "internal" || !res.Ready {
		t.Errorf("%+v", res)
	}
	if l := e.audit.events(t, "end"); len(l) != 1 || l[0]["reason"] != "internal" {
		t.Errorf("audit %v", l)
	}
}

// A line of exactly the limit is sent.
func TestSessionLineAtTheLimitIsSent(t *testing.T) {
	e := newSessEnv(t)
	s := e.open()
	line := append([]byte(`{"type":"output","id":1,"data":"`), bytes.Repeat([]byte("a"), MaxLine-34)...)
	line = append(line, '"', '}')
	if len(line) != MaxLine {
		t.Fatalf("test line of %d bytes", len(line))
	}
	// The pipe is not buffered: the write ends only when the peer reads, so the read comes first.
	wrote := make(chan error, 1)
	go func() { wrote <- e.s.writeLine(line) }()
	if m := s.recvMap(); m["type"] != "output" || s.longest != MaxLine {
		t.Errorf("%v, longest %d", m["type"], s.longest)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
}

// Invalid bytes become U+FFFD (three bytes); an output message still carries at most 16 KiB.
func TestSessionOutputChunkIsCappedAfterReplacement(t *testing.T) {
	e := newSessEnv(t)
	e.st.ctrl("systemctl", `i=0; while [ $i -lt 20000 ]; do printf '\377a'; i=$((i+1)); done`)
	s := e.open()
	r := s.doAction(1, ActionUnitStatus, map[string]any{"unit": "a.service"})
	if got := strings.Count(r.Output, "a"); got != 20000 {
		t.Errorf("%d characters came through", got)
	}
	if s.maxData == 0 || s.maxData > outputChunk {
		t.Errorf("an output message of %d bytes, the limit is %d", s.maxData, outputChunk)
	}
}

// A peer that does not read the end message does not hold the session.
func TestSessionEndsWhenThePeerDoesNotReadTheEnd(t *testing.T) {
	e := newSessEnv(t)
	e.s.tm.write = 300 * time.Millisecond
	e.s.set.IdleSeconds = 1
	e.open()
	start := time.Now()
	res := e.result() // nothing is read from here on
	if res.Reason != "idle" || time.Since(start) > 15*time.Second {
		t.Errorf("%+v after %v", res, time.Since(start))
	}
	if l := e.audit.events(t, "end"); len(l) != 1 || l[0]["reason"] != "idle" {
		t.Errorf("audit %v", l)
	}
}

// The agent ends the TLS session with close_notify, so that the peer sees an orderly end and not a cut stream.
func TestSessionClosesTLSCleanly(t *testing.T) {
	cases := map[string]struct {
		setup func(e *sessEnv)
		act   func(s *rbSide)
	}{
		"the peer ends it":  {func(e *sessEnv) {}, func(s *rbSide) { s.send(map[string]any{"type": "end"}) }},
		"the agent ends it": {func(e *sessEnv) { e.s.set.SessionSeconds = 1 }, func(s *rbSide) {}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newSessEnv(t)
			c.setup(e)
			s := e.open()
			c.act(s)
			for {
				_, err := s.recvLine(10 * time.Second)
				if err == nil {
					continue
				}
				if err != io.EOF {
					t.Fatalf("the stream ended with %v, want a clean close", err)
				}
				break
			}
		})
	}
}

// A run that cannot be started is answered and audited: it has a result line and no action line.
func TestSessionRefusedRunsAreAudited(t *testing.T) {
	e := newSessEnv(t)
	e.s.set.SessionSeconds = 2 // the first run must reach the agent before the limit does
	gate, _ := holdUpgrade(e)  // the upgrade runs until the test has seen the third answer
	s := e.open()
	s.run(1, ActionAptUpgrade, nil)
	if m := s.recvMap(); m["type"] != "started" {
		t.Fatalf("%v", m)
	}
	s.run(2, ActionAptList, nil)
	if m := s.recvMap(); m["id"] != 2.0 || m["error"].(map[string]any)["code"] != "busy" {
		t.Fatalf("%v", m)
	}
	// The session limit comes while the upgrade runs: the session ends when it is over, and a run meanwhile is refused. The
	// pause is a minimum (the limit is two seconds), and the upgrade cannot end before the test lets it.
	time.Sleep(2300 * time.Millisecond)
	s.run(3, ActionAptList, nil)
	var third map[string]any
	for third == nil {
		if m := s.recvMap(); m["type"] == "done" && m["id"] == 3.0 {
			third = m
		}
	}
	if err := os.WriteFile(gate, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if third["ok"] != false || third["error"].(map[string]any)["code"] != "busy" {
		t.Errorf("%v", third)
	}
	s.drain()
	got := map[float64]string{}
	for _, r := range e.audit.events(t, "result") {
		got[r["id"].(float64)], _ = r["error"].(string)
	}
	if len(got) != 3 || got[1] != "" || got[2] != "busy" || got[3] != "busy" {
		t.Errorf("result lines %v", got)
	}
	if n := len(e.audit.events(t, "action")); n != 1 {
		t.Errorf("%d action lines: a refused run has none", n)
	}
}
