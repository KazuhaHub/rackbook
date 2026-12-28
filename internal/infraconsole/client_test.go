package infraconsole

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func newEnv(t *testing.T) (*Client, *fakeHub) {
	t.Helper()
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	h := newFakeHub(t, key)
	return &Client{Socket: h.sock, Key: key}, h
}

func open(t *testing.T, c *Client, h *fakeHub) *Session {
	t.Helper()
	s, err := c.Open(context.Background(), h.host, h.id.Recipient(), "alice@example.org", "rb-17")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(s.abort)
	return s
}

func TestHosts(t *testing.T) {
	c, h := newEnv(t)
	h.hosts = []string{"web1", "web2"}
	got, err := c.Hosts(context.Background())
	if err != nil || !reflect.DeepEqual(got, []string{"web1", "web2"}) {
		t.Fatalf("%v %v", got, err)
	}
}

func TestHostsAnswerOfFiveHundredHosts(t *testing.T) {
	c, h := newEnv(t)
	for i := 0; i < 500; i++ {
		h.hosts = append(h.hosts, fmt.Sprintf("host-%03d.example.org", i))
	}
	got, err := c.Hosts(context.Background())
	if err != nil || !reflect.DeepEqual(got, h.hosts) {
		t.Fatalf("%d hosts, %v", len(got), err)
	}
}

func TestHostsAnswerThatIsTooLong(t *testing.T) {
	c, h := newEnv(t)
	h.hosts = []string{strings.Repeat("x", maxHostsReply+10)}
	var de *DialError
	if _, err := c.Hosts(context.Background()); !errors.As(err, &de) || de.Detail != "io" {
		t.Fatalf("%v", err)
	}
}

func TestHubSessionIdIsThirtyTwoLowercaseHexDigits(t *testing.T) {
	for _, id := range []string{"", "abc", strings.Repeat("ab", 17), strings.Repeat("AB", 16), strings.Repeat("zz", 16), strings.Repeat("ab", 15) + "a\n"} {
		c, h := newEnv(t)
		h.hubSession = id
		_, err := c.Open(context.Background(), h.host, h.id.Recipient(), "alice", "rb-1")
		var de *DialError
		if !errors.As(err, &de) || de.Detail != "io" {
			t.Errorf("%q: %v", id, err)
		}
	}
}

func TestGoodSession(t *testing.T) {
	for _, split := range []bool{false, true} {
		c, h := newEnv(t)
		h.split = split // false: the answer line and the TLS bytes come in one segment, so the line must be read byte by byte
		var runMsg map[string]any
		var after []map[string]any
		h.script = func(a *fakeAgent) {
			runMsg, _ = a.recv(agentWait)
			a.send(map[string]any{"type": "started", "id": 1})
			a.send(map[string]any{"type": "output", "id": 1, "data": "one\n"})
			a.send(map[string]any{"type": "output", "id": 1, "data": "two\n"})
			a.send(map[string]any{"type": "done", "id": 1, "ok": true, "exit": 0, "tookMs": 12, "truncated": false, "result": map[string]any{"total": 3}})
			after = a.readUntilClosed()
		}
		s := open(t, c, h)
		if s.HubSession() != h.hubSession || s.Ready().Session != h.hubSession || !s.Offers("unit.status") || s.Offers("rm.all") || s.Ready().SessionSeconds != 1800 {
			t.Errorf("ready %+v", s.Ready())
		}
		var evs []Event
		d, err := s.Run(context.Background(), "unit.status", json.RawMessage(` {"unit": "nginx.service"} `), func(e Event) { evs = append(evs, e) })
		if err != nil {
			t.Fatal(err)
		}
		want := []Event{{Type: "started"}, {Type: "output", Data: "one\n"}, {Type: "output", Data: "two\n"}}
		if !reflect.DeepEqual(evs, want) || !d.OK || d.TookMs != 12 || d.Exit != 0 || d.Error != nil || string(d.Result) != `{"total":3}` {
			t.Errorf("events %+v done %+v", evs, d)
		}
		s.End("done")
		h.waitFinished()
		if hello := h.helloMsg(); hello["type"] != "hello" || hello["who"] != "alice@example.org" || hello["ref"] != "rb-17" || len(hello) != 3 {
			t.Errorf("hello %v", hello)
		}
		if runMsg["type"] != "run" || runMsg["id"] != float64(1) || runMsg["action"] != "unit.status" || !reflect.DeepEqual(runMsg["args"], map[string]any{"unit": "nginx.service"}) {
			t.Errorf("run %v", runMsg)
		}
		if len(after) != 1 || after[0]["type"] != "end" || after[0]["reason"] != "done" {
			t.Errorf("after the action: %v", after)
		}
		h.mu.Lock()
		if h.plainLen != 86 || !h.ekmOK {
			t.Errorf("challenge: %d bytes, exporter %v", h.plainLen, h.ekmOK)
		}
		h.mu.Unlock()
	}
}

func TestSocketErrors(t *testing.T) {
	for _, code := range []string{"not_listening", "busy", "unknown_host", "bad_request", "too_many"} {
		c, h := newEnv(t)
		h.connectErr = code
		_, err := c.Open(context.Background(), h.host, h.id.Recipient(), "alice", "rb-1")
		var se *SocketError
		if !errors.As(err, &se) || se.Code != code {
			t.Errorf("%s: %v", code, err)
		}
	}
}

func TestDialErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the error codes of a unix socket differ on Windows")
	}
	key, _ := GenerateKey()
	dir, err := os.MkdirTemp("", "c")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	c := &Client{Socket: filepath.Join(dir, "none"), Key: key}
	var de *DialError
	if _, err := c.Hosts(context.Background()); !errors.As(err, &de) || de.Detail != "missing" {
		t.Errorf("missing: %v", err)
	}
	// a socket file nobody listens on any more
	stale := filepath.Join(dir, "stale")
	ln, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	c.Socket = stale
	if _, err := c.Open(context.Background(), "web1", mustRecipient(t), "alice", "rb-1"); !errors.As(err, &de) || de.Detail != "refused" {
		t.Errorf("refused: %v", err)
	}
}

func TestInvalidHelloValuesAreRefusedBeforeDialling(t *testing.T) {
	c, h := newEnv(t)
	c.Socket = filepath.Join(filepath.Dir(h.sock), "nowhere")
	for name, c2 := range map[string][2]string{
		"empty who":       {"", "rb-1"},
		"leading space":   {" alice", "rb-1"},
		"control":         {"al\nice", "rb-1"},
		"too long":        {strings.Repeat("a", 257), "rb-1"},
		"not utf-8":       {"a\xffb", "rb-1"},
		"ref with space":  {"alice", "rb 1"},
		"ref with colon":  {"alice", "rb:1"},
		"ref of 65 bytes": {"alice", strings.Repeat("a", 65)},
	} {
		if _, err := c.Open(context.Background(), "web1", h.id.Recipient(), c2[0], c2[1]); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the longest values that are fine get as far as the socket
	if _, err := c.Open(context.Background(), "web1", h.id.Recipient(), strings.Repeat("a", 256), strings.Repeat("a", 64)); errors.Is(err, ErrInvalid) {
		t.Errorf("the longest values were refused: %v", err)
	}
	if _, err := c.Open(context.Background(), "web1", h.id.Recipient(), "alice", ""); errors.Is(err, ErrInvalid) {
		t.Errorf("an empty ref is allowed: %v", err)
	}
}

func TestWrongPinEndsInATLSError(t *testing.T) {
	c, h := newEnv(t)
	h.pin = "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	_, err := c.Open(context.Background(), h.host, h.id.Recipient(), "alice", "rb-1")
	var se *SessionError
	if !errors.As(err, &se) || se.Reason != "tls" {
		t.Fatalf("%v", err)
	}
	if r, ok := AgentReason(err); !ok || r != "tls" {
		t.Errorf("reason %q %v", r, ok)
	}
}

func TestNoALPNIsRefused(t *testing.T) {
	c, h := newEnv(t)
	h.noALPN = true
	_, err := c.Open(context.Background(), h.host, h.id.Recipient(), "alice", "rb-1")
	if r, ok := AgentReason(err); !ok || r != "alpn" {
		t.Fatalf("%v", err)
	}
}

func TestAuthFailures(t *testing.T) {
	for name, c := range map[string]struct {
		want   string
		answer func(a *fakeAgent, nonce string)
		silent bool
	}{
		"wrong host": {"wrong_host", func(a *fakeAgent, nonce string) {
			a.send(map[string]any{"type": "auth", "host": "web2", "nonce": nonce})
		}, false},
		"wrong nonce": {"wrong_nonce", func(a *fakeAgent, nonce string) {
			a.send(map[string]any{"type": "auth", "host": "web1", "nonce": strings.Repeat("0", 64)})
		}, false},
		"empty nonce": {"wrong_nonce", func(a *fakeAgent, nonce string) { a.send(map[string]any{"type": "auth", "host": "web1", "nonce": ""}) }, false},
		"wrong type": {"bad_message", func(a *fakeAgent, nonce string) {
			a.send(map[string]any{"type": "ready", "host": "web1", "nonce": nonce})
		}, false},
		"extra field": {"bad_message", func(a *fakeAgent, nonce string) {
			a.send(map[string]any{"type": "auth", "host": "web1", "nonce": nonce, "x": 1})
		}, false},
		"not JSON":     {"bad_message", func(a *fakeAgent, nonce string) { a.sendRaw([]byte("hello\n")) }, false},
		"closes":       {"no_answer", func(a *fakeAgent, nonce string) { a.close() }, false},
		"says nothing": {"no_answer", nil, true},
	} {
		cl, h := newEnv(t)
		cl.tm = defaultTimings()
		if c.silent {
			cl.tm.auth = 300 * time.Millisecond // the one case that waits for the time to run out
		} else {
			cl.tm.auth = agentWait // the others are answered, or refused, at once: only a slow machine could make them time out
		}
		h.authAnswer, h.silentAuth = c.answer, c.silent
		_, err := cl.Open(context.Background(), h.host, h.id.Recipient(), "alice", "rb-1")
		var ae *AuthError
		if !errors.As(err, &ae) || ae.Reason != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReadyOfAnotherHost(t *testing.T) {
	c, h := newEnv(t)
	h.readyHost = "web2"
	_, err := c.Open(context.Background(), h.host, h.id.Recipient(), "alice", "rb-1")
	if r, _ := AgentReason(err); r != "bad_ready" {
		t.Fatalf("%v", err)
	}
}

func TestActionNotOffered(t *testing.T) {
	c, h := newEnv(t)
	h.readyActions = []string{"unit.status"}
	s := open(t, c, h)
	if s.Offers("apt.upgrade") {
		t.Fatal("offered")
	}
	_, err := s.Run(context.Background(), "apt.upgrade", nil, nil)
	if r, ok := AgentReason(err); !ok || r != "action_not_offered" {
		t.Fatalf("%v", err)
	}
}

func TestRunRefusesWhatTheCatalogRefuses(t *testing.T) {
	c, h := newEnv(t)
	s := open(t, c, h)
	for name, run := range map[string][2]string{
		"unknown action":   {"rm.rf", `{}`},
		"no unit":          {"unit.status", `{}`},
		"unknown argument": {"apt.update", `{"x":1}`},
		"bad unit":         {"unit.restart", `{"unit":"nginx.socket"}`},
	} {
		if _, err := s.Run(context.Background(), run[0], json.RawMessage(run[1]), nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOversizeLineAndUnknownTypeEndTheSession(t *testing.T) {
	for name, send := range map[string]func(a *fakeAgent){
		"oversize": func(a *fakeAgent) { a.sendRaw([]byte(strings.Repeat("a", 64<<10+10) + "\n")) },
		"unknown":  func(a *fakeAgent) { a.send(map[string]any{"type": "banana", "id": 1}) },
		"unknown field": func(a *fakeAgent) {
			a.send(map[string]any{"type": "output", "id": 1, "data": "x", "extra": true})
		},
		"another id": func(a *fakeAgent) { a.send(map[string]any{"type": "started", "id": 2}) },
		"not JSON":   func(a *fakeAgent) { a.sendRaw([]byte("nope\n")) },
	} {
		c, h := newEnv(t)
		var after []map[string]any
		h.script = func(a *fakeAgent) {
			a.recv(agentWait) // the run
			send(a)
			after = a.readUntilClosed()
		}
		s := open(t, c, h)
		_, err := s.Run(context.Background(), "apt.update", nil, nil)
		var se *SessionError
		if !errors.As(err, &se) || se.Reason != "protocol" {
			t.Errorf("%s: %v", name, err)
		}
		h.waitFinished()
		if len(after) == 0 || after[len(after)-1]["type"] != "end" || after[len(after)-1]["reason"] != "protocol" {
			t.Errorf("%s: the agent saw %v", name, after)
		}
	}
}

func TestCancelOfAnActionThatCannotBeCancelled(t *testing.T) {
	c, h := newEnv(t)
	release := make(chan struct{})
	var cancelMsg map[string]any
	h.script = func(a *fakeAgent) {
		a.recv(agentWait) // the run
		a.send(map[string]any{"type": "started", "id": 1})
		cancelMsg, _ = a.recv(agentWait)
		a.send(map[string]any{"type": "error", "id": 1, "code": "not_cancellable", "message": "apt.upgrade cannot be cancelled"})
		<-release
		a.send(map[string]any{"type": "done", "id": 1, "ok": true, "exit": 0, "tookMs": 5, "truncated": false})
		a.readUntilClosed()
	}
	s := open(t, c, h)
	var got []Event
	d, err := s.Run(context.Background(), "apt.upgrade", nil, func(e Event) {
		got = append(got, e)
		switch e.Type {
		case "started":
			if err := s.Cancel(1); err != nil {
				t.Error(err)
			}
		case "error":
			close(release)
		}
	})
	if err != nil || !d.OK {
		t.Fatalf("%+v %v", d, err)
	}
	if len(got) != 2 || got[1].Type != "error" || got[1].Code != "not_cancellable" {
		t.Errorf("events %+v", got)
	}
	if cancelMsg["type"] != "cancel" || cancelMsg["id"] != float64(1) {
		t.Errorf("cancel %v", cancelMsg)
	}
	s.End("done")
}

func TestEndBeforeDoneAndLostConnection(t *testing.T) {
	c, h := newEnv(t)
	h.script = func(a *fakeAgent) {
		a.recv(agentWait)
		a.send(map[string]any{"type": "started", "id": 1})
		a.send(map[string]any{"type": "end", "reason": "switched off"})
		a.readUntilClosed()
	}
	s := open(t, c, h)
	_, err := s.Run(context.Background(), "apt.update", nil, nil)
	var ee *EndedError
	if !errors.As(err, &ee) || ee.Reason != "switched off" {
		t.Errorf("end: %v", err)
	}

	c, h = newEnv(t)
	h.script = func(a *fakeAgent) {
		a.recv(agentWait)
		a.close()
	}
	s = open(t, c, h)
	if _, err = s.Run(context.Background(), "apt.update", nil, nil); !errors.Is(err, ErrLost) {
		t.Errorf("EOF: %v", err)
	}
}

func TestSilenceIsATimeoutAndAContextEndsARun(t *testing.T) {
	c, h := newEnv(t)
	c.tm = defaultTimings()
	c.tm.margin = -(30*time.Second - 200*time.Millisecond) // reboot and unit.status wait 30 s plus the margin
	h.script = func(a *fakeAgent) { a.readUntilClosed() }
	s := open(t, c, h)
	if _, err := s.Run(context.Background(), "unit.status", json.RawMessage(`{"unit":"a.service"}`), nil); !errors.Is(err, ErrTimeout) {
		t.Errorf("timeout: %v", err)
	}

	c, h = newEnv(t)
	h.script = func(a *fakeAgent) { a.readUntilClosed() }
	s = open(t, c, h)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	if _, err := s.Run(ctx, "unit.status", json.RawMessage(`{"unit":"a.service"}`), nil); !errors.Is(err, context.Canceled) {
		t.Errorf("context: %v", err)
	}
}

func TestOpenEndsWithItsContext(t *testing.T) {
	c, h := newEnv(t)
	h.silentAuth = true
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	if _, err := c.Open(ctx, h.host, h.id.Recipient(), "alice", "rb-1"); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
}

func TestEndSendsCloseNotify(t *testing.T) {
	c, h := newEnv(t)
	var closedClean bool
	h.script = func(a *fakeAgent) {
		m, _ := a.recv(agentWait)
		if m["type"] != "end" || m["reason"] != "done" {
			t.Errorf("end message %v", m)
		}
		// a clean close is io.EOF from the TLS layer (close_notify), not a reset
		_, err := a.recv(agentWait)
		closedClean = err != nil && strings.Contains(err.Error(), "EOF")
	}
	s := open(t, c, h)
	s.End("done")
	s.End("again") // harmless
	h.waitFinished()
	if !closedClean {
		t.Error("the connection did not end with a close_notify")
	}
}

func mustRecipient(t *testing.T) age.Recipient {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient()
}
