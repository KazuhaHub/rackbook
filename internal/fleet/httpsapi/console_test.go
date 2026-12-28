//go:build linux

package httpsapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/kazuhahub/rackbook/internal/fleet/state"
)

// ---- helpers ----

// freshNonce puts a nonce for host in the store, as /v1/challenge would, without going through its rate limit.
func (h *testHub) freshNonce(t *testing.T, host string) string {
	t.Helper()
	n, err := newNonce(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.nonces.issue(host, n, h.now); err != nil {
		t.Fatal(err)
	}
	return nonceHex(n)
}

// doH2 sends a request straight to the handler as if it had arrived over HTTP/2.
func (h *testHub) doH2(t *testing.T, method, path, remote string, hdr http.Header) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, "https://hub.example.org"+path, nil)
	req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
	req.RemoteAddr = remote
	if hdr != nil {
		req.Header = hdr
	}
	rec := &recorder{header: http.Header{}, code: 200}
	h.s.Handler().ServeHTTP(rec, req)
	return rec.code, rec.body.String()
}

// consoleHub is a hub with the console on, served over real HTTP/2, and a unix socket for the Rackbook side.
type consoleHub struct {
	*testHub
	ts   *httptest.Server
	sock string
}

func newConsoleHub(t *testing.T, tune func(*Console, *http.Server)) *consoleHub {
	t.Helper()
	h := newHub(t)
	h.s.Console = NewConsole(func(host string) bool { _, ok := h.s.Recipients[host]; return ok })
	h.s.Console.Hold = 30 * time.Second
	h.s.Console.ConnectWait = 300 * time.Millisecond
	ts := httptest.NewUnstartedServer(h.s.Handler())
	ts.EnableHTTP2 = true
	ctx, cancel := context.WithCancel(context.Background())
	ts.Config.BaseContext = func(net.Listener) context.Context { return ctx }
	if tune != nil {
		tune(h.s.Console, ts.Config)
	}
	ts.StartTLS()
	// Cleanups run last in, first out: the held requests are ended before the server waits for them.
	t.Cleanup(ts.Close)
	t.Cleanup(cancel)
	dir, err := os.MkdirTemp("", "c")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ch := &consoleHub{testHub: h, ts: ts, sock: filepath.Join(dir, "s")}
	go h.s.Console.ServeSocket(ctx, ch.sock)
	deadline := time.Now().Add(30 * time.Second)
	for {
		if probeConsoleSocket(ch.sock) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the console socket did not come up")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The probe was accepted and answered, so the hub has counted it; it is closed now, and a test that counts slots starts
	// from none once the hub has seen that.
	ch.waitSocketConns(t, 0)
	return ch
}

// probeConsoleSocket makes a real request, a hosts line, and reads its answer: a bare dial and close can return before the hub
// has accepted the connection, and the hub would then count it after the test thought the slots were free.
func probeConsoleSocket(sock string) bool {
	c, err := net.Dial("unix", sock)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte(`{"apiVersion":"v1","op":"hosts"}` + "\n")); err != nil {
		return false
	}
	var one [1]byte
	for {
		if _, err := io.ReadFull(c, one[:]); err != nil {
			return false
		}
		if one[0] == '\n' {
			return true
		}
	}
}

// waitSocketConns waits until the hub counts exactly n socket connections that are not yet a session.
func (ch *consoleHub) waitSocketConns(t *testing.T, n int) {
	t.Helper()
	c := ch.s.Console
	deadline := time.Now().Add(30 * time.Second)
	for {
		c.mu.Lock()
		got := c.conns
		c.mu.Unlock()
		if got == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the hub counts %d socket connections, want %d", got, n)
		}
		time.Sleep(time.Millisecond)
	}
}

// agentSide is an agent whose attach request was answered.
type agentSide struct {
	resp   *http.Response
	pw     *io.PipeWriter
	cancel context.CancelFunc
	err    error
}

// startAttach plays an agent: it attaches for host and delivers the outcome once the response headers arrive.
func (ch *consoleHub) startAttach(t *testing.T, host, nonce string) <-chan *agentSide {
	t.Helper()
	out := make(chan *agentSide, 1)
	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { pw.Close() })
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ch.ts.URL+"/v1/console/attach/"+host, pr)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/octet-stream")
	if nonce != "" {
		req.Header.Set("X-Infra-Nonce", nonce)
	}
	go func() {
		resp, err := ch.ts.Client().Do(req)
		out <- &agentSide{resp: resp, pw: pw, cancel: cancel, err: err}
	}()
	return out
}

func wantAgent(t *testing.T, c <-chan *agentSide) *agentSide {
	t.Helper()
	select {
	case a := <-c:
		if a.err != nil {
			t.Fatalf("attach: %v", a.err)
		}
		t.Cleanup(func() { a.resp.Body.Close() })
		return a
	case <-time.After(30 * time.Second):
		t.Fatal("the attach request got no answer")
		return nil
	}
}

func (ch *consoleHub) dial(t *testing.T) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", ch.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// readReply reads one JSON line, a byte at a time so that nothing after it is consumed.
func readReply(t *testing.T, c net.Conn) map[string]any {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	var line []byte
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(c, one); err != nil {
			t.Fatalf("reading the reply (have %q): %v", line, err)
		}
		if one[0] == '\n' {
			break
		}
		line = append(line, one[0])
	}
	var doc map[string]any
	if err := json.Unmarshal(line, &doc); err != nil {
		t.Fatalf("reply %q: %v", line, err)
	}
	if doc["apiVersion"] != "v1" {
		t.Errorf("reply without apiVersion: %q", line)
	}
	return doc
}

func replyCode(doc map[string]any) string {
	e, _ := doc["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

// call writes one line on a new connection and reads the reply.
func (ch *consoleHub) call(t *testing.T, line string) (net.Conn, map[string]any) {
	t.Helper()
	c := ch.dial(t)
	if _, err := c.Write([]byte(line + "\n")); err != nil {
		t.Fatal(err)
	}
	return c, readReply(t, c)
}

func (ch *consoleHub) listening(t *testing.T) []string {
	t.Helper()
	c, doc := ch.call(t, `{"apiVersion":"v1","op":"hosts"}`)
	c.Close()
	if doc["ok"] != true {
		t.Fatalf("hosts: %v", doc)
	}
	var out []string
	for _, v := range doc["listening"].([]any) {
		out = append(out, v.(string))
	}
	return out
}

func (ch *consoleHub) waitListening(t *testing.T, want ...string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		got := ch.listening(t)
		if len(got) == len(want) && (len(got) == 0 || reflect.DeepEqual(got, want)) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("listening %v, want %v", got, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// pair attaches an agent for host and connects Rackbook to it.
func (ch *consoleHub) pair(t *testing.T, host string) (*agentSide, net.Conn, string) {
	t.Helper()
	res := ch.startAttach(t, host, ch.freshNonce(t, host))
	ch.waitListening(t, host)
	c, doc := ch.call(t, `{"apiVersion":"v1","op":"connect","host":"`+host+`"}`)
	if doc["ok"] != true {
		t.Fatalf("connect: %v", doc)
	}
	session, _ := doc["session"].(string)
	a := wantAgent(t, res)
	if a.resp.StatusCode != 200 {
		t.Fatalf("attach answered %d", a.resp.StatusCode)
	}
	if got := a.resp.Header.Get("X-Infra-Console-Session"); got != session || len(session) != 32 {
		t.Errorf("session ids differ: header %q, socket %q", got, session)
	}
	return a, c, session
}

func readAllWithin(t *testing.T, r io.Reader, d time.Duration) []byte {
	t.Helper()
	type res struct {
		b   []byte
		err error
	}
	c := make(chan res, 1)
	go func() { b, err := io.ReadAll(r); c <- res{b, err} }()
	select {
	case x := <-c:
		return x.b
	case <-time.After(d):
		t.Fatal("the stream did not end")
		return nil
	}
}

func allBytes() []byte {
	b := make([]byte, 256)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// exchange sends arbitrary bytes both ways and checks they arrive unchanged.
func exchange(t *testing.T, a *agentSide, c net.Conn) {
	t.Helper()
	msg := allBytes()
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(a.resp.Body, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("rackbook to agent: %v, equal %v", err, bytes.Equal(got, msg))
	}
	back := append(allBytes()[128:], allBytes()[:128]...)
	if _, err := a.pw.Write(back); err != nil {
		t.Fatal(err)
	}
	got = make([]byte, len(back))
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, back) {
		t.Fatalf("agent to rackbook: %v, equal %v", err, bytes.Equal(got, back))
	}
	_ = c.SetReadDeadline(time.Time{})
}

// ---- the attach request ----

func TestConsoleAbsentWithoutConfigIsTodays404(t *testing.T) {
	h := newHub(t)
	wantCode, want := h.do(t, "POST", "/v1/nothing", "")
	if wantCode != 404 {
		t.Fatalf("baseline %d", wantCode)
	}
	for _, m := range []string{"POST", "GET"} {
		code, doc := h.do(t, m, "/v1/console/attach/h1", "")
		if code != 404 || !reflect.DeepEqual(doc, want) {
			t.Errorf("%s attach without console: %d %v, want %v", m, code, doc, want)
		}
	}
	// The event path exists only with an event store.
	h.s.Events = nil
	if code, doc := h.do(t, "POST", "/v1/console/event", "{}"); code != 404 || !reflect.DeepEqual(doc, want) {
		t.Errorf("event without a store: %d %v", code, doc)
	}
}

func TestConsoleAttachNeedsHTTP2AndPost(t *testing.T) {
	h := newHub(t)
	h.s.Console = NewConsole(nil)
	code, doc := h.do(t, "POST", "/v1/console/attach/h1", "")
	if code != 400 || errCode(doc) != "http2_required" {
		t.Errorf("HTTP/1: %d %v", code, doc)
	}
	if code, _ := h.doH2(t, "GET", "/v1/console/attach/h1", "192.0.2.1:1", nil); code != 405 {
		t.Errorf("GET: %d", code)
	}
}

func TestConsoleNonceRefusalsAreAlike(t *testing.T) {
	h := newHub(t)
	h.s.Console = NewConsole(nil)
	h.s.Console.Hold = 50 * time.Millisecond
	hdr := func(n string) http.Header {
		v := http.Header{}
		if n != "" {
			v.Set("X-Infra-Nonce", n)
		}
		return v
	}
	n2 := h.freshNonce(t, "h2")
	other := h.freshNonce(t, "h1")
	var wantBody string
	for i, c := range []struct{ host, nonce string }{
		{"h1", ""}, {"h1", "zz"}, {"h1", strings.Repeat("0", 64)}, {"h1", n2}, {"nobody", other}, {"nobody", ""},
	} {
		code, body := h.doH2(t, "POST", "/v1/console/attach/"+c.host, "192.0.2.1:1", hdr(c.nonce))
		if code != 401 || !strings.Contains(body, `"bad_nonce"`) {
			t.Fatalf("case %d: %d %s", i, code, body)
		}
		if i == 0 {
			wantBody = body
		} else if body != wantBody {
			t.Errorf("case %d: %s differs from %s", i, body, wantBody)
		}
	}
	// The nonce of h2 was not used up by the attempt of h1.
	if code, _ := h.doH2(t, "POST", "/v1/console/attach/h2", "192.0.2.1:1", hdr(n2)); code != 204 {
		t.Errorf("the nonce of h2 was spent: %d", code)
	}
	// A nonce works once.
	if code, _ := h.doH2(t, "POST", "/v1/console/attach/h1", "192.0.2.1:1", hdr(other)); code != 204 {
		t.Errorf("first use: %d", code)
	}
	if code, body := h.doH2(t, "POST", "/v1/console/attach/h1", "192.0.2.1:1", hdr(other)); code != 401 || body != wantBody {
		t.Errorf("second use: %d %s", code, body)
	}
}

func TestConsoleAttachIsRateLimited(t *testing.T) {
	h := newHub(t)
	h.s.Console = NewConsole(nil)
	for i := 0; i < 10; i++ {
		if code, _ := h.doH2(t, "POST", "/v1/console/attach/h1", "192.0.2.5:1", nil); code != 401 {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	if code, body := h.doH2(t, "POST", "/v1/console/attach/h1", "192.0.2.5:1", nil); code != 429 || !strings.Contains(body, "rate_limited") {
		t.Errorf("11th request: %d %s", code, body)
	}
	// Another address has its own bucket.
	if code, _ := h.doH2(t, "POST", "/v1/console/attach/h1", "192.0.2.6:1", nil); code != 401 {
		t.Errorf("other address: %d", code)
	}
}

func TestConsoleHoldEndsWith204(t *testing.T) {
	ch := newConsoleHub(t, func(c *Console, _ *http.Server) { c.Hold = 200 * time.Millisecond })
	began := time.Now()
	a := wantAgent(t, ch.startAttach(t, "h1", ch.freshNonce(t, "h1")))
	if a.resp.StatusCode != 204 {
		t.Fatalf("status %d", a.resp.StatusCode)
	}
	if d := time.Since(began); d < 150*time.Millisecond {
		t.Errorf("answered after %v, before the hold ended", d)
	}
	if b, _ := io.ReadAll(a.resp.Body); len(b) != 0 {
		t.Errorf("body %q", b)
	}
	ch.waitListening(t)
}

func TestConsolePairingRelaysBytesBothWays(t *testing.T) {
	ch := newConsoleHub(t, nil)
	a, c, _ := ch.pair(t, "h1")
	exchange(t, a, c)
	exchange(t, a, c)
	// Rackbook ends the session: the agent's response ends, and the host is free again.
	c.Close()
	readAllWithin(t, a.resp.Body, 30*time.Second)
	deadline := time.Now().Add(30 * time.Second)
	for {
		c2, doc := ch.call(t, `{"apiVersion":"v1","op":"connect","host":"h1"}`)
		c2.Close()
		if replyCode(doc) == "not_listening" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the host stays busy: %v", doc)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestConsoleAgentEndsTheSession(t *testing.T) {
	ch := newConsoleHub(t, nil)
	a, c, _ := ch.pair(t, "h1")
	exchange(t, a, c)
	a.pw.Close()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	if b, err := io.ReadAll(c); err != nil || len(b) != 0 {
		t.Errorf("rackbook side after the agent closed: %q %v", b, err)
	}
}

func TestConsoleSecondListenerReplacesTheFirst(t *testing.T) {
	ch := newConsoleHub(t, func(c *Console, _ *http.Server) { c.Hold = 30 * time.Second })
	first := ch.startAttach(t, "h1", ch.freshNonce(t, "h1"))
	ch.waitListening(t, "h1")
	second := ch.startAttach(t, "h1", ch.freshNonce(t, "h1"))
	a1 := wantAgent(t, first)
	if a1.resp.StatusCode != 204 {
		t.Fatalf("the replaced listener got %d", a1.resp.StatusCode)
	}
	ch.waitListening(t, "h1")
	c, doc := ch.call(t, `{"apiVersion":"v1","op":"connect","host":"h1"}`)
	if doc["ok"] != true {
		t.Fatalf("connect: %v", doc)
	}
	a2 := wantAgent(t, second)
	if a2.resp.StatusCode != 200 {
		t.Fatalf("the newer listener got %d", a2.resp.StatusCode)
	}
	exchange(t, a2, c)
}

func TestConsoleBusyAndUnknownAndNotListening(t *testing.T) {
	ch := newConsoleHub(t, nil)
	if _, doc := ch.call(t, `{"apiVersion":"v1","op":"connect","host":"nobody"}`); replyCode(doc) != "unknown_host" || doc["ok"] != false {
		t.Errorf("unknown host: %v", doc)
	}
	began := time.Now()
	if _, doc := ch.call(t, `{"apiVersion":"v1","op":"connect","host":"h2"}`); replyCode(doc) != "not_listening" {
		t.Errorf("nobody listens: %v", doc)
	}
	if d := time.Since(began); d < 250*time.Millisecond {
		t.Errorf("not_listening after %v: the connect did not wait", d)
	}
	a, c, _ := ch.pair(t, "h1")
	if _, doc := ch.call(t, `{"apiVersion":"v1","op":"connect","host":"h1"}`); replyCode(doc) != "busy" {
		t.Errorf("second connect: %v", doc)
	}
	exchange(t, a, c) // the first session is not disturbed
}

func TestConsoleConnectWaitsForTheNextHold(t *testing.T) {
	ch := newConsoleHub(t, func(c *Console, _ *http.Server) { c.ConnectWait = 30 * time.Second })
	reply := make(chan map[string]any, 1)
	go func() {
		c, err := net.Dial("unix", ch.sock)
		if err != nil {
			reply <- nil
			return
		}
		defer c.Close()
		c.Write([]byte(`{"apiVersion":"v1","op":"connect","host":"h1"}` + "\n"))
		var line []byte
		one := make([]byte, 1)
		for {
			if _, err := io.ReadFull(c, one); err != nil || one[0] == '\n' {
				break
			}
			line = append(line, one[0])
		}
		var doc map[string]any
		json.Unmarshal(line, &doc)
		reply <- doc
	}()
	// The connect is waiting when the agent attaches: the hub counts its socket connection once it has accepted it. (Whether the
	// connect then waits for the agent or finds it already listening, it gets the pairing: the test does not depend on it.)
	ch.waitSocketConns(t, 1)
	a := wantAgent(t, ch.startAttach(t, "h1", ch.freshNonce(t, "h1")))
	if a.resp.StatusCode != 200 {
		t.Fatalf("attach %d", a.resp.StatusCode)
	}
	select {
	case doc := <-reply:
		if doc["ok"] != true {
			t.Errorf("connect: %v", doc)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no reply")
	}
}

func TestConsoleAgentGoingAwayDuringTheHold(t *testing.T) {
	ch := newConsoleHub(t, nil)
	res := ch.startAttach(t, "h1", ch.freshNonce(t, "h1"))
	ch.waitListening(t, "h1")
	// The agent's connection breaks.
	ch.ts.CloseClientConnections()
	_ = res
	ch.waitListening(t)
	if _, doc := ch.call(t, `{"apiVersion":"v1","op":"connect","host":"h1"}`); replyCode(doc) != "not_listening" {
		t.Errorf("connect after the agent left: %v", doc)
	}
}

func TestConsoleHostsListsTheListeners(t *testing.T) {
	ch := newConsoleHub(t, nil)
	ch.waitListening(t)
	ch.startAttach(t, "h2", ch.freshNonce(t, "h2"))
	ch.startAttach(t, "h1", ch.freshNonce(t, "h1"))
	ch.waitListening(t, "h1", "h2")
}

func TestConsoleByteCapEndsTheSession(t *testing.T) {
	ch := newConsoleHub(t, func(c *Console, _ *http.Server) { c.MaxBytes = 1000 })
	a, c, _ := ch.pair(t, "h1")
	go func() { c.Write(bytes.Repeat([]byte{7}, 3000)) }()
	got := readAllWithin(t, a.resp.Body, 30*time.Second)
	if len(got) != 1000 {
		t.Errorf("the agent received %d bytes, want exactly the cap", len(got))
	}

	// The same cap holds for the other direction.
	a, c, _ = ch.pair(t, "h2")
	go func() { a.pw.Write(bytes.Repeat([]byte{9}, 3000)) }()
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	back, _ := io.ReadAll(c)
	if len(back) != 1000 {
		t.Errorf("rackbook received %d bytes, want exactly the cap", len(back))
	}
}

// When the session ends while the agent reads nothing of what Rackbook sent, the handler gives up the stalled write and
// returns at once: it must not leave a copy that still writes to a finished response.
func TestConsoleSessionEndsWhileTheAgentDoesNotRead(t *testing.T) {
	ch := newConsoleHub(t, func(c *Console, _ *http.Server) { c.Hold = 30 * time.Second })
	a, c, _ := ch.pair(t, "h1")
	// Far more than the agent's window: the copy to the agent stalls, and the agent reads none of it.
	go func() { c.Write(bytes.Repeat([]byte{1}, 24<<20)) }()
	// The copy to the agent stalls once the window is full. The pause gives it time to; if it has not stalled yet the test is
	// weaker, not wrong.
	time.Sleep(500 * time.Millisecond)
	a.pw.Close() // the agent ends the stream
	began := time.Now()
	ch.startAttach(t, "h1", ch.freshNonce(t, "h1"))
	ch.waitListening(t, "h1")
	for {
		c2, doc := ch.call(t, `{"apiVersion":"v1","op":"connect","host":"h1"}`)
		if doc["ok"] == true {
			c2.Close()
			break
		}
		if replyCode(doc) != "busy" || time.Since(began) > 30*time.Second {
			t.Fatalf("the host is not free %v after the session ended: %v", time.Since(began), doc)
		}
		c2.Close()
		time.Sleep(50 * time.Millisecond)
	}
}

func TestConsoleSessionCap(t *testing.T) {
	ch := newConsoleHub(t, func(c *Console, _ *http.Server) { c.MaxSessions = 1; c.Hold = 30 * time.Second })
	a, c, _ := ch.pair(t, "h1")
	ch.startAttach(t, "h2", ch.freshNonce(t, "h2"))
	ch.waitListening(t, "h2")
	if _, doc := ch.call(t, `{"apiVersion":"v1","op":"connect","host":"h2"}`); replyCode(doc) != "too_many" {
		t.Errorf("second session: %v", doc)
	}
	// The session in place goes on, and when it ends the cap is free again.
	exchange(t, a, c)
	c.Close()
	readAllWithin(t, a.resp.Body, 30*time.Second)
	deadline := time.Now().Add(30 * time.Second)
	for {
		c2, doc := ch.call(t, `{"apiVersion":"v1","op":"connect","host":"h2"}`)
		if doc["ok"] == true {
			c2.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the cap stays used: %v", doc)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestConsoleTimeCapEndsTheSession(t *testing.T) {
	ch := newConsoleHub(t, func(c *Console, _ *http.Server) { c.Cap = 400 * time.Millisecond })
	a, c, _ := ch.pair(t, "h1")
	began := time.Now()
	readAllWithin(t, a.resp.Body, 30*time.Second)
	// Well below consoleSlack: without the cap's own timer the request deadline (the cap plus consoleSlack) would end the session
	// too, later, and that must not pass for the cap.
	if d := time.Since(began); d > 10*time.Second {
		t.Errorf("ended after %v", d)
	}
	_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		t.Errorf("rackbook side: %v", err)
	}
}

// The server's own timeouts are 1 s here, as wait_test shortens them; a hold and a session outlive them because the
// handler moves the deadlines.
func TestConsoleOutlivesTheServerTimeouts(t *testing.T) {
	short := func(c *Console, s *http.Server) {
		s.ReadTimeout, s.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
		c.Hold = 2 * time.Second // the hold is far longer than the timeouts, and the pairing below must fit in it on a slow runner
	}
	ch := newConsoleHub(t, short)
	began := time.Now()
	a := wantAgent(t, ch.startAttach(t, "h1", ch.freshNonce(t, "h1")))
	if a.resp.StatusCode != 204 || time.Since(began) < 1900*time.Millisecond {
		t.Fatalf("the hold: status %d after %v", a.resp.StatusCode, time.Since(began))
	}
	a, c, _ := ch.pair(t, "h1")
	time.Sleep(900 * time.Millisecond)
	exchange(t, a, c)
}

// ---- the socket ----

func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "c")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// leftovers lists the entries of dir other than the ones named in keep.
func leftovers(t *testing.T, dir string, keep ...string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		skip := false
		for _, k := range keep {
			skip = skip || e.Name() == k
		}
		if !skip {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestConsoleSocketModeAndStaleFile(t *testing.T) {
	dir := shortDir(t)
	sock := filepath.Join(dir, "s")
	// A socket left behind by a hub that died.
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	if fi, err := os.Lstat(sock); err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("no stale socket: %v", err)
	}
	// The stale socket is given mode 0666 so that the new one (0660) can be told apart from it.
	if err := os.Chmod(sock, 0o666); err != nil {
		t.Fatal(err)
	}
	// From the moment the new socket is at the path, nothing but mode 0660 may be seen there.
	watchStop := make(chan struct{})
	watchDone := make(chan []string)
	go func() {
		var bad []string
		for {
			select {
			case <-watchStop:
				watchDone <- bad
				return
			default:
			}
			if fi, err := os.Lstat(sock); err == nil && fi.Mode()&os.ModeSocket != 0 {
				if p := fi.Mode().Perm(); p != 0o666 && p != 0o660 {
					bad = append(bad, p.String())
				}
			}
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); NewConsole(nil).ServeSocket(ctx, sock) }()
	deadline := time.Now().Add(30 * time.Second)
	for {
		fi, err := os.Lstat(sock)
		if err == nil && fi.Mode().Perm() == 0o660 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the stale socket was not replaced: %v %v", fi, err)
		}
		time.Sleep(time.Millisecond)
	}
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("the new socket does not accept: %v", err)
	}
	c.Close()
	close(watchStop)
	if bad := <-watchDone; len(bad) > 0 {
		t.Errorf("the socket was seen with mode %v", bad)
	}
	if left := leftovers(t, dir, "s"); len(left) > 0 {
		t.Errorf("temporary entries left behind: %v", left)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("ServeSocket did not return")
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Errorf("the socket was not removed on shutdown: %v", err)
	}
	if left := leftovers(t, dir); len(left) > 0 {
		t.Errorf("entries left behind after shutdown: %v", left)
	}
}

func TestConsoleSocketPathThatIsNotASocketIsLeftAlone(t *testing.T) {
	dir := shortDir(t)
	path := filepath.Join(dir, "s")
	if err := os.WriteFile(path, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); NewConsole(nil).ServeSocket(context.Background(), path) }()
	select {
	case <-done: // the console is off; the caller (the hub) goes on
	case <-time.After(30 * time.Second):
		t.Fatal("ServeSocket did not give up")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "keep me" {
		t.Errorf("the file was touched: %q %v", b, err)
	}
	if left := leftovers(t, dir, "s"); len(left) > 0 {
		t.Errorf("temporary entries left behind: %v", left)
	}
}

func TestConsoleSocketPathThatIsTooLongTurnsTheConsoleOff(t *testing.T) {
	dir := shortDir(t)
	path := filepath.Join(dir, strings.Repeat("x", sunPathMax))
	done := make(chan struct{})
	go func() { defer close(done); NewConsole(nil).ServeSocket(context.Background(), path) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("ServeSocket did not give up")
	}
	if left := leftovers(t, dir); len(left) > 0 {
		t.Errorf("temporary entries left behind: %v", left)
	}
}

func TestConsoleSocketRefusesBadFirstLines(t *testing.T) {
	ch := newConsoleHub(t, nil)
	for _, line := range []string{
		`not json`,
		``,
		`{"apiVersion":"v2","op":"hosts"}`,
		`{"apiVersion":"v1","op":"shell"}`,
		`{"apiVersion":"v1","op":"hosts","host":"h1"}`,
		`{"apiVersion":"v1","op":"hosts","extra":1}`,
		`{"apiVersion":"v1","op":"connect"}`,
		`{"apiVersion":"v1","op":"connect","host":"` + strings.Repeat("a", 1100) + `"}`,
		strings.Repeat("a", 2000),
	} {
		c, doc := ch.call(t, line)
		if doc["ok"] != false || replyCode(doc) != "bad_request" {
			t.Errorf("line %.40q: %v", line, doc)
		}
		c.Close()
	}
}

// Sessions are limited by MaxSessions, not by the few connections the socket serves while they wait for an answer.
func TestConsoleSessionsAreNotLimitedByTheSocketConnections(t *testing.T) {
	ch := newConsoleHub(t, func(c *Console, _ *http.Server) { c.Hold = 30 * time.Second })
	n := maxSocketConns + 1
	var agents []*agentSide
	var conns []net.Conn
	for i := 0; i < n; i++ {
		host := fmt.Sprintf("x%d", i)
		id, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		ch.s.Recipients[host] = id.Recipient()
		a, c, _ := ch.pair(t, host)
		agents, conns = append(agents, a), append(conns, c)
	}
	// All of them are alive, and the socket still serves a new connection.
	for i := range agents {
		exchange(t, agents[i], conns[i])
	}
	if got := ch.listening(t); len(got) != 0 {
		t.Errorf("listening %v", got)
	}
}

func TestConsoleSocketServesFewConnections(t *testing.T) {
	ch := newConsoleHub(t, nil)
	var conns []net.Conn
	for i := 0; i < maxSocketConns; i++ {
		conns = append(conns, ch.dial(t)) // each holds a slot without sending its line
	}
	// Once the hub counts them all, the next is told it is too many.
	ch.waitSocketConns(t, maxSocketConns)
	c := ch.dial(t)
	if doc := readReply(t, c); replyCode(doc) != "too_many" {
		t.Errorf("the ninth connection: %v", doc)
	}
	for _, c := range conns {
		c.Close()
	}
}

// ---- witness events ----

type evHub struct {
	*testHub
	n int
}

// post sends an event for host with a fresh nonce from its own address, so that the rate limit does not get in the way.
func (e *evHub) post(t *testing.T, mutate func(ev map[string]any), env func(m map[string]any)) (int, map[string]any) {
	t.Helper()
	ev := map[string]any{"kind": "start", "session": strings.Repeat("ab", 16), "who": "alice@example.org", "ref": "a1b2",
		"time": "2026-11-19T08:00:00Z", "reason": "", "actions": []string{"unit.restart"}}
	if mutate != nil {
		mutate(ev)
	}
	m := map[string]any{"apiVersion": "v1", "host": "h1", "nonce": e.freshNonce(t, "h1"), "event": ev}
	if env != nil {
		env(m)
	}
	body, _ := json.Marshal(m)
	e.n++
	return e.doFrom(t, fmt.Sprintf("192.0.2.%d:1", 10+e.n), "POST", "/v1/console/event", bytes.NewReader(body))
}

func TestConsoleEventIsRecorded(t *testing.T) {
	h := newHub(t)
	e := &evHub{testHub: h}
	code, doc := e.post(t, nil, nil)
	if code != 200 || doc["status"] != "ok" || doc["apiVersion"] != "v1" {
		t.Fatalf("%d %v", code, doc)
	}
	// An end event follows; both are kept in order, and they are on disk.
	if code, _ := e.post(t, func(ev map[string]any) {
		ev["kind"] = "end"
		ev["reason"] = "idle"
		ev["actions"] = []string{"unit.status", "journal.tail"}
	}, nil); code != 200 {
		t.Fatal(code)
	}
	st, err := state.LoadState(h.state)
	if err != nil {
		t.Fatal(err)
	}
	got := st.ConsoleEvents()["h1"]
	if len(got) != 2 || got[0].Kind != "start" || got[1].Kind != "end" || got[1].Reason != "idle" {
		t.Fatalf("stored: %+v", got)
	}
	if got[0].Who != "alice@example.org" || got[0].Ref != "a1b2" || got[0].Session != strings.Repeat("ab", 16) ||
		got[0].Time != "2026-11-19T08:00:00Z" || got[0].ReceivedAt != "2026-11-19T08:00:00Z" || !reflect.DeepEqual(got[0].Actions, []string{"unit.restart"}) {
		t.Errorf("first event: %+v", got[0])
	}
	// A refused attempt has no session and no person.
	if code, _ := e.post(t, func(ev map[string]any) {
		ev["kind"], ev["session"], ev["who"], ev["ref"], ev["reason"], ev["actions"] = "refused", "", "", "", "pin", nil
	}, nil); code != 200 {
		t.Errorf("refused event: %d", code)
	}
}

func TestConsoleEventValidation(t *testing.T) {
	h := newHub(t)
	e := &evHub{testHub: h}
	many := make([]string, 65)
	for i := range many {
		many[i] = "unit.status"
	}
	set := func(k string, v any) func(map[string]any) { return func(ev map[string]any) { ev[k] = v } }
	bad := map[string]func(map[string]any){
		"kind":           set("kind", "stop"),
		"no kind":        func(ev map[string]any) { delete(ev, "kind") },
		"short session":  set("session", "abcd"),
		"upper session":  set("session", strings.Repeat("AB", 16)),
		"long who":       set("who", strings.Repeat("a", 257)),
		"control in who": set("who", "al\x07ice"),
		"newline in who": set("who", "alice\nbob"),
		"ref space":      set("ref", "a b"),
		"long ref":       set("ref", strings.Repeat("a", 65)),
		"long reason":    set("reason", strings.Repeat("a", 201)),
		"control reason": set("reason", "x\x00y"),
		"bad time":       set("time", "yesterday"),
		"no time":        func(ev map[string]any) { delete(ev, "time") },
		"many actions":   set("actions", many),
		"bad action":     set("actions", []string{"Unit Restart"}),
		"unknown field":  set("extra", 1),
		"actions type":   set("actions", "unit.restart"),
	}
	for name, mut := range bad {
		if code, doc := e.post(t, mut, nil); code != 400 || errCode(doc) != "bad_event" {
			t.Errorf("%s: %d %v", name, code, doc)
		}
	}
	envBad := map[string]func(map[string]any){
		"apiVersion":    func(m map[string]any) { m["apiVersion"] = "v2" },
		"unknown":       func(m map[string]any) { m["extra"] = 1 },
		"no host":       func(m map[string]any) { m["host"] = "" },
		"event not obj": func(m map[string]any) { m["event"] = "x" },
	}
	for name, mut := range envBad {
		if code, doc := e.post(t, nil, mut); code != 400 || errCode(doc) != "bad_event" {
			t.Errorf("%s: %d %v", name, code, doc)
		}
	}
	// Nothing invalid was stored.
	if st, _ := state.LoadState(h.state); len(st.ConsoleEvents()) != 0 {
		t.Errorf("stored %v", st.ConsoleEvents())
	}
	// An event that is invalid and unauthenticated gets the answer of the nonce.
	if code, doc := e.post(t, set("kind", "stop"), func(m map[string]any) { m["nonce"] = strings.Repeat("0", 64) }); code != 401 || errCode(doc) != "bad_nonce" {
		t.Errorf("bad nonce first: %d %v", code, doc)
	}
}

func TestConsoleEventNonce(t *testing.T) {
	h := newHub(t)
	e := &evHub{testHub: h}
	nonce := h.freshNonce(t, "h1")
	send := func(host, nonce string) int {
		body := `{"apiVersion":"v1","host":"` + host + `","nonce":"` + nonce + `","event":{"kind":"end","time":"2026-11-19T08:00:00Z"}}`
		e.n++
		code, _ := h.doFrom(t, fmt.Sprintf("192.0.2.%d:1", 10+e.n), "POST", "/v1/console/event", strings.NewReader(body))
		return code
	}
	if c := send("h2", nonce); c != 401 { // the nonce belongs to h1
		t.Errorf("foreign nonce: %d", c)
	}
	if c := send("nobody", nonce); c != 401 {
		t.Errorf("unknown host: %d", c)
	}
	if c := send("h1", nonce); c != 200 {
		t.Errorf("first use: %d", c)
	}
	if c := send("h1", nonce); c != 401 {
		t.Errorf("second use: %d", c)
	}
	// The nonce of a challenge works too: it is the same store.
	if c := send("h1", h.challenge(t, "h1")); c != 200 {
		t.Errorf("challenge nonce: %d", c)
	}
}

func TestConsoleEventLimits(t *testing.T) {
	h := newHub(t)
	if code, doc := h.do(t, "POST", "/v1/console/event", strings.Repeat("x", 5000)); code != 413 || errCode(doc) != "too_large" {
		t.Errorf("big body: %d %v", code, doc)
	}
	if code, doc := h.do(t, "GET", "/v1/console/event", ""); code != 405 {
		t.Errorf("GET: %d %v", code, doc)
	}
	// 10 are free (the one above did not count: another address); the 11th from one address is refused.
	for i := 0; i < 10; i++ {
		if code, _ := h.doFrom(t, "192.0.2.99:1", "POST", "/v1/console/event", strings.NewReader("{}")); code != 400 {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	if code, doc := h.doFrom(t, "192.0.2.99:1", "POST", "/v1/console/event", strings.NewReader("{}")); code != 429 || errCode(doc) != "rate_limited" {
		t.Errorf("11th: %d %v", code, doc)
	}
}
