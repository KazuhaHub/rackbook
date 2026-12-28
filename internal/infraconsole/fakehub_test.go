package infraconsole

import (
	"bufio"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// fakeHub plays the hub's console socket and then the agent behind it, as docs/fleet/console.md describes them. The
// literals of the specification are written out here on purpose, and not taken from the package under test.
type fakeHub struct {
	t    *testing.T
	sock string
	ln   *net.UnixListener

	id   *age.X25519Identity // the host's age key
	host string
	// pin is the pin of the console key the agent accepts.
	pin string

	// the hub
	hosts      []string // answer of op hosts
	connectErr string   // an error code to answer connect with
	split      bool     // write the answer line and the first TLS bytes as two writes (default: one)
	hubSession string

	// the agent
	noALPN       bool
	authAnswer   func(a *fakeAgent, nonce string) // replaces the answer to the challenge
	silentAuth   bool                             // never answers the challenge
	readyHost    string
	readyActions []string
	script       func(a *fakeAgent) // what the agent does after ready

	mu       sync.Mutex
	hello    map[string]any
	ekmOK    bool
	plainLen int
	finished chan struct{}
}

// agentWait is how long the fake hub and agent wait for the other side: for the client to speak, or the agent's script to end.
// It is long because a slow runner (macOS and Windows with the race detector, several packages at once) must not fail a test
// that is only slow; it costs nothing when things work, because a side that has nothing more to say closes the connection.
const agentWait = 30 * time.Second

var allActions = []string{"unit.status", "journal.tail", "apt.upgradable", "unit.restart", "apt.update", "apt.upgrade", "packages.repair", "system.reboot"}

func newFakeHub(t *testing.T, key ed25519.PrivateKey) *fakeHub {
	t.Helper()
	dir, err := os.MkdirTemp("", "c") // a unix socket path must be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	h := &fakeHub{t: t, sock: filepath.Join(dir, "s"), id: id, host: "web1", hubSession: strings.Repeat("ab", 16),
		readyActions: allActions, finished: make(chan struct{}, 8)}
	h.pin = Pin(key.Public().(ed25519.PublicKey))
	ln, err := net.Listen("unix", h.sock)
	if err != nil {
		t.Fatal(err)
	}
	h.ln = ln.(*net.UnixListener)
	t.Cleanup(func() { h.ln.Close() })
	go h.accept()
	return h
}

func (h *fakeHub) accept() {
	for {
		conn, err := h.ln.Accept()
		if err != nil {
			return
		}
		go h.serve(conn)
	}
}

func (h *fakeHub) serve(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	line, err := br.ReadBytes('\n')
	if err != nil {
		return
	}
	var req struct {
		APIVersion string `json:"apiVersion"`
		Op         string `json:"op"`
		Host       string `json:"host"`
	}
	if err := json.Unmarshal(line, &req); err != nil || req.APIVersion != "v1" {
		h.t.Errorf("a bad request line %q", line)
		return
	}
	switch req.Op {
	case "hosts":
		b, _ := json.Marshal(map[string]any{"apiVersion": "v1", "ok": true, "listening": h.hosts})
		conn.Write(append(b, '\n'))
	case "connect":
		if req.Host != h.host {
			h.t.Errorf("connect for %q", req.Host)
		}
		if h.connectErr != "" {
			b, _ := json.Marshal(map[string]any{"apiVersion": "v1", "ok": false, "error": map[string]any{"code": h.connectErr}})
			conn.Write(append(b, '\n'))
			return
		}
		b, _ := json.Marshal(map[string]any{"apiVersion": "v1", "ok": true, "session": h.hubSession})
		answer := append(b, '\n')
		var c net.Conn = conn
		if !h.split {
			// the answer line and the agent's first TLS bytes arrive in one segment
			c = &prefixConn{Conn: conn, prefix: answer}
		} else {
			conn.Write(answer)
		}
		h.agent(c)
		h.finished <- struct{}{}
	default:
		h.t.Errorf("unknown op %q", req.Op)
	}
}

// prefixConn puts bytes in front of the first write.
type prefixConn struct {
	net.Conn
	prefix []byte
	once   sync.Once
}

func (c *prefixConn) Write(p []byte) (int, error) {
	var werr error
	n := 0
	c.once.Do(func() {
		if _, werr = c.Conn.Write(append(append([]byte{}, c.prefix...), p...)); werr == nil {
			n = len(p)
		}
		c.prefix = nil
	})
	if werr != nil {
		return 0, werr
	}
	if n != 0 {
		return n, nil
	}
	return c.Conn.Write(p)
}

type fakeAgent struct {
	h  *fakeHub
	tc *tls.Conn
	br *bufio.Reader
}

func (h *fakeHub) agent(conn net.Conn) {
	var protos []string
	if !h.noALPN {
		protos = []string{"infra-console/1"}
	}
	tc := tls.Client(conn, &tls.Config{
		ServerName: "rackbook-console", MinVersion: tls.VersionTLS13, NextProtos: protos, InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if "sha256//"+base64.StdEncoding.EncodeToString(sum[:]) != h.pin {
				return errors.New("pin mismatch")
			}
			return nil
		},
	})
	conn.SetDeadline(time.Now().Add(agentWait))
	if err := tc.Handshake(); err != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	a := &fakeAgent{h: h, tc: tc, br: bufio.NewReaderSize(tc, 4096)}

	m, err := a.recv(agentWait)
	if err != nil {
		return // the client gave up (it refused the session before the challenge)
	}
	if m["type"] != "auth" {
		h.t.Errorf("expected auth, got %v", m)
		return
	}
	nonce := h.checkChallenge(a, m["challenge"].(string))
	switch {
	case h.silentAuth:
		a.readUntilClosed()
		return
	case h.authAnswer != nil:
		h.authAnswer(a, nonce)
	default:
		a.send(map[string]any{"type": "auth", "host": h.host, "nonce": nonce})
	}
	hello, err := a.recv(agentWait)
	if err != nil {
		return
	}
	h.mu.Lock()
	h.hello = hello
	h.mu.Unlock()
	rh := h.readyHost
	if rh == "" {
		rh = h.host
	}
	a.send(map[string]any{"type": "ready", "host": rh, "session": h.hubSession, "capabilities": []string{"actions"}, "actions": h.readyActions,
		"limits": map[string]any{"sessionSeconds": 1800, "idleSeconds": 600}, "expiresAt": "2026-12-11T10:30:00Z"})
	if h.script != nil {
		h.script(a)
	} else {
		a.readUntilClosed()
	}
}

// checkChallenge decrypts the challenge as the agent would and checks it against the specification: 86 bytes, the prefix, this
// session's exporter value. It returns the nonce in hex.
func (h *fakeHub) checkChallenge(a *fakeAgent, challenge string) string {
	r, err := age.Decrypt(armor.NewReader(strings.NewReader(challenge)), h.id)
	if err != nil {
		h.t.Errorf("the challenge does not open with the host's key: %v", err)
		return ""
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		h.t.Errorf("reading the challenge: %v", err)
		return ""
	}
	h.mu.Lock()
	h.plainLen = len(plain)
	h.mu.Unlock()
	if len(plain) != 86 || string(plain[:22]) != "infra-console auth v1\n" {
		h.t.Errorf("the challenge plaintext is %d bytes starting %q", len(plain), plain[:min(22, len(plain))])
		return ""
	}
	cs := a.tc.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial("EXPORTER-infra-console-auth-v1", nil, 32)
	if err != nil {
		h.t.Error(err)
		return ""
	}
	ok := string(plain[22:54]) == string(ekm)
	h.mu.Lock()
	h.ekmOK = ok
	h.mu.Unlock()
	if !ok {
		h.t.Error("the challenge does not carry this session's exporter value")
	}
	return hex.EncodeToString(plain[54:])
}

func (a *fakeAgent) send(v any) {
	b, _ := json.Marshal(v)
	a.tc.SetWriteDeadline(time.Now().Add(agentWait))
	a.tc.Write(append(b, '\n'))
}

func (a *fakeAgent) sendRaw(b []byte) {
	a.tc.SetWriteDeadline(time.Now().Add(agentWait))
	a.tc.Write(b)
}

// recv reads one JSON line.
func (a *fakeAgent) recv(d time.Duration) (map[string]any, error) {
	a.tc.SetReadDeadline(time.Now().Add(d))
	line, err := a.br.ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func (a *fakeAgent) readUntilClosed() []map[string]any {
	var out []map[string]any
	for {
		m, err := a.recv(agentWait)
		if err != nil {
			return out
		}
		out = append(out, m)
	}
}

// close ends the connection the way a crashed agent does.
func (a *fakeAgent) close() { a.tc.NetConn().Close() }

func (h *fakeHub) helloMsg() map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hello
}

// waitFinished waits until the fake agent has left its script.
func (h *fakeHub) waitFinished() {
	h.t.Helper()
	select {
	case <-h.finished:
	case <-time.After(agentWait):
		h.t.Fatal("the fake agent did not finish")
	}
}
