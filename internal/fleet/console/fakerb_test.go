//go:build linux

package console

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/kazuhahub/rackbook/internal/fleet/agent"
	"github.com/kazuhahub/rackbook/internal/fleet/hubtrust"
)

// fakeRB is the Rackbook side of a console session, as the specification describes it: a TLS server with a self-signed
// Ed25519 certificate, and an age challenge to the host's key that is bound to the TLS session by the exporter value.
type fakeRB struct {
	t    *testing.T
	cert tls.Certificate
	pin  string
	// recipient is the host's age public key; id is the host's identity as the agent loads it.
	recipient age.Recipient
	id        *agent.Identity
}

func newHostIdentity(t *testing.T) (*agent.Identity, age.Recipient) {
	t.Helper()
	x, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "age.key")
	if err := os.WriteFile(path, []byte(x.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := agent.LoadIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	return id, x.Recipient()
}

func newKeyPair(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rackbook-console"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, hubtrust.Pin(cert)
}

func newFakeRB(t *testing.T, id *agent.Identity, recipient age.Recipient) *fakeRB {
	t.Helper()
	cert, pin := newKeyPair(t)
	return &fakeRB{t: t, cert: cert, pin: pin, recipient: recipient, id: id}
}

// authMode is what the fake sends as its challenge.
type authMode int

const (
	authGood          authMode = iota
	authWrongExporter          // the right prefix, but the exporter value of another session
	authBare32                 // 32 bytes with no prefix: what a SOPS data key encrypted to the host looks like
	authHubChallenge           // a format 2 challenge of a hub
	authLong                   // the right content and one byte more
	authShort                  // one byte less
	authNone                   // nothing at all
)

// rbSide is one accepted session on the Rackbook side.
type rbSide struct {
	t  *testing.T
	f  *fakeRB
	tc *tls.Conn
	br *bufio.Reader
	// Nonce is what the fake put in the challenge (hex).
	Nonce string
	// longest is the longest line received so far; maxData is the most bytes of output in one output message.
	longest int
	maxData int
}

// rbOptions are knobs for misbehaviour.
type rbOptions struct {
	alpn []string // default {ALPN}
}

// accept runs the TLS handshake as the server on conn.
func (f *fakeRB) accept(conn net.Conn, o rbOptions) (*rbSide, error) {
	if o.alpn == nil {
		o.alpn = []string{ALPN}
	}
	tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{f.cert}, MinVersion: tls.VersionTLS13, NextProtos: o.alpn})
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	guard := time.AfterFunc(10*time.Second, func() { conn.Close() }) // a stream whose deadlines do nothing
	err := tc.Handshake()
	guard.Stop()
	conn.SetDeadline(time.Time{})
	if err != nil {
		return nil, err
	}
	return &rbSide{t: f.t, f: f, tc: tc, br: bufio.NewReaderSize(tc, 4096)}, nil
}

func encryptTo(t *testing.T, to age.Recipient, plain []byte) string {
	t.Helper()
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, to)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(plain)
	w.Close()
	aw.Close()
	return buf.String()
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// send writes one JSON line.
func (s *rbSide) send(v any) {
	s.t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		s.t.Fatal(err)
	}
	s.sendRaw(append(b, '\n'))
}

func (s *rbSide) sendRaw(b []byte) {
	s.t.Helper()
	s.tc.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := s.tc.Write(b); err != nil {
		s.t.Fatalf("fake rackbook: write: %v", err)
	}
}

// peerGone reports whether err is what a write or a read gets when the other end has legitimately gone away: the agent ended
// the session and closed the stream (an HTTP/2 stream says "client disconnected", a pipe is closed). Nothing else counts.
func peerGone(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "client disconnected") || strings.Contains(msg, "stream closed") ||
		strings.Contains(msg, "broken pipe") || strings.Contains(msg, "connection reset")
}

// sendEnd writes the end message of a session whose work is done. The agent may have ended the session already (after a fault,
// the agent's own limits and so on), and a stream that the agent has closed refuses the write: that is not a failure of the
// test, the end is only a courtesy and what follows (expectEOF) is the proof that the connection ends. Any other error fails it.
func (s *rbSide) sendEnd(reason string) {
	s.t.Helper()
	m := map[string]any{"type": "end"}
	if reason != "" {
		m["reason"] = reason
	}
	b, err := json.Marshal(m)
	if err != nil {
		s.t.Fatal(err)
	}
	s.tc.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := s.tc.Write(append(b, '\n')); err != nil && !peerGone(err) {
		s.t.Fatalf("fake rackbook: write: %v", err)
	}
}

// writeAsync writes bytes in the background and ignores a failure: for a line that the agent will not read to its end.
func (s *rbSide) writeAsync(b []byte) {
	go func() {
		s.tc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		s.tc.Write(b)
	}()
}

// recvLine reads one line within d.
func (s *rbSide) recvLine(d time.Duration) ([]byte, error) {
	s.tc.SetReadDeadline(time.Now().Add(d))
	line, err := readLine(s.br, MaxLine*4)
	if len(line) > s.longest {
		s.longest = len(line)
	}
	return line, err
}

// recv reads one message into v.
func (s *rbSide) recv(v any) {
	s.t.Helper()
	line, err := s.recvLine(10 * time.Second)
	if err != nil {
		s.t.Fatalf("fake rackbook: read: %v", err)
	}
	if err := json.Unmarshal(line, v); err != nil {
		s.t.Fatalf("fake rackbook: %q: %v", line, err)
	}
}

// recvMap reads one message as a map.
func (s *rbSide) recvMap() map[string]any {
	s.t.Helper()
	var m map[string]any
	s.recv(&m)
	return m
}

// expectEOF waits for the agent to close the connection.
func (s *rbSide) expectEOF() {
	s.t.Helper()
	for {
		if _, err := s.recvLine(10 * time.Second); err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				s.t.Fatal("fake rackbook: the agent did not close the connection")
			}
			return
		}
	}
}

// challenge builds the challenge of a mode for this session.
func (s *rbSide) challenge(mode authMode) string {
	s.t.Helper()
	cs := s.tc.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial(ExporterLabel, nil, 32)
	if err != nil {
		s.t.Fatal(err)
	}
	nonce := randBytes(32)
	s.Nonce = hex.EncodeToString(nonce)
	good := append(append([]byte(AuthPrefix), ekm...), nonce...)
	switch mode {
	case authWrongExporter:
		return encryptTo(s.t, s.f.recipient, append(append([]byte(AuthPrefix), randBytes(32)...), nonce...))
	case authBare32:
		return encryptTo(s.t, s.f.recipient, nonce)
	case authHubChallenge:
		return encryptTo(s.t, s.f.recipient, append([]byte("infra-hub challenge v2\n"), nonce...))
	case authLong:
		return encryptTo(s.t, s.f.recipient, append(good, 'x'))
	case authShort:
		return encryptTo(s.t, s.f.recipient, good[:len(good)-1])
	}
	return encryptTo(s.t, s.f.recipient, good)
}

// authenticate sends the challenge and, for a good one, checks the agent's answer. It returns the agent's answer for
// any mode that gets one, and nil when the agent says nothing or closes the connection (a refusal). The wait is long: a
// reader that gave up early would leave the answer in the stream, where the next read finds it.
func (s *rbSide) authenticate(host string, mode authMode) map[string]any {
	s.t.Helper()
	if mode == authNone {
		return nil
	}
	s.send(map[string]any{"type": "auth", "challenge": s.challenge(mode)})
	line, err := s.recvLine(10 * time.Second)
	if err != nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		s.t.Fatalf("%q: %v", line, err)
	}
	if mode == authGood {
		if m["type"] != "auth" || m["host"] != host || m["nonce"] != s.Nonce {
			s.t.Fatalf("auth answer %v, want nonce %s", m, s.Nonce)
		}
	}
	return m
}

// hello sends the hello message.
func (s *rbSide) hello(who, ref string) {
	s.send(map[string]any{"type": "hello", "who": who, "ref": ref})
}

// ready reads the ready message.
func (s *rbSide) ready() map[string]any {
	s.t.Helper()
	m := s.recvMap()
	if m["type"] != "ready" {
		s.t.Fatalf("expected ready, got %v", m)
	}
	return m
}

// run sends a run message.
func (s *rbSide) run(id int64, action string, args any) {
	m := map[string]any{"type": "run", "id": id, "action": action}
	if args != nil {
		m["args"] = args
	}
	s.send(m)
}

// result is what an action produced, as the fake collected it.
type result struct {
	Started bool
	Output  string
	Done    map[string]any
}

// collect reads messages until the done of id, and returns what came before it. Messages for other ids or of other
// types than started, output and done fail the test.
func (s *rbSide) collect(id int64) result {
	s.t.Helper()
	var r result
	for {
		m := s.recvMap()
		if m["id"] != nil && int64(m["id"].(float64)) != id {
			s.t.Fatalf("message for another id: %v", m)
		}
		switch m["type"] {
		case "started":
			r.Started = true
		case "output":
			d := m["data"].(string)
			s.maxData = max(s.maxData, len(d))
			r.Output += d
		case "done":
			r.Done = m
			return r
		default:
			s.t.Fatalf("unexpected message while waiting for done: %v", m)
		}
	}
}

// doAction runs one action and collects it.
func (s *rbSide) doAction(id int64, action string, args any) result {
	s.t.Helper()
	s.run(id, action, args)
	return s.collect(id)
}

// session performs the whole opening: authentication, hello and ready.
func (s *rbSide) open(host, who, ref string) map[string]any {
	s.t.Helper()
	if s.authenticate(host, authGood) == nil {
		s.t.Fatal("fake rackbook: the agent did not answer the challenge")
	}
	s.hello(who, ref)
	return s.ready()
}
