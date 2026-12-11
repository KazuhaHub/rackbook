//go:build linux

// Package consoletest plays the Rackbook side of a console session against a real hub socket. It is test support, and
// the reference for the Rackbook implementation: every step is the one docs/fleet/console.md specifies, in the order
// the specification gives it.
//
//  1. Connect to the hub's unix socket and ask for the host: one JSON line out, one JSON line back.
//  2. The connection is now the raw byte stream to the agent. Rackbook is the TLS 1.3 server: a self-signed Ed25519
//     certificate, ALPN "infra-console/1".
//  3. Authenticate the agent: encrypt AuthPrefix, the TLS exporter value and a random nonce to the host's age key, send
//     it, and require the nonce back. The exporter binds the challenge to this TLS session.
//  4. hello (who and ref), then the agent's ready, then any number of run messages, one at a time.
//
// The knobs in Options make the Rackbook side misbehave so that the agent's refusals can be tested.
package consoletest

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/kazuhahub/rackbook/internal/fleet/hubtrust"
)

// The literal values of the specification (docs/fleet/console.md). They are repeated here on purpose, and not imported
// from the agent's package: a test that uses the agent's own constants cannot notice that one of them changed.
const (
	alpnName      = "infra-console/1"
	exporterLabel = "EXPORTER-infra-console-auth-v1"
	authPrefix    = "infra-console auth v1\n" // 22 bytes
	serverName    = "rackbook-console"
	maxLine       = 64 << 10 // the longest line of the inner channel
)

// Rackbook is the console key of a Rackbook and the age public key of the host it talks to.
type Rackbook struct {
	t         testing.TB
	cert      tls.Certificate
	pin       string
	recipient age.Recipient

	mu   sync.Mutex
	last string // the last challenge sent, for a replay
}

// New makes a Rackbook with a new console key. recipient is the host's age public key.
func New(t testing.TB, recipient age.Recipient) *Rackbook {
	t.Helper()
	cert, pin := newKey(t)
	return &Rackbook{t: t, cert: cert, pin: pin, recipient: recipient}
}

// Pin is the "sha256//..." pin of the console key: what console.json lists in rackbookKeys.
func (r *Rackbook) Pin() string { return r.pin }

// newKey makes a self-signed Ed25519 certificate and returns it with its pin.
func newKey(t testing.TB) (tls.Certificate, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: serverName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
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

// AuthMode is what Rackbook sends as its challenge.
type AuthMode int

const (
	// AuthGood is the specified challenge: the prefix, this session's exporter value and a nonce.
	AuthGood AuthMode = iota
	// AuthWrongExporter has the right prefix but the exporter value of another session.
	AuthWrongExporter
	// AuthBare32 is 32 bytes with no prefix: what a SOPS data key encrypted to the host looks like.
	AuthBare32
	// AuthReplay sends the challenge of an earlier session again (it carries that session's exporter value).
	AuthReplay
	// AuthNone sends no challenge at all.
	AuthNone
)

// Options are the knobs of one session.
type Options struct {
	// WrongKey presents a certificate that is not the one the agent has pinned.
	WrongKey bool
	// ALPN replaces the offered protocol list (default: alpnName).
	ALPN []string
	// Auth is the kind of challenge (default AuthGood).
	Auth AuthMode
	// Timeout bounds every wait for the agent (default 60 s).
	Timeout time.Duration
}

func (o Options) timeout() time.Duration {
	if o.Timeout > 0 {
		return o.Timeout
	}
	return 60 * time.Second
}

// SocketError is an error answer of the hub's socket, such as not_listening or busy.
type SocketError struct{ Code string }

func (e *SocketError) Error() string { return "the hub's socket answered " + e.Code }

// Hosts asks the hub's socket which hosts have an agent listening.
func Hosts(socket string) ([]string, error) {
	conn, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	reply, err := socketCall(conn, map[string]any{"apiVersion": "v1", "op": "hosts"})
	if err != nil {
		return nil, err
	}
	return reply.Listening, nil
}

type socketReply struct {
	OK        bool     `json:"ok"`
	Session   string   `json:"session"`
	Listening []string `json:"listening"`
	Error     *struct {
		Code string `json:"code"`
	} `json:"error"`
}

// socketCall writes the one request line and reads the one answer line. It reads byte by byte: whatever follows the
// answer belongs to the TLS session and must stay in the connection.
func socketCall(conn net.Conn, req map[string]any) (socketReply, error) {
	var reply socketReply
	b, _ := json.Marshal(req)
	conn.SetDeadline(time.Now().Add(15 * time.Second)) // a connect waits up to 10 s for an agent
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return reply, err
	}
	var line []byte
	one := make([]byte, 1)
	for {
		if _, err := conn.Read(one); err != nil {
			return reply, err
		}
		if one[0] == '\n' {
			break
		}
		if line = append(line, one[0]); len(line) > 4096 {
			return reply, errors.New("the answer of the socket is too long")
		}
	}
	conn.SetDeadline(time.Time{})
	if err := json.Unmarshal(line, &reply); err != nil {
		return reply, fmt.Errorf("the answer of the socket: %w", err)
	}
	if !reply.OK {
		code := "unknown"
		if reply.Error != nil {
			code = reply.Error.Code
		}
		return reply, &SocketError{Code: code}
	}
	return reply, nil
}

// Session is one console session as Rackbook sees it.
type Session struct {
	rb   *Rackbook
	opts Options
	conn net.Conn
	tc   *tls.Conn
	br   *bufio.Reader

	// HubSession is the hub's session id, from the answer of the socket.
	HubSession string
	// Nonce is the nonce Rackbook put in the challenge (hex); the agent must send it back.
	Nonce  string
	nextID int64
}

// Dial asks the socket for host and, once the hub has paired it with the agent, completes the TLS handshake as the
// server. The agent has not been authenticated yet: call Open, or the steps of it one by one.
func (r *Rackbook) Dial(socket, host string, o Options) (*Session, error) {
	conn, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return nil, err
	}
	reply, err := socketCall(conn, map[string]any{"apiVersion": "v1", "op": "connect", "host": host})
	if err != nil {
		conn.Close()
		return nil, err
	}
	s, err := r.accept(conn, o)
	if err != nil {
		conn.Close()
		return nil, err
	}
	s.HubSession = reply.Session
	return s, nil
}

// accept runs the TLS handshake as the server on conn.
func (r *Rackbook) accept(conn net.Conn, o Options) (*Session, error) {
	alpn := o.ALPN
	if alpn == nil {
		alpn = []string{alpnName}
	}
	cert := r.cert
	if o.WrongKey {
		cert, _ = newKey(r.t)
	}
	tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: alpn})
	conn.SetDeadline(time.Now().Add(o.timeout()))
	err := tc.Handshake()
	conn.SetDeadline(time.Time{})
	if err != nil {
		return nil, err
	}
	return &Session{rb: r, opts: o, conn: conn, tc: tc, br: bufio.NewReaderSize(tc, 4096)}, nil
}

// Close closes the connection without saying goodbye.
func (s *Session) Close() error { return s.conn.Close() }

// ---- lines ----

// Send writes one JSON line.
func (s *Session) Send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.SendRaw(append(b, '\n'))
}

// SendRaw writes bytes as they are.
func (s *Session) SendRaw(b []byte) error {
	s.tc.SetWriteDeadline(time.Now().Add(s.opts.timeout()))
	_, err := s.tc.Write(b)
	return err
}

// SendOversize writes a line longer than maxLine. The agent ends the session without reading it to the end, so
// the write may fail half way; that is not reported.
func (s *Session) SendOversize() {
	line := append(bytes.Repeat([]byte("a"), maxLine+10), '\n')
	go func() {
		s.tc.SetWriteDeadline(time.Now().Add(s.opts.timeout()))
		s.tc.Write(line)
	}()
}

// Recv reads one message from the agent within d.
func (s *Session) Recv(d time.Duration) (map[string]any, error) {
	s.tc.SetReadDeadline(time.Now().Add(d))
	var line []byte
	for {
		chunk, isPrefix, err := s.br.ReadLine()
		if err != nil {
			return nil, err
		}
		line = append(line, chunk...)
		if len(line) > 4*maxLine {
			return nil, errors.New("the agent sent a line that is far too long")
		}
		if !isPrefix {
			break
		}
	}
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		return nil, fmt.Errorf("a line of the agent (%q): %w", line, err)
	}
	return m, nil
}

// WaitClosed reads until the agent closes the connection, and returns any messages that came before.
func (s *Session) WaitClosed() ([]map[string]any, error) {
	var out []map[string]any
	for {
		m, err := s.Recv(s.opts.timeout())
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return out, errors.New("the agent did not close the connection")
			}
			return out, nil
		}
		out = append(out, m)
	}
}

// ---- the opening ----

// challenge builds the challenge of the session's auth mode: age-encrypted to the host.
func (s *Session) challenge() (string, error) {
	cs := s.tc.ConnectionState()
	ekm, err := cs.ExportKeyingMaterial(exporterLabel, nil, 32)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	s.Nonce = hex.EncodeToString(nonce)
	// The specified plaintext: AuthPrefix (22 bytes), the exporter value (32 bytes), the nonce (32 bytes).
	good := append(append([]byte(authPrefix), ekm...), nonce...)
	var plain []byte
	switch s.opts.Auth {
	case AuthWrongExporter:
		other := make([]byte, 32)
		rand.Read(other)
		plain = append(append([]byte(authPrefix), other...), nonce...)
	case AuthBare32:
		plain = nonce
	case AuthReplay:
		s.rb.mu.Lock()
		last := s.rb.last
		s.rb.mu.Unlock()
		if last == "" {
			return "", errors.New("no earlier challenge to replay")
		}
		return last, nil
	default:
		plain = good
	}
	return encrypt(s.rb.recipient, plain)
}

func encrypt(to age.Recipient, plain []byte) (string, error) {
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, to)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(plain); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	if err := aw.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// Authenticate sends the challenge and checks the agent's answer. With a mode that is meant to fail it returns the
// answer if the agent gives one within a few seconds, and nil when it says nothing (the usual refusal).
func (s *Session) Authenticate(host string) (map[string]any, error) {
	if s.opts.Auth == AuthNone {
		return nil, nil
	}
	ch, err := s.challenge()
	if err != nil {
		return nil, err
	}
	if s.opts.Auth != AuthReplay {
		s.rb.mu.Lock()
		s.rb.last = ch
		s.rb.mu.Unlock()
	}
	if err := s.Send(map[string]any{"type": "auth", "challenge": ch}); err != nil {
		return nil, err
	}
	wait := s.opts.timeout()
	if s.opts.Auth != AuthGood {
		wait = 3 * time.Second
	}
	m, err := s.Recv(wait)
	if err != nil {
		if s.opts.Auth != AuthGood {
			return nil, nil
		}
		return nil, fmt.Errorf("no answer to the challenge: %w", err)
	}
	nonce, _ := m["nonce"].(string)
	if s.opts.Auth == AuthGood && (m["type"] != "auth" || m["host"] != host || subtle.ConstantTimeCompare([]byte(nonce), []byte(s.Nonce)) != 1) {
		return m, fmt.Errorf("the agent's answer %v is not host %s with nonce %s", m, host, s.Nonce)
	}
	return m, nil
}

// Hello says who the administrator is. Rackbook states it; the agent cannot check it.
func (s *Session) Hello(who, ref string) error {
	return s.Send(map[string]any{"type": "hello", "who": who, "ref": ref})
}

// Ready reads the agent's ready message.
func (s *Session) Ready() (map[string]any, error) {
	m, err := s.Recv(s.opts.timeout())
	if err != nil {
		return nil, err
	}
	if m["type"] != "ready" {
		return m, fmt.Errorf("expected ready, got %v", m)
	}
	return m, nil
}

// Open authenticates the agent, sends hello and waits for ready, and returns the ready message.
func (s *Session) Open(host, who, ref string) (map[string]any, error) {
	if _, err := s.Authenticate(host); err != nil {
		return nil, err
	}
	if err := s.Hello(who, ref); err != nil {
		return nil, err
	}
	return s.Ready()
}

// ---- actions ----

// Result is what an action produced.
type Result struct {
	Started bool
	// Output is every output chunk, joined.
	Output string
	// Done is the done message.
	Done map[string]any
}

// OK reports whether the action ended with "ok":true.
func (r Result) OK() bool { ok, _ := r.Done["ok"].(bool); return ok }

// ErrorCode is the code of the done message's error, or "".
func (r Result) ErrorCode() string {
	e, _ := r.Done["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

// Run starts an action with the next id and collects started, output and done.
func (s *Session) Run(action string, args any) (Result, error) {
	s.nextID++
	id := s.nextID
	msg := map[string]any{"type": "run", "id": id, "action": action}
	if args != nil {
		msg["args"] = args
	}
	if err := s.Send(msg); err != nil {
		return Result{}, err
	}
	return s.Collect(id)
}

// Collect reads messages until the done message of id.
func (s *Session) Collect(id int64) (Result, error) {
	var r Result
	for {
		m, err := s.Recv(s.opts.timeout())
		if err != nil {
			return r, err
		}
		if got, ok := m["id"].(float64); ok && int64(got) != id {
			return r, fmt.Errorf("a message for id %d while waiting for %d: %v", int64(got), id, m)
		}
		switch m["type"] {
		case "started":
			r.Started = true
		case "output":
			data, _ := m["data"].(string)
			r.Output += data
		case "done":
			r.Done = m
			return r, nil
		default:
			return r, fmt.Errorf("unexpected message while waiting for done: %v", m)
		}
	}
}

// End says goodbye and waits for the agent to close.
func (s *Session) End(reason string) error {
	if err := s.Send(map[string]any{"type": "end", "reason": reason}); err != nil {
		return err
	}
	_, err := s.WaitClosed()
	return err
}
