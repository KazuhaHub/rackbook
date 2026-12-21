// Package infraconsole is Rackbook's side of the remote console of a machine (docs/design-remote-console.md, and
// docs/fleet/console.md, which is the contract with the agent): the key Rackbook proves itself with, the catalog of actions, and
// the client that reaches a machine through the hub's unix socket, runs TLS 1.3 as the server inside the relayed bytes, proves
// that it is talking to the real machine with an age challenge, and runs one action.
//
// It imports the standard library and filippo.io/age and no other package of the module, so that the fleet end-to-end test can
// use it without pulling anything else in (modules/boundary_test.go checks both).
package infraconsole

import (
	"bufio"
	"bytes"
	"context"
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
	"io"
	"io/fs"
	"math/big"
	"net"
	"regexp"
	"sync"
	"syscall"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// The literal values of the specification (docs/fleet/console.md). They are written out here and not shared with the agent: a
// test that used the agent's own constants could not notice that one of them changed.
const (
	alpnName        = "infra-console/1"
	exporterLabel   = "EXPORTER-infra-console-auth-v1"
	authPrefix      = "infra-console auth v1\n" // 22 bytes
	certName        = "rackbook-console"
	maxLine         = 64 << 10 // the longest line of the inner channel, without its line feed
	maxHostsReply   = 1 << 20  // the longest answer to hosts: the hub closes the connection after it
	maxConnectReply = 4096     // the longest answer to connect, read a byte at a time
)

// timings are the waits of a session. Tests make them short.
type timings struct {
	dial      time.Duration // reaching the socket
	connect   time.Duration // the answer to connect: the hub waits up to 10 s for a listener
	hosts     time.Duration // the answer to hosts
	handshake time.Duration // the TLS handshake
	auth      time.Duration // the agent's answer to the challenge, and its ready
	write     time.Duration // one write
	margin    time.Duration // added to an action's own timeout
}

func defaultTimings() *timings {
	return &timings{dial: 5 * time.Second, connect: 15 * time.Second, hosts: 10 * time.Second, handshake: 20 * time.Second,
		auth: 20 * time.Second, write: 30 * time.Second, margin: 60 * time.Second}
}

// Client reaches the hubs' console socket.
type Client struct {
	// Socket is the unix socket of the hub's console.
	Socket string
	// Key is the console key: its public part is what console.json pins.
	Key ed25519.PrivateKey
	// Now is the clock (nil = time.Now); it dates the throwaway certificates.
	Now func() time.Time

	tm *timings // nil = the defaults
}

func (c *Client) timings() *timings {
	if c.tm != nil {
		return c.tm
	}
	return defaultTimings()
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Errors.
var (
	// ErrInvalid is returned for a request the machine would refuse: a name or an audit id of a form hello does not take, an
	// action that is not in the catalog, arguments the catalog refuses.
	ErrInvalid = errors.New("invalid request")
	// ErrLost: the connection ended before the answer was complete.
	ErrLost = errors.New("the connection to the machine was lost")
	// ErrTimeout: nothing came within the time the action may take.
	ErrTimeout = errors.New("the machine did not answer in time")
)

// DialError is a failure to talk to the hub's socket. Detail says which: missing (no such socket), refused (nobody listens),
// denied (not allowed to connect) or io (anything else).
type DialError struct {
	Detail string
	Err    error
}

func (e *DialError) Error() string {
	return "the hub's console socket: " + e.Detail + ": " + e.Err.Error()
}
func (e *DialError) Unwrap() error { return e.Err }

func dialError(err error) *DialError {
	d := "io"
	switch {
	case errors.Is(err, fs.ErrNotExist):
		d = "missing"
	case errors.Is(err, syscall.ECONNREFUSED):
		d = "refused"
	case errors.Is(err, fs.ErrPermission):
		d = "denied"
	}
	return &DialError{Detail: d, Err: err}
}

// SocketError is an error answer of the hub's socket: not_listening, busy, unknown_host, bad_request or too_many.
type SocketError struct{ Code string }

func (e *SocketError) Error() string { return "the hub's socket answered " + e.Code }

// LocalError is a failure on Rackbook's own side of a session (the certificate, the encryption, the random numbers), as
// opposed to anything the hub or the machine did.
type LocalError struct {
	What string
	Err  error
}

func (e *LocalError) Error() string { return "console: " + e.What + ": " + e.Err.Error() }
func (e *LocalError) Unwrap() error { return e.Err }

// AuthError is a machine that did not prove itself: no_answer, wrong_host, wrong_nonce or bad_message.
type AuthError struct{ Reason string }

func (e *AuthError) Error() string { return "the machine did not pass the challenge: " + e.Reason }

// SessionError is a session that could not be set up or used for another reason: tls, alpn, no_ready, bad_ready,
// action_not_offered or protocol.
type SessionError struct {
	Reason string
	Err    error
}

func (e *SessionError) Error() string {
	if e.Err != nil {
		return "console session: " + e.Reason + ": " + e.Err.Error()
	}
	return "console session: " + e.Reason
}
func (e *SessionError) Unwrap() error { return e.Err }

// EndedError: the machine ended the session before the action was done.
type EndedError struct{ Reason string }

func (e *EndedError) Error() string { return "the machine ended the session: " + e.Reason }

// AgentReason is the reason of an error that means the machine (or whatever is on the other side of the hub) did not behave as
// the specification says, and false for any other error.
func AgentReason(err error) (string, bool) {
	var ae *AuthError
	var se *SessionError
	switch {
	case errors.As(err, &ae):
		return ae.Reason, true
	case errors.As(err, &se):
		return se.Reason, true
	}
	return "", false
}

type socketReply struct {
	OK        bool     `json:"ok"`
	Session   string   `json:"session"`
	Listening []string `json:"listening"`
	Error     *struct {
		Code string `json:"code"`
	} `json:"error"`
}

// watch closes conn when ctx ends. The returned function stops watching.
func watch(ctx context.Context, conn net.Conn) func() bool {
	return context.AfterFunc(ctx, func() { conn.Close() })
}

// socketCall writes the one request line and reads the one answer line. With buffered false it reads byte by byte and stops at
// the line feed (whatever follows the answer belongs to the TLS session and has to stay in the connection), and the answer is at
// most maxConnectReply bytes. With buffered true the answer is the last thing on the connection, so it is read in blocks, up
// to maxHostsReply bytes.
func socketCall(conn net.Conn, req map[string]any, wait time.Duration, buffered bool) (socketReply, error) {
	var reply socketReply
	b, _ := json.Marshal(req)
	conn.SetDeadline(time.Now().Add(wait))
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return reply, dialError(err)
	}
	var line []byte
	if buffered {
		l, err := bufio.NewReader(io.LimitReader(conn, maxHostsReply+1)).ReadBytes('\n')
		if err != nil {
			if len(l) > maxHostsReply {
				return reply, dialError(errors.New("the answer of the socket is too long"))
			}
			return reply, dialError(err)
		}
		if line = l[:len(l)-1]; len(line) > maxHostsReply {
			return reply, dialError(errors.New("the answer of the socket is too long"))
		}
	} else {
		one := make([]byte, 1)
		for {
			if _, err := conn.Read(one); err != nil {
				return reply, dialError(err)
			}
			if one[0] == '\n' {
				break
			}
			if line = append(line, one[0]); len(line) > maxConnectReply {
				return reply, dialError(errors.New("the answer of the socket is too long"))
			}
		}
	}
	conn.SetDeadline(time.Time{})
	if err := json.Unmarshal(line, &reply); err != nil {
		return reply, dialError(fmt.Errorf("the answer of the socket: %w", err))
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

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: c.timings().dial}
	conn, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return nil, dialError(err)
	}
	return conn, nil
}

// Hosts asks the hub's socket which hosts have an agent listening.
func (c *Client) Hosts(ctx context.Context) ([]string, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer watch(ctx, conn)()
	reply, err := socketCall(conn, map[string]any{"apiVersion": "v1", "op": "hosts"}, c.timings().hosts, true)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return reply.Listening, nil
}

// cert makes the throwaway certificate of one connection: self-signed, Ed25519, made from the console key. The agent checks
// only its public key against the pin, not its dates or its name.
func (c *Client) cert() (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := c.now()
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: certName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, c.Key.Public(), c.Key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: c.Key}, nil
}

// Ready is what the machine said about itself when the session was set up.
type Ready struct {
	// HubSession is the hub's id of the session (from the answer of the socket).
	HubSession string
	// Session is the id the agent gives the session in ready.
	Session        string
	Actions        []string
	SessionSeconds int
	IdleSeconds    int
	ExpiresAt      string
}

// Session is one console session with one machine.
type Session struct {
	host string
	tm   *timings
	conn net.Conn
	tc   *tls.Conn
	br   *bufio.Reader

	ready  Ready
	nextID int64

	wmu    sync.Mutex // serializes the writes
	endOne sync.Once
}

// Ready is what the machine told when the session was set up.
func (s *Session) Ready() Ready { return s.ready }

// HubSession is the hub's id of the session.
func (s *Session) HubSession() string { return s.ready.HubSession }

// Offers says whether the machine's ready message lists the action.
func (s *Session) Offers(action string) bool {
	for _, a := range s.ready.Actions {
		if a == action {
			return true
		}
	}
	return false
}

// Open asks the hub for the host and, once the hub has paired the connection with the machine, goes through the whole opening:
// TLS 1.3 as the server, the age challenge to recipient, hello, ready. who is the administrator's identity and ref Rackbook's
// audit id; the machine writes both to its journal. The returned session has not run anything yet.
func (c *Client) Open(ctx context.Context, host string, recipient age.Recipient, who, ref string) (*Session, error) {
	if err := checkHello(who, ref); err != nil {
		return nil, err
	}
	tm := c.timings()
	cert, err := c.cert()
	if err != nil {
		return nil, &LocalError{What: "the certificate", Err: err}
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	stop := watch(ctx, conn)
	s, err := c.open(conn, cert, host, recipient, who, ref, tm)
	if err != nil {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if !stop() {
		// the context ended while the session was being opened and the connection is being closed
		s.abort()
		return nil, ctx.Err()
	}
	return s, nil
}

func (c *Client) open(conn net.Conn, cert tls.Certificate, host string, recipient age.Recipient, who, ref string, tm *timings) (*Session, error) {
	reply, err := socketCall(conn, map[string]any{"apiVersion": "v1", "op": "connect", "host": host}, tm.connect, false)
	if err != nil {
		return nil, err
	}
	if !hubSessionRe.MatchString(reply.Session) { // the hub's own answer is wrong: nothing the machine did
		return nil, dialError(errors.New("the hub's session id is not 32 lowercase hex digits"))
	}
	// The hub answers ok only once the agent has been told, and the agent starts its TLS client at once.
	tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{alpnName}, SessionTicketsDisabled: true})
	conn.SetDeadline(time.Now().Add(tm.handshake))
	err = tc.Handshake()
	conn.SetDeadline(time.Time{})
	if err != nil {
		return nil, &SessionError{Reason: "tls", Err: err}
	}
	cs := tc.ConnectionState()
	if cs.NegotiatedProtocol != alpnName {
		return nil, &SessionError{Reason: "alpn"}
	}
	s := &Session{host: host, tm: tm, conn: conn, tc: tc, br: bufio.NewReaderSize(tc, 4096)}
	s.ready.HubSession = reply.Session

	// the agent is authenticated: it must decrypt a challenge that only the host's age key opens, and that carries this
	// session's exporter value
	ekm, err := cs.ExportKeyingMaterial(exporterLabel, nil, 32)
	if err != nil {
		return nil, &SessionError{Reason: "tls", Err: err}
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, &LocalError{What: "the random numbers", Err: err}
	}
	plain := append(append([]byte(authPrefix), ekm...), nonce...) // 22 + 32 + 32 bytes
	challenge, err := encrypt(recipient, plain)
	if err != nil {
		return nil, &LocalError{What: "the encryption of the challenge", Err: err}
	}
	if err := s.send(map[string]any{"type": "auth", "challenge": challenge}); err != nil {
		return nil, ioErr(err)
	}
	var ans struct {
		Type  string `json:"type"`
		Host  string `json:"host"`
		Nonce string `json:"nonce"`
	}
	tc.SetReadDeadline(time.Now().Add(tm.auth))
	line, err := s.readLine()
	if err != nil {
		if errors.Is(err, ErrLost) || errors.Is(err, ErrTimeout) {
			return nil, &AuthError{Reason: "no_answer"}
		}
		return nil, &AuthError{Reason: "bad_message"}
	}
	if err := decodeStrict(line, &ans); err != nil || ans.Type != "auth" {
		return nil, &AuthError{Reason: "bad_message"}
	}
	if ans.Host != host {
		return nil, &AuthError{Reason: "wrong_host"}
	}
	if subtle.ConstantTimeCompare([]byte(ans.Nonce), []byte(hex.EncodeToString(nonce))) != 1 {
		return nil, &AuthError{Reason: "wrong_nonce"}
	}

	if err := s.send(map[string]any{"type": "hello", "who": who, "ref": ref}); err != nil {
		return nil, ioErr(err)
	}
	tc.SetReadDeadline(time.Now().Add(tm.auth))
	line, err = s.readLine()
	if err != nil {
		return nil, &SessionError{Reason: "no_ready", Err: err}
	}
	var rd struct {
		Type    string   `json:"type"`
		Host    string   `json:"host"`
		Session string   `json:"session"`
		Actions []string `json:"actions"`
		Limits  struct {
			SessionSeconds int `json:"sessionSeconds"`
			IdleSeconds    int `json:"idleSeconds"`
		} `json:"limits"`
		ExpiresAt string `json:"expiresAt"`
	}
	if err := json.Unmarshal(line, &rd); err != nil || rd.Type != "ready" {
		return nil, &SessionError{Reason: "no_ready"}
	}
	if rd.Host != host {
		return nil, &SessionError{Reason: "bad_ready"}
	}
	tc.SetReadDeadline(time.Time{})
	s.ready.Session, s.ready.Actions, s.ready.ExpiresAt = rd.Session, rd.Actions, rd.ExpiresAt
	s.ready.SessionSeconds, s.ready.IdleSeconds = rd.Limits.SessionSeconds, rd.Limits.IdleSeconds
	return s, nil
}

// ioErr is a write that failed during the opening: the machine went away.
func ioErr(err error) error { return fmt.Errorf("%w: %v", ErrLost, err) }

// encrypt makes the armored age file of plain for to.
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

// ---- lines ----

// send writes one JSON line. The writes of a session are serialized and each has its own deadline.
func (s *Session) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.sendRaw(append(b, '\n'))
}

func (s *Session) sendRaw(b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.tc.SetWriteDeadline(time.Now().Add(s.tm.write))
	_, err := s.tc.Write(b)
	return err
}

// readLine reads one line of at most maxLine bytes (without its line feed). The read deadline is the caller's.
func (s *Session) readLine() ([]byte, error) {
	var out []byte
	for {
		chunk, err := s.br.ReadSlice('\n')
		out = append(out, chunk...)
		switch {
		case err == nil:
			line := out[:len(out)-1]
			if len(line) > maxLine {
				return nil, errLineTooLong
			}
			return line, nil
		case errors.Is(err, bufio.ErrBufferFull):
			if len(out) > maxLine {
				return nil, errLineTooLong
			}
		default:
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, fmt.Errorf("%w: %v", ErrTimeout, err)
			}
			return nil, fmt.Errorf("%w: %v", ErrLost, err)
		}
	}
}

var hubSessionRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

var errLineTooLong = &SessionError{Reason: "protocol", Err: errors.New("a line is longer than the limit")}

func decodeLine(line []byte, v any) error {
	if err := decodeStrict(line, v); err != nil {
		return &SessionError{Reason: "protocol", Err: err}
	}
	return nil
}

// ---- actions ----

// Event is something that happens while an action runs: started, output (Data), or error (Code and Message: the machine
// refused a cancel with not_cancellable or not_found).
type Event struct {
	Type    string
	Data    string
	Code    string
	Message string
}

// ActionError is the error of a done message.
type ActionError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Done is the end of an action.
type Done struct {
	OK        bool
	Exit      int
	TookMs    int64
	Truncated bool
	// Result is the action's own result (apt.upgradable lists packages, system.reboot says it is rebooting), as JSON.
	Result json.RawMessage
	Error  *ActionError
}

type startedMsg struct {
	Type string `json:"type"`
	ID   int64  `json:"id"`
}

type outputMsg struct {
	Type string `json:"type"`
	ID   int64  `json:"id"`
	Data string `json:"data"`
}

type doneMsg struct {
	Type      string          `json:"type"`
	ID        int64           `json:"id"`
	OK        bool            `json:"ok"`
	Exit      int             `json:"exit"`
	TookMs    int64           `json:"tookMs"`
	Truncated bool            `json:"truncated"`
	Result    json.RawMessage `json:"result"`
	Error     *ActionError    `json:"error"`
}

type errorMsg struct {
	Type    string `json:"type"`
	ID      int64  `json:"id"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type endMsg struct {
	Type   string `json:"type"`
	Reason string `json:"reason"`
}

// Run runs one action and returns when the machine says it is done. onEvent (which may be nil) is called, from this
// goroutine, for started, for every chunk of output and for an error answer to a cancel. The action's arguments are checked
// against the catalog first. The wait is bounded by the action's own timeout plus a minute. When ctx ends the connection is
// closed and ctx's error is returned; to let an action run on after a request has gone, pass a context that does not end with
// it. Cancel may be called from another goroutine while Run waits.
//
// An error is a *EndedError when the machine ended the session first, ErrLost when the connection went, ErrTimeout when
// nothing came in time, and a *SessionError with reason protocol when the machine broke the specification (the session is then
// ended with that reason).
func (s *Session) Run(ctx context.Context, action string, args json.RawMessage, onEvent func(Event)) (Done, error) {
	act, ok := Lookup(action)
	if !ok {
		return Done{}, fmt.Errorf("%w: no such action", ErrInvalid)
	}
	args, err := ValidateArgs(action, args)
	if err != nil {
		return Done{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if !s.Offers(action) {
		return Done{}, &SessionError{Reason: "action_not_offered"}
	}
	s.nextID++
	id := s.nextID
	if onEvent == nil {
		onEvent = func(Event) {}
	}
	stop := watch(ctx, s.conn)
	defer stop()
	fail := func(err error) (Done, error) {
		if ctx.Err() != nil {
			return Done{}, ctx.Err()
		}
		return Done{}, err
	}
	if err := s.send(map[string]any{"type": "run", "id": id, "action": action, "args": json.RawMessage(args)}); err != nil {
		return fail(ioErr(err))
	}
	s.tc.SetReadDeadline(time.Now().Add(act.Timeout() + s.tm.margin))
	for {
		line, err := s.readLine()
		if err != nil {
			var se *SessionError
			if errors.As(err, &se) {
				s.End(se.Reason)
			}
			return fail(err)
		}
		var h struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(line, &h) != nil {
			return fail(s.protocol("a line that is not JSON"))
		}
		switch h.Type {
		case "started":
			var m startedMsg
			if err := decodeLine(line, &m); err != nil || m.ID != id {
				return fail(s.protocol("started"))
			}
			onEvent(Event{Type: "started"})
		case "output":
			var m outputMsg
			if err := decodeLine(line, &m); err != nil || m.ID != id {
				return fail(s.protocol("output"))
			}
			onEvent(Event{Type: "output", Data: m.Data})
		case "error":
			var m errorMsg
			if err := decodeLine(line, &m); err != nil || m.ID != id {
				return fail(s.protocol("error"))
			}
			onEvent(Event{Type: "error", Code: m.Code, Message: m.Message})
		case "done":
			var m doneMsg
			if err := decodeLine(line, &m); err != nil || m.ID != id {
				return fail(s.protocol("done"))
			}
			d := Done{OK: m.OK, Exit: m.Exit, TookMs: m.TookMs, Truncated: m.Truncated, Error: m.Error}
			if len(m.Result) > 0 && string(m.Result) != "null" {
				d.Result = m.Result
			}
			return d, nil
		case "end":
			var m endMsg
			if err := decodeLine(line, &m); err != nil {
				return fail(s.protocol("end"))
			}
			s.abort()
			return fail(&EndedError{Reason: m.Reason})
		default:
			return fail(s.protocol("a message of type " + h.Type))
		}
	}
}

// protocol ends the session with the reason protocol and returns the error to give.
func (s *Session) protocol(what string) error {
	s.End("protocol")
	return &SessionError{Reason: "protocol", Err: errors.New(what)}
}

// Cancel asks the machine to stop the action with this id. The machine answers an action that cannot be cancelled with an error
// event of Run (not_cancellable). The first action of a session has id 1.
func (s *Session) Cancel(id int64) error {
	return s.send(map[string]any{"type": "cancel", "id": id})
}

// End says goodbye with a reason, sends the TLS close_notify and closes the connection. It can be called more than once.
func (s *Session) End(reason string) {
	s.endOne.Do(func() {
		s.wmu.Lock()
		s.tc.SetWriteDeadline(time.Now().Add(5 * time.Second))
		b, _ := json.Marshal(map[string]any{"type": "end", "reason": reason})
		_, _ = s.tc.Write(append(b, '\n'))
		s.wmu.Unlock()
		_ = s.tc.Close() // close_notify, then the connection
	})
}

// abort closes the connection without saying goodbye.
func (s *Session) abort() {
	s.endOne.Do(func() {})
	s.conn.Close()
}
