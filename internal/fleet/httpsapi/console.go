//go:build linux

package httpsapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/kazuhahub/rackbook/internal/fleet/state"
)

// Defaults and limits of the remote console. The hub relays opaque bytes between an agent and Rackbook; it never reads
// them.
const (
	// DefaultConsoleHold is how long an attach request waits to be paired. Like DefaultWaitTimeout it stays below the idle
	// timeouts of the proxies and NATs between an agent and a hub.
	DefaultConsoleHold = 4 * time.Minute
	// DefaultConsoleHubCap is the longest a session may run: 30 minutes of session, 20 for the longest action, 2 of grace.
	DefaultConsoleHubCap = 52 * time.Minute
	// DefaultConsoleMaxBytes is the most a session relays in each direction.
	DefaultConsoleMaxBytes = 64 << 20
	// DefaultConsoleMaxSessions is the most sessions that run at once.
	DefaultConsoleMaxSessions = 32
	// DefaultConsoleConnectWait is how long a connect waits for a listener, to cover the gap between two holds.
	DefaultConsoleConnectWait = 10 * time.Second

	// maxSocketConns is the most connections the socket serves at once that are not yet a session: a connection that is
	// handed to an attach request stops counting, so the sessions are limited by MaxSessions alone.
	maxSocketConns = 8
	// socketLineMax and socketLineWait bound the first line a client writes.
	socketLineMax  = 1 << 10
	socketLineWait = 5 * time.Second
	// consoleSlack is added to a hold or a cap for the server's deadlines, so that the hub's own timer ends the request first.
	consoleSlack = 15 * time.Second

	maxEventBody = 4 << 10
)

// EventStore keeps the console events that agents witness.
type EventStore interface {
	AddConsoleEvent(host string, e state.ConsoleEvent)
	Flush() error
}

// Console is the broker between the agents that wait for a console and the local socket Rackbook connects to. An agent
// attaches with a held HTTP/2 request; a connect on the socket is paired with the attach of its host, and the two
// byte streams are spliced. The zero value is not usable: use NewConsole.
type Console struct {
	// Known tells whether a host name is a configured client.
	Known func(host string) bool
	// The limits below take their defaults when zero; tests shorten them.
	Hold        time.Duration
	Cap         time.Duration
	MaxBytes    int64
	MaxSessions int
	ConnectWait time.Duration

	mu        sync.Mutex
	listeners map[string]*listener
	active    map[string]bool
	notify    chan struct{} // closed and replaced whenever a listener is added
	conns     int           // connections on the socket that are not yet handed to a session
}

// NewConsole returns a broker for the hosts known accepts.
func NewConsole(known func(host string) bool) *Console {
	return &Console{Known: known, listeners: map[string]*listener{}, active: map[string]bool{}, notify: make(chan struct{})}
}

// listener is one held attach request. gone is closed when it ends or is replaced; pair is unbuffered, so a pairing is
// handed over only while the request is still waiting for it.
type listener struct {
	host string
	pair chan *pairing
	gone chan struct{}
	once sync.Once
}

func (l *listener) close() { l.once.Do(func() { close(l.gone) }) }

// pairing is what a connect hands to the attach request it is paired with. The handler fills session, answers 200 and
// reports the outcome of the flush on ready; the connect then tells Rackbook and closes started, and the handler starts
// to splice; done is closed when the handler is finished with conn.
type pairing struct {
	conn    net.Conn
	session string
	ready   chan error // buffered
	started chan struct{}
	done    chan struct{}
}

func (c *Console) hold() time.Duration {
	if c.Hold > 0 {
		return c.Hold
	}
	return DefaultConsoleHold
}

func (c *Console) cap() time.Duration {
	if c.Cap > 0 {
		return c.Cap
	}
	return DefaultConsoleHubCap
}

func (c *Console) maxBytes() int64 {
	if c.MaxBytes > 0 {
		return c.MaxBytes
	}
	return DefaultConsoleMaxBytes
}

func (c *Console) maxSessions() int {
	if c.MaxSessions > 0 {
		return c.MaxSessions
	}
	return DefaultConsoleMaxSessions
}

func (c *Console) connectWait() time.Duration {
	if c.ConnectWait > 0 {
		return c.ConnectWait
	}
	return DefaultConsoleConnectWait
}

// register makes l the listener of its host; an older one is ended (its request answers 204).
func (c *Console) register(l *listener) {
	c.mu.Lock()
	old := c.listeners[l.host]
	c.listeners[l.host] = l
	close(c.notify)
	c.notify = make(chan struct{})
	c.mu.Unlock()
	if old != nil {
		old.close()
	}
}

func (c *Console) unregister(l *listener) {
	c.mu.Lock()
	if c.listeners[l.host] == l {
		delete(c.listeners, l.host)
	}
	c.mu.Unlock()
	l.close()
}

// listening is the hosts that have a held attach request, sorted.
func (c *Console) listening() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.listeners))
	for h := range c.listeners {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// reserve claims the one session a host may have; the error is the socket error code.
func (c *Console) reserve(host string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.active[host]:
		return "busy"
	case len(c.active) >= c.maxSessions():
		return "too_many"
	}
	c.active[host] = true
	return ""
}

func (c *Console) release(host string) {
	c.mu.Lock()
	delete(c.active, host)
	c.mu.Unlock()
}

// attach holds the request of an agent that has passed the nonce check until a connect pairs with it, the hold ends or
// the agent goes away. Rand draws the session id.
func (c *Console) attach(w http.ResponseWriter, r *http.Request, host string, rnd io.Reader) {
	l := &listener{host: host, pair: make(chan *pairing), gone: make(chan struct{})}
	c.register(l)
	defer c.unregister(l)
	// The server's read and write timeouts are far shorter than a hold; they are moved for this request only.
	rc := http.NewResponseController(w)
	hold := c.hold()
	until := time.Now().Add(hold + consoleSlack)
	_ = rc.SetReadDeadline(until)
	_ = rc.SetWriteDeadline(until)
	timer := time.NewTimer(hold)
	defer timer.Stop()
	select {
	case <-r.Context().Done(): // the agent went away, or the hub is stopping
	case <-timer.C:
		noContent(w)
	case <-l.gone: // replaced by a newer attach of the same host
		noContent(w)
	case p := <-l.pair:
		c.unregister(l) // an active session is not a listener
		c.session(w, r, rc, host, rnd, p)
	}
}

func noContent(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// errByteCap ends a copy that reached the byte cap.
var errByteCap = errors.New("byte cap")

// copyCapped copies src to dst, flushing after every write, and relays at most max bytes in all (count is read by the
// caller). readFailed tells whether the error came from src (including its end) or from dst.
func copyCapped(dst io.Writer, flush func() error, src io.Reader, count *atomic.Int64, max int64) (readFailed bool, err error) {
	buf := make([]byte, 32<<10)
	for {
		n, rerr := src.Read(buf)
		capped := false
		if n > 0 {
			if left := max - count.Load(); int64(n) > left {
				n, capped = int(left), true
			}
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return false, werr
				}
				if ferr := flush(); ferr != nil {
					return false, ferr
				}
				count.Add(int64(n))
			}
			if capped {
				return false, errByteCap
			}
		}
		if rerr != nil {
			return true, rerr
		}
	}
}

// copyFault is deferred by a goroutine of a session: a panic is logged and ends the session; it never leaves the
// goroutine, where it would take the hub down.
func copyFault(end func(string)) {
	if v := recover(); v != nil {
		slog.Error("console relay stopped by a fault", "panic", v, "stack", string(debug.Stack()))
		end("fault")
	}
}

// session answers 200 to the paired attach request and splices its two bodies with the connection of Rackbook until
// either side ends.
func (c *Console) session(w http.ResponseWriter, r *http.Request, rc *http.ResponseController, host string, rnd io.Reader, p *pairing) {
	defer close(p.done)
	defer c.release(host)
	defer p.conn.Close()
	var id [16]byte
	if _, err := io.ReadFull(rnd, id[:]); err != nil {
		slog.Error("cannot draw a console session id", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		p.ready <- err
		return
	}
	sid := hex.EncodeToString(id[:])
	w.Header().Set("X-Infra-Console-Session", sid)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	p.session = sid
	ferr := rc.Flush()
	p.ready <- ferr
	if ferr != nil {
		return
	}
	// Rackbook is told first; nothing may reach its connection before that line.
	select {
	case <-p.started:
	case <-r.Context().Done():
		return
	case <-time.After(consoleSlack):
		return
	}
	began := time.Now()
	maxCap := c.cap()
	until := began.Add(maxCap + consoleSlack)
	_ = rc.SetReadDeadline(until)
	_ = rc.SetWriteDeadline(until)
	slog.Info("console session started", "host", host, "session", sid)

	var toAgent, fromAgent atomic.Int64
	max := c.maxBytes()
	ended := make(chan string, 3)
	end := func(reason string) {
		select {
		case ended <- reason:
		default:
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // Rackbook to the agent
		defer wg.Done()
		defer copyFault(end)
		readFailed, err := copyCapped(w, rc.Flush, p.conn, &toAgent, max)
		switch {
		case errors.Is(err, errByteCap):
			end("byte cap")
		case readFailed:
			end("rackbook closed")
		default:
			end("agent closed")
		}
	}()
	go func() { // the agent to Rackbook
		defer wg.Done()
		defer copyFault(end)
		readFailed, err := copyCapped(p.conn, func() error { return nil }, r.Body, &fromAgent, max)
		switch {
		case errors.Is(err, errByteCap):
			end("byte cap")
		case readFailed:
			end("agent closed")
		default:
			end("rackbook closed")
		}
	}()
	capTimer := time.AfterFunc(maxCap, func() { end("time cap") })
	defer capTimer.Stop()
	var reason string
	select {
	case reason = <-ended:
	case <-r.Context().Done():
		reason = "stream ended"
	}
	// Closing both sides unblocks the two copies: the socket is closed, and the deadlines of the request are moved to now,
	// so that a read of the agent's body and a write to an agent that does not read give up. The handler must not return
	// while a copy still uses the ResponseWriter or the body: a write after the handler is over would crash the hub. So
	// there is no time limit here; the deadlines are what ends the copies.
	p.conn.Close()
	now := time.Now()
	_ = rc.SetReadDeadline(now)
	_ = rc.SetWriteDeadline(now)
	wg.Wait()
	slog.Info("console session ended", "host", host, "session", sid, "toAgentBytes", toAgent.Load(), "fromAgentBytes", fromAgent.Load(),
		"seconds", int(time.Since(began).Seconds()), "reason", reason)
}

// consoleAttach is POST /v1/console/attach/<host>. The caller proves the host's age key with a nonce of /v1/challenge,
// consumed exactly as /v1/report does; the answers do not say why a nonce was refused.
func (s *Server) consoleAttach(w http.ResponseWriter, r *http.Request, host string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "use POST")
		return
	}
	now := s.Now()
	if !s.consoleIP.allow(remoteKey(r.RemoteAddr), now) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests from this address")
		return
	}
	if r.ProtoMajor != 2 {
		writeError(w, http.StatusBadRequest, "http2_required", "the console needs HTTP/2")
		return
	}
	n, valid := parseNonce(r.Header.Get("X-Infra-Nonce"))
	if _, known := s.Recipients[host]; !valid || !known || !s.nonces.consume(host, n, now) {
		writeError(w, http.StatusUnauthorized, "bad_nonce", "the nonce is not valid for this host")
		return
	}
	s.Console.attach(w, r, host, s.Rand)
}

// ---- the socket ----

type socketRequest struct {
	APIVersion string `json:"apiVersion"`
	Op         string `json:"op"`
	Host       string `json:"host"`
}

type socketReply struct {
	APIVersion string       `json:"apiVersion"`
	OK         bool         `json:"ok"`
	Session    string       `json:"session,omitempty"`
	Listening  *[]string    `json:"listening,omitempty"`
	Error      *socketError `json:"error,omitempty"`
}

type socketError struct {
	Code string `json:"code"`
}

func writeReply(conn net.Conn, r socketReply) error {
	r.APIVersion = APIVersion
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(socketLineWait))
	_, err = conn.Write(append(data, '\n'))
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

func replyError(conn net.Conn, code string) {
	_ = writeReply(conn, socketReply{Error: &socketError{Code: code}})
}

// readLine reads one line of at most socketLineMax bytes within socketLineWait, a byte at a time so that nothing after
// the line is consumed.
func readLine(conn net.Conn) ([]byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(socketLineWait))
	defer conn.SetReadDeadline(time.Time{})
	var line []byte
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(conn, one); err != nil {
			return nil, err
		}
		if one[0] == '\n' {
			return line, nil
		}
		if len(line) >= socketLineMax {
			return nil, errors.New("line too long")
		}
		line = append(line, one[0])
	}
}

// ServeSocket listens on the unix socket at path for Rackbook until ctx ends. Every failure is logged and leaves the
// console off; it never stops the hub.
func (c *Console) ServeSocket(ctx context.Context, path string) {
	ln, err := listenUnix(path)
	if err != nil {
		slog.Error("console is off: cannot listen", "path", path, "err", err)
		return
	}
	defer os.Remove(path)
	defer ln.Close()
	slog.Info("console socket listening", "path", path)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			ln.Close()
		case <-stop:
		}
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				slog.Error("console socket stopped", "err", err)
			}
			return
		}
		c.mu.Lock()
		over := c.conns >= maxSocketConns
		if !over {
			c.conns++
		}
		c.mu.Unlock()
		if over {
			replyError(conn, "too_many")
			conn.Close()
			continue
		}
		// The slot is given back when the connection is handed to a session, or when it ends.
		slot := sync.OnceFunc(func() {
			c.mu.Lock()
			c.conns--
			c.mu.Unlock()
		})
		go func() {
			defer func() {
				slot()
				conn.Close()
				if v := recover(); v != nil {
					slog.Error("console socket connection failed", "panic", v, "stack", string(debug.Stack()))
				}
			}()
			c.serveConn(ctx, conn, slot)
		}()
	}
}

// sunPathMax is the longest path a unix socket can be bound to on Linux (108 bytes with the closing zero).
const sunPathMax = 107

// listenUnix listens on a unix socket at path that is never reachable by anyone but its owner and group, not even for a
// moment, and without touching the umask (which belongs to the whole process). The socket is made inside a fresh
// directory that only this user can enter, next to path so that the move stays on one file system; it is given mode
// 0660 there and then moved to its name, over a socket left behind by a hub that died. A path that exists and is not a
// socket is never touched. The caller removes the socket when it is done.
func listenUnix(path string) (net.Listener, error) {
	if err := checkSocketPath(path); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(path), ".c-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := os.Chmod(tmp, 0o700); err != nil {
		return nil, err
	}
	bound := filepath.Join(tmp, "s")
	if len(bound) > sunPathMax || len(path) > sunPathMax {
		return nil, errors.New("the socket path is too long for a unix socket: use a shorter one")
	}
	ln, err := net.Listen("unix", bound)
	if err != nil {
		return nil, err
	}
	// The listener must not unlink the name it was bound to: that name is gone after the move.
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := os.Chmod(bound, 0o660); err != nil {
		ln.Close()
		return nil, err
	}
	// Looked at again just before the move, so that something put there in the meantime is not replaced.
	if err := checkSocketPath(path); err != nil {
		ln.Close()
		return nil, err
	}
	if err := os.Rename(bound, path); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// checkSocketPath accepts a path that does not exist or is a socket.
func checkSocketPath(path string) error {
	fi, err := os.Lstat(path)
	switch {
	case err == nil && fi.Mode()&os.ModeSocket == 0:
		return errors.New("the socket path exists and is not a socket")
	case err != nil && !os.IsNotExist(err):
		return err
	}
	return nil
}

// peerUID is the uid of the process on the other end of conn, for the log; -1 when unknown.
func peerUID(conn net.Conn) int {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return -1
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1
	}
	uid := -1
	_ = raw.Control(func(fd uintptr) {
		if cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
			uid = int(cred.Uid)
		}
	})
	return uid
}

func (c *Console) serveConn(ctx context.Context, conn net.Conn, handed func()) {
	slog.Debug("console socket connection", "uid", peerUID(conn))
	line, err := readLine(conn)
	var req socketRequest
	if err == nil {
		err = strictJSON(line, &req)
	}
	if err != nil || req.APIVersion != APIVersion {
		replyError(conn, "bad_request")
		// What the client wrote past the first line is read and dropped for a moment, so that closing does not reset the
		// connection before the client has read the answer.
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		_, _ = io.Copy(io.Discard, io.LimitReader(conn, 64<<10))
		return
	}
	switch req.Op {
	case "hosts":
		if req.Host != "" {
			replyError(conn, "bad_request")
			return
		}
		list := c.listening()
		_ = writeReply(conn, socketReply{OK: true, Listening: &list})
	case "connect":
		if req.Host == "" {
			replyError(conn, "bad_request")
			return
		}
		c.connect(ctx, conn, req.Host, handed)
	default:
		replyError(conn, "bad_request")
	}
}

// connect pairs conn with the attach request of host and, once the agent's side is answered, turns conn into the byte
// stream of the session. It returns when the session ends.
func (c *Console) connect(ctx context.Context, conn net.Conn, host string, handed func()) {
	if c.Known != nil && !c.Known(host) {
		replyError(conn, "unknown_host")
		return
	}
	if code := c.reserve(host); code != "" {
		replyError(conn, code)
		return
	}
	handedOver := false
	defer func() {
		if !handedOver {
			c.release(host)
		}
	}()
	p := &pairing{conn: conn, ready: make(chan error, 1), started: make(chan struct{}), done: make(chan struct{})}
	wait := time.NewTimer(c.connectWait())
	defer wait.Stop()
	for !handedOver {
		c.mu.Lock()
		l, changed := c.listeners[host], c.notify
		c.mu.Unlock()
		if l == nil {
			select {
			case <-changed:
			case <-wait.C:
				replyError(conn, "not_listening")
				return
			case <-ctx.Done():
				return
			}
			continue
		}
		select {
		case l.pair <- p:
			handedOver = true // from here the handler releases the host
			handed()          // and the connection is a session, no longer one of the few that wait for an answer
		case <-l.gone: // ended or replaced: look again
		case <-wait.C:
			replyError(conn, "not_listening")
			return
		case <-ctx.Done():
			return
		}
	}
	select {
	case err := <-p.ready:
		if err != nil {
			replyError(conn, "not_listening")
			return
		}
	case <-time.After(consoleSlack):
		replyError(conn, "not_listening")
		return
	case <-ctx.Done():
		return
	}
	defer func() { <-p.done }()
	defer close(p.started)
	if err := writeReply(conn, socketReply{OK: true, Session: p.session}); err != nil {
		conn.Close() // the handler sees the end of the stream
	}
}

// ---- witness events ----

var (
	eventRef    = regexp.MustCompile(`^[A-Za-z0-9._-]{0,64}$`)
	eventSID    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	eventAction = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
)

// cleanText reports whether s is valid UTF-8 of at most max bytes without control characters.
func cleanText(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

type eventBody struct {
	Kind    string   `json:"kind"`
	Session string   `json:"session"`
	Who     string   `json:"who"`
	Ref     string   `json:"ref"`
	Time    string   `json:"time"`
	Reason  string   `json:"reason"`
	Actions []string `json:"actions"`
}

func (e eventBody) valid() bool {
	if e.Kind != "start" && e.Kind != "end" && e.Kind != "refused" {
		return false
	}
	if e.Session != "" && !eventSID.MatchString(e.Session) {
		return false
	}
	if !cleanText(e.Who, 256) || !cleanText(e.Reason, 200) || !eventRef.MatchString(e.Ref) || len(e.Actions) > 64 {
		return false
	}
	if _, err := time.Parse(time.RFC3339, e.Time); err != nil {
		return false
	}
	for _, a := range e.Actions {
		if !eventAction.MatchString(a) {
			return false
		}
	}
	return true
}

// consoleEvent is POST /v1/console/event: an agent states that a console session started, ended or was refused on its
// host. It is authenticated with a nonce like a report, and only recorded.
func (s *Server) consoleEvent(w http.ResponseWriter, r *http.Request) {
	now := s.Now()
	if !s.eventIP.allow(remoteKey(r.RemoteAddr), now) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests from this address")
		return
	}
	data, ok := readBody(w, r, maxEventBody)
	if !ok {
		return
	}
	var req struct {
		APIVersion string          `json:"apiVersion"`
		Host       string          `json:"host"`
		Nonce      string          `json:"nonce"`
		Event      json.RawMessage `json:"event"`
	}
	if err := strictJSON(data, &req); err != nil || req.APIVersion != APIVersion || req.Host == "" || len(req.Event) == 0 {
		writeError(w, http.StatusBadRequest, "bad_event", `the body must be {"apiVersion":"v1","host":...,"nonce":...,"event":{...}}`)
		return
	}
	// As for a report, the nonce comes first and its refusal gives no reason.
	n, valid := parseNonce(req.Nonce)
	if _, known := s.Recipients[req.Host]; !valid || !known || !s.nonces.consume(req.Host, n, now) {
		writeError(w, http.StatusUnauthorized, "bad_nonce", "the nonce is not valid for this host")
		return
	}
	var ev eventBody
	if err := strictJSON(req.Event, &ev); err != nil || !ev.valid() {
		writeError(w, http.StatusBadRequest, "bad_event", "the event is not valid")
		return
	}
	s.Events.AddConsoleEvent(req.Host, state.ConsoleEvent{Kind: ev.Kind, Session: ev.Session, Who: ev.Who, Ref: ev.Ref, Time: ev.Time,
		ReceivedAt: now.UTC().Format(time.RFC3339), Reason: ev.Reason, Actions: ev.Actions})
	if err := s.Events.Flush(); err != nil {
		slog.Error("cannot write state", "err", err)
	}
	slog.Info("console event", "host", req.Host, "kind", ev.Kind, "session", ev.Session, "who", ev.Who)
	writeJSON(w, http.StatusOK, map[string]string{"apiVersion": APIVersion, "status": "ok"})
}
