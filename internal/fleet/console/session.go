//go:build linux

package console

import (
	"bufio"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/kazuhahub/rackbook/internal/fleet/agent"
	"github.com/kazuhahub/rackbook/internal/fleet/hubtrust"
	"github.com/kazuhahub/rackbook/internal/fleet/logx"
)

// hardExtra is how long after the absolute limit the connection is closed whatever happens: the longest action (20
// minutes) and a little more.
const hardExtra = 22 * time.Minute

// session is one console session over a paired stream.
type session struct {
	host         string
	hubURL       string
	hubSession   string
	id           *agent.Identity
	set          Settings
	settingsPath string
	offPath      string
	hubs         []string
	runner       *runner
	audit        *auditor
	wit          *witness
	tm           timing
	now          func() time.Time
	g            *guard

	// root is the console's own context: when it ends the agent is stopping, and an action that cannot be cancelled is
	// stopped with it. It is the parent of the session's context, which also ends for other reasons (a fault).
	root context.Context

	wmu  sync.Mutex
	raw  net.Conn
	tc   *tls.Conn
	dead atomic.Bool
	// deadCh is closed when the connection is dead: nothing more can be delivered.
	deadCh   chan struct{}
	deadOnce sync.Once
	// fail carries a reason from a writer to the session loop that ends the session (an oversize line).
	fail chan string

	// active is the id of the action that is running (0: none). It is cleared by the action itself, before its answer is
	// written, so that a peer that sends the next run after it read done is never told "busy". rmu orders that: the
	// clearing and the answer (and the started message of the next action) happen under it.
	active atomic.Int64
	rmu    sync.Mutex

	amu     sync.Mutex
	actions []string
	who     string
	ref     string

	endWitnessed atomic.Bool
	// lastResult is the id of the action whose result line was written last by complete (0: none yet), so that an
	// action that panics still gets exactly one.
	lastResult atomic.Int64

	// testAfterLock, when set, is called by a reboot right after it took the infra lock (tests inject a panic there).
	testAfterLock func()
}

// sessionResult is how a session ended.
type sessionResult struct {
	// Ready is true once the session was authenticated and said ready.
	Ready bool
	// Reason is why it ended: the refusal (pin, auth, protocol, timeout) before ready, else the end reason.
	Reason string
	// Refused is true for a session that never got ready, for a reason that is not the agent stopping.
	Refused bool
	// Reboot is true when the host was told to reboot: the agent must not listen again until RebootEnd is closed.
	Reboot    bool
	RebootEnd <-chan struct{}
}

type lineEvent struct {
	line []byte
	err  error
}

type runningAction struct {
	id     int64
	p      *plan
	cancel context.CancelFunc
}

// actionResult is what the goroutine of an action hands back. The goroutine has already written the audit line and sent
// done (and, but for a reboot that went through, cleared s.active).
type actionResult struct {
	id  int64
	p   *plan
	out outcome
	// endAfter, when set, ends the session with that reason once the action is over.
	endAfter string
	reboot   bool
}

var (
	errSessionClosed = errors.New("the session is closed")
	errLineTooLarge  = errors.New("a line to send is longer than the limit")
)

// markDead ends the connection for good: whatever is blocked in a write or a read gives up, and what is still to be
// delivered is dropped.
func (s *session) markDead() {
	s.dead.Store(true)
	s.deadOnce.Do(func() {
		if s.deadCh != nil {
			close(s.deadCh)
		}
	})
	if s.raw != nil {
		s.raw.Close()
	}
}

// guardWrite starts the watchdog of one write to the peer: the connection is closed if the write does not end in
// time, because the stream's deadlines do nothing. The caller stops the returned timer.
func (s *session) guardWrite() *time.Timer {
	return time.AfterFunc(s.tm.writeWait(), s.markDead)
}

// writeLine writes one JSON line. Writes are serialized: output and answers interleave. A write that does not end
// within the write time closes the connection. A line longer than MaxLine is not sent: the session ends with the reason
// "internal" (the peer would end it with a protocol error anyway, and the agent must not be the one that sends it).
func (s *session) writeLine(b []byte) error {
	if len(b) > MaxLine {
		select {
		case s.fail <- "internal":
		default:
		}
		slog.Error("console: a line to send is longer than the limit", "session", s.hubSession, "bytes", len(b))
		return errLineTooLarge
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.dead.Load() {
		return errSessionClosed
	}
	wd := s.guardWrite()
	_, err := s.tc.Write(append(b, '\n'))
	wd.Stop()
	if err != nil {
		s.markDead()
		return err
	}
	return nil
}

// closeNotify sends the TLS close_notify and closes the connection, under the same watchdog as a write.
func (s *session) closeNotify() {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if !s.dead.Load() {
		wd := s.guardWrite()
		_ = s.tc.Close()
		wd.Stop()
	}
	s.markDead()
}

// signal is a channel that is closed once.
type signal struct {
	c    chan struct{}
	once sync.Once
}

func newSignal() *signal { return &signal{c: make(chan struct{})} }

func (g *signal) fire() { g.once.Do(func() { close(g.c) }) }

func (s *session) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.writeLine(b)
}

// sendOutput sends output, in messages that fit a line.
func (s *session) sendOutput(id int64, data string) {
	if data == "" {
		return
	}
	b, err := json.Marshal(outputMsg{Type: typeOutput, ID: id, Data: data})
	if err != nil {
		return
	}
	if len(b) > maxOutputLine && len(data) > 1 {
		h := len(data) / 2
		for h > 0 && !utf8.RuneStart(data[h]) {
			h--
		}
		if h == 0 {
			h = len(data) / 2
		}
		s.sendOutput(id, data[:h])
		s.sendOutput(id, data[h:])
		return
	}
	_ = s.writeLine(b)
}

func (s *session) sendDone(id int64, out outcome) {
	_ = s.send(doneMsg{Type: typeDone, ID: id, OK: out.ok, Exit: out.exit, TookMs: out.took.Milliseconds(),
		Truncated: out.truncated, Result: out.result, Error: out.err})
}

func (s *session) addAction(name string) {
	s.amu.Lock()
	defer s.amu.Unlock()
	for _, a := range s.actions {
		if a == name {
			return
		}
	}
	if len(s.actions) < 64 {
		s.actions = append(s.actions, name)
	}
}

func (s *session) actionList() []string {
	s.amu.Lock()
	defer s.amu.Unlock()
	return append([]string(nil), s.actions...)
}

func (s *session) endEvent(reason string) wireEvent {
	return wireEvent{Kind: evEnd, Session: s.hubSession, Who: s.who, Ref: s.ref, Reason: reason, Actions: s.actionList()}
}

func (s *session) auditResult(id int64, name string, out outcome) {
	code := ""
	if out.err != nil {
		code = out.err.Code
	}
	s.audit.line(evResult, s.hubSession, s.who, s.ref, "id", id, "action", clip(name, 64), "ok", out.ok, "exit", out.exit,
		"took", out.took.Round(time.Millisecond).String(), "truncated", out.truncated, "error", code)
}

// clip shortens s to at most n bytes, at a character boundary (the name of an action comes from the peer).
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// refuseRun answers a run that is in order but cannot be started now; it is audited like every other answer.
func (s *session) refuseRun(m runMsg, code, msg string) {
	out := outcome{exit: -1, err: werr(code, msg)}
	s.auditResult(m.ID, m.Action, out)
	s.sendDone(m.ID, out)
}

// refuse ends a session that was never ready: it is audited, and every hub is told.
func (s *session) refuse(why string) sessionResult {
	s.audit.line(evRefused, s.hubSession, "", "", "reason", why)
	s.wit.send(wireEvent{Kind: evRefused, Session: s.hubSession, Reason: why}, 0)
	return sessionResult{Reason: why, Refused: true}
}

// run runs the session over raw until it ends. raw is closed on return.
func (s *session) run(ctx context.Context, raw net.Conn) (res sessionResult) {
	s.raw = raw
	s.deadCh = make(chan struct{})
	s.fail = make(chan string, 1)
	fin := make(chan struct{})
	defer close(fin)
	defer s.markDead()
	goSafe(s.g, func() {
		select {
		case <-ctx.Done():
			s.markDead()
		case <-fin:
		}
	})
	stopping := sessionResult{Reason: "agent stopping"}

	// The TLS session: Rackbook is the server, the agent pins its key.
	pinFailed := false
	verifier := hubtrust.Verifier{Pins: s.set.RackbookKeys}
	tc := tls.Client(raw, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         TLSServerName,
		InsecureSkipVerify: true, // replaced by VerifyConnection: the pin is the trust
		NextProtos:         []string{ALPN},
		VerifyConnection: func(cs tls.ConnectionState) error {
			chain := make([][]byte, len(cs.PeerCertificates))
			for i, c := range cs.PeerCertificates {
				chain[i] = c.Raw
			}
			if err := verifier.VerifyChain(chain); err != nil {
				pinFailed = true
				return err
			}
			return nil
		},
	})
	s.tc = tc
	hctx, hcancel := context.WithTimeout(ctx, s.tm.handshake)
	err := tc.HandshakeContext(hctx)
	timedOut := errors.Is(hctx.Err(), context.DeadlineExceeded)
	hcancel()
	if err != nil {
		switch {
		case ctx.Err() != nil:
			return stopping
		case pinFailed:
			return s.refuse(refusedPin)
		case timedOut:
			return s.refuse(refusedTimeout)
		}
		return s.refuse(refusedProtocol)
	}
	cs := tc.ConnectionState()
	if cs.NegotiatedProtocol != ALPN {
		return s.refuse(refusedProtocol)
	}
	ekm, err := cs.ExportKeyingMaterial(ExporterLabel, nil, 32)
	if err != nil {
		return s.refuse(refusedProtocol)
	}

	br := bufio.NewReaderSize(tc, 4096)
	lines := make(chan lineEvent)
	goSafe(s.g, func() {
		for {
			line, err := readLine(br, MaxLine)
			select {
			case lines <- lineEvent{line, err}:
			case <-fin:
				return
			}
			if err != nil {
				return
			}
		}
	})
	// next waits for one line within d.
	next := func(d time.Duration) (line []byte, refused string, stop bool) {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case ev := <-lines:
			if ev.err != nil {
				return nil, refusedProtocol, false
			}
			return ev.line, "", false
		case <-t.C:
			return nil, refusedTimeout, false
		case <-ctx.Done():
			return nil, "", true
		}
	}

	// Authentication: Rackbook sends an age challenge, bound to this TLS session by the exporter value. The agent
	// decrypts it only if it is exactly the prefix, its own exporter value and a nonce; anything else (a data key of a
	// SOPS file, a challenge of a hub, a ciphertext made for another session) is refused and nothing is revealed.
	line, why, stop := next(s.tm.authWait)
	if stop {
		return stopping
	}
	if why != "" {
		return s.refuse(why)
	}
	var in authIn
	if t, err := peekType(line); err != nil || t != typeAuth || decodeStrict(line, &in) != nil {
		return s.refuse(refusedProtocol)
	}
	plain, err := s.id.DecryptArmored(in.Challenge, authPlainMax)
	if err != nil || len(plain) != authPlainLen ||
		subtle.ConstantTimeCompare(plain[:len(AuthPrefix)], []byte(AuthPrefix)) != 1 ||
		subtle.ConstantTimeCompare(plain[len(AuthPrefix):len(AuthPrefix)+32], ekm) != 1 {
		return s.refuse(refusedAuth)
	}
	nonce := hex.EncodeToString(plain[len(AuthPrefix)+32:])
	logx.AddRecent(nonce)
	if err := s.send(authOut{Type: typeAuth, Host: s.host, Nonce: nonce}); err != nil {
		return s.refuse(refusedProtocol)
	}

	// Who is asking arrives only now, from a peer that proved the pinned key.
	line, why, stop = next(s.tm.authWait)
	if stop {
		return stopping
	}
	if why != "" {
		return s.refuse(why)
	}
	var hello helloMsg
	if t, err := peekType(line); err != nil || t != typeHello || decodeStrict(line, &hello) != nil ||
		!validWho(hello.Who) || !refRe.MatchString(hello.Ref) {
		return s.refuse(refusedProtocol)
	}
	s.who, s.ref = hello.Who, hello.Ref

	started := time.Now()
	s.audit.line(evStart, s.hubSession, s.who, s.ref, "capabilities", strings.Join(s.set.Capabilities, ","))
	s.wit.send(wireEvent{Kind: evStart, Session: s.hubSession, Who: s.who, Ref: s.ref}, 0)
	res.Ready = true
	if err := s.send(readyMsg{Type: typeReady, Host: s.host, Session: s.hubSession, Capabilities: s.set.Capabilities,
		Actions: ActionNames(), Limits: limitsDoc{SessionSeconds: s.set.SessionSeconds, IdleSeconds: s.set.IdleSeconds},
		ExpiresAt: s.now().Add(s.set.SessionLimit()).UTC().Format(time.RFC3339)}); err != nil {
		res.Reason = "connection closed"
		s.finish(res.Reason, started, false)
		return res
	}

	var (
		lastID   int64
		running  *runningAction
		pending  string
		theirEnd bool
		actDone  = make(chan actionResult, 1)
		// outstanding counts the goroutines of actions whose result the loop has not taken yet.
		outstanding int
		// lastReboot ends when the host is known not to go down after the latest reboot, or its hold is over.
		lastReboot *signal
	)
	absT := time.NewTimer(s.set.SessionLimit())
	defer absT.Stop()
	idleT := time.NewTimer(s.set.IdleLimit())
	defer idleT.Stop()
	tick := time.NewTicker(s.tm.settings)
	defer tick.Stop()
	hard := time.AfterFunc(s.set.SessionLimit()+hardExtra, s.markDead)
	defer hard.Stop()
	absC, idleC, inC := absT.C, idleT.C, lines

	// request asks for the session to end: now, or when the action that runs is over (it is cancelled if it may be).
	request := func(reason string) {
		if pending == "" {
			pending = reason
		}
		if running != nil && running.p.cancellable {
			running.cancel()
		}
	}
	// The peer is told "protocol" and nothing more; what was wrong is in the agent's log.
	protocolFail := func(msg string) {
		slog.Warn("console protocol error", "host", s.host, "session", s.hubSession, "detail", msg)
		request(refusedProtocol)
		inC = nil
	}

	for {
		if ctx.Err() != nil {
			if s.g.faulted.Load() {
				pending = "fault"
			} else {
				pending = "agent stopping"
			}
			break
		}
		if pending != "" && outstanding == 0 {
			break
		}
		select {
		case <-ctx.Done():
			continue
		case ev := <-inC:
			if ev.err != nil {
				if errors.Is(ev.err, errLineTooLong) {
					protocolFail("line too long")
				} else {
					request("connection closed")
				}
				inC = nil
				continue
			}
			t, err := peekType(ev.line)
			if err != nil {
				protocolFail(err.Error())
				continue
			}
			switch t {
			case typeRun:
				var m runMsg
				if err := decodeStrict(ev.line, &m); err != nil || m.Action == "" {
					protocolFail("bad run message")
					continue
				}
				if m.ID < 1 || m.ID > maxIDValue || m.ID <= lastID {
					protocolFail("bad id")
					continue
				}
				lastID = m.ID
				switch {
				case s.active.Load() != 0:
					s.refuseRun(m, codeBusy, "another action is running")
					continue
				case pending != "":
					s.refuseRun(m, codeRefused, "the session is ending")
					continue
				}
				p, e := s.runner.prepare(m.Action, m.Args)
				if e != nil {
					out := outcome{exit: -1, err: e}
					s.auditResult(m.ID, m.Action, out)
					s.sendDone(m.ID, out)
					continue
				}
				args, _ := json.Marshal(p.args)
				s.audit.line(evAction, s.hubSession, s.who, s.ref, "id", m.ID, "action", p.name, "args", string(args))
				s.addAction(p.name)
				actx, acancel := s.actionContext(ctx, p)
				running = &runningAction{id: m.ID, p: p, cancel: acancel}
				s.active.Store(m.ID)
				outstanding++
				idleC = nil
				id := m.ID
				var rb *signal
				if p.reboot {
					rb = newSignal()
					lastReboot = rb
				}
				goSafe(s.g, func() {
					r := s.execute(actx, acancel, id, p, rb)
					select {
					case actDone <- r:
					case <-fin:
					}
				})
			case typeCancel:
				var m cancelMsg
				if err := decodeStrict(ev.line, &m); err != nil {
					protocolFail("bad cancel message")
					continue
				}
				switch {
				case running == nil || running.id != m.ID || s.active.Load() != m.ID:
					_ = s.send(errorMsg{Type: typeError, ID: m.ID, Code: codeNotFound, Message: "that action is not running"})
				case !running.p.cancellable:
					_ = s.send(errorMsg{Type: typeError, ID: m.ID, Code: codeNotCancellable, Message: running.p.name + " cannot be cancelled"})
				default:
					running.cancel()
				}
			case typeEnd:
				var m endMsg
				if err := decodeStrict(ev.line, &m); err != nil {
					protocolFail("bad end message")
					continue
				}
				theirEnd = true
				request("ended by rackbook")
				inC = nil
			default:
				protocolFail("unknown message type")
			}
		case why := <-s.fail:
			request(why)
		case r := <-actDone:
			outstanding--
			s.active.CompareAndSwap(r.id, 0) // a reboot that went through keeps it until now
			// The peer may have sent the next run as soon as it read done, before this result was taken.
			if running != nil && running.id == r.id {
				running.cancel()
				running = nil
			}
			res.Reboot = res.Reboot || r.reboot
			if r.endAfter != "" && pending == "" {
				pending = r.endAfter
			}
			if pending == "" && running == nil {
				idleT.Reset(s.set.IdleLimit())
				idleC = idleT.C
			}
		case <-absC:
			absC = nil
			request("session time limit")
		case <-idleC:
			idleC = nil
			request("idle")
		case <-tick.C:
			ns, _, err := Load(s.settingsPath, s.offPath, s.host, s.hubs)
			switch {
			case errors.Is(err, ErrSwitchedOff):
				request("switched off")
			case err != nil || !ns.Same(s.set):
				request("settings changed")
			}
		}
	}
	if running != nil && running.p.reboot {
		res.Reboot = true // the host is going down, whatever happened to the session
	}
	if res.Reboot && lastReboot != nil {
		res.RebootEnd = lastReboot.c
	}
	res.Reason = pending
	s.finish(pending, started, !theirEnd)
	return res
}

// actionContext is the context of an action. A cancellable one ends with the session. One that cannot be cancelled
// (an upgrade, a repair, a reboot) outlives the session: it ends only when it is done, at its own timeout, or when the
// console itself is stopped (the agent is stopping), in which case its process gets SIGTERM.
func (s *session) actionContext(ctx context.Context, p *plan) (context.Context, context.CancelFunc) {
	if p.cancellable {
		return context.WithCancel(ctx)
	}
	root := s.root
	if root == nil {
		root = context.Background()
	}
	actx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(root, cancel)
	return actx, func() {
		stop()
		cancel()
	}
}

// finish says goodbye and records the end of a ready session. The end message and the TLS close are written under the
// same watchdog as every write: a peer that does not read cannot hold the agent.
func (s *session) finish(reason string, started time.Time, sayEnd bool) {
	if sayEnd {
		_ = s.send(endMsg{Type: typeEnd, Reason: reason})
	}
	s.closeNotify()
	actions := s.actionList()
	s.audit.line(evEnd, s.hubSession, s.who, s.ref, "reason", reason, "actions", strings.Join(actions, ","),
		"seconds", int(time.Since(started).Seconds()))
	if !s.endWitnessed.Swap(true) {
		s.wit.send(s.endEvent(reason), 0)
	}
}

// execute runs one action in its own goroutine, and writes its audit line and its answer: the audit line does not
// depend on the answer being delivered, and the session loop is not needed for either.
//
// A panic in the action still gets exactly one audit result line (error code internal) and the action no longer counts
// as running; the panic then goes on to the guard, which ends the session as a fault. For a reboot the signal that the
// host's hold is over is fired too, unless the hold was armed (then the timer fires it): the console never waits for a
// reboot that is not going to happen.
func (s *session) execute(ctx context.Context, cancel context.CancelFunc, id int64, p *plan, rb *signal) actionResult {
	defer cancel()
	armed := false
	defer func() {
		v := recover()
		if rb != nil && !armed {
			rb.fire()
		}
		if v == nil {
			return
		}
		s.actionPanicked(id, p.name)
		panic(v)
	}()
	s.rmu.Lock() // the answer of the action before this one is written first
	_ = s.send(startedMsg{Type: typeStarted, ID: id})
	s.rmu.Unlock()
	if p.reboot {
		return s.reboot(ctx, id, p, rb, &armed)
	}
	out := s.runner.run(ctx, p, func(chunk string) { s.sendOutput(id, chunk) }, s.deadCh)
	s.complete(id, p.name, out, true)
	return actionResult{id: id, p: p, out: out}
}

// actionPanicked is called when an action panicked: it writes the result line if the action had not written one (and
// tells the peer), and clears the active state. It never panics itself.
func (s *session) actionPanicked(id int64, name string) {
	defer func() { _ = recover() }()
	if s.lastResult.Load() != id {
		s.complete(id, name, outcome{exit: -1, err: werr(codeInternal, "the action failed inside the agent")}, true)
		return
	}
	s.rmu.Lock()
	s.active.CompareAndSwap(id, 0)
	s.rmu.Unlock()
}

// complete writes the audit line of an action and sends its answer. With clear the action no longer counts as running
// from before the answer is written: once the peer has read done, its next run is accepted. The audit line comes first
// and does not depend on the answer being delivered.
func (s *session) complete(id int64, name string, out outcome, clear bool) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if clear {
		s.active.CompareAndSwap(id, 0)
	}
	s.auditResult(id, name, out)
	s.lastResult.Store(id)
	s.sendDone(id, out)
}

// textTail keeps the first n bytes it is given; it is safe to write from another goroutine.
type textTail struct {
	mu  sync.Mutex
	n   int
	buf []byte
}

func (t *textTail) add(chunk string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if room := t.n - len(t.buf); room > 0 {
		t.buf = append(t.buf, chunk[:min(room, len(chunk))]...)
	}
}

func (t *textTail) text() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.ToValidUTF8(string(t.buf), "?")
}

// reboot is the one action with its own order: the lock first, then the audit line, the answer and the witness events
// (the end event, and any earlier one still on its way, such as this session's start: up to 5 seconds for all of them,
// their retries hurried), and only then the command, with the lock still held (a configuration run must not start while
// the host goes down).
// Nothing in it waits for the peer: a write that does not go through is dropped after the write time.
//
// Once done has been sent nothing more is sent to the peer for this id: the text the command prints goes to the agent's
// log and, if the command fails, to the second result line. When the command succeeds the lock is kept for the hold
// time, so that no configuration run starts while the host goes down. If the host is still up then, the lock is let go,
// an error is logged and the console listens again.
//
// When the command fails the peer has already been told "rebooting". The failure is then written as a second result
// line for the same id (ok false), a second end event is sent to the hubs (reason "reboot failed"), the lock is let go
// and the session ends with the reason "reboot failed".
//
// If anything returns or panics before the hold is armed (*armed), the lock is let go (and execute fires the signal).
func (s *session) reboot(ctx context.Context, id int64, p *plan, rb *signal, armed *bool) actionResult {
	release, e := s.runner.lock(ctx)
	if e != nil {
		out := outcome{exit: -1, err: e}
		s.complete(id, p.name, out, true)
		return actionResult{id: id, p: p, out: out}
	}
	defer func() {
		if !*armed {
			release()
		}
	}()
	if s.testAfterLock != nil {
		s.testAfterLock()
	}
	out := outcome{ok: true, result: map[string]any{"note": "rebooting"}}
	s.complete(id, p.name, out, false) // the session ends with this action: nothing more is accepted
	s.endWitnessed.Store(true)
	s.wit.send(s.endEvent("reboot"), 5*time.Second)
	text := &textTail{n: 1024}
	eout := s.runner.exec(ctx, p, text.add, nil, s.deadCh)
	if eout.ok {
		hold := s.runner.rebootWait()
		if t := text.text(); t != "" {
			slog.Info("systemctl reboot printed", "session", s.hubSession, "text", t)
		}
		// The timer refers to release, which keeps the lock's file descriptor open.
		time.AfterFunc(hold, func() {
			slog.Error("the host is still up after systemctl reboot; the infra lock is let go and the console listens again",
				"session", s.hubSession, "waited", hold.String())
			release()
			rb.fire()
		})
		*armed = true
		return actionResult{id: id, p: p, out: out, endAfter: "reboot", reboot: true}
	}
	release()
	msg := "systemctl reboot failed"
	if eout.err != nil {
		msg = eout.err.Error()
	}
	slog.Error("systemctl reboot failed", "session", s.hubSession, "error", msg, "text", text.text())
	s.audit.line(evResult, s.hubSession, s.who, s.ref, "id", id, "action", p.name, "ok", false, "exit", eout.exit,
		"took", eout.took.Round(time.Millisecond).String(), "truncated", eout.truncated, "error", msg, "output", text.text())
	s.wit.send(s.endEvent("reboot failed"), 0)
	return actionResult{id: id, p: p, out: out, endAfter: "reboot failed"}
}
