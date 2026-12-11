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

	wmu  sync.Mutex
	raw  net.Conn
	tc   *tls.Conn
	dead atomic.Bool

	amu     sync.Mutex
	actions []string
	who     string
	ref     string

	endWitnessed atomic.Bool
}

// sessionResult is how a session ended.
type sessionResult struct {
	// Ready is true once the session was authenticated and said ready.
	Ready bool
	// Reason is why it ended: the refusal (pin, auth, protocol, timeout) before ready, else the end reason.
	Reason string
	// Refused is true for a session that never got ready, for a reason that is not the agent stopping.
	Refused bool
	// Reboot is true when the host was told to reboot: the agent must not listen again.
	Reboot bool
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

// actionResult is what the goroutine of an action hands back.
type actionResult struct {
	id  int64
	p   *plan
	out outcome
	// doneSent is true when the goroutine already sent done and the audit line (a reboot).
	doneSent bool
	// endAfter, when set, ends the session with that reason once the action is over.
	endAfter string
	reboot   bool
}

// writeLine writes one JSON line. Writes are serialized: output and answers interleave.
func (s *session) writeLine(b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.dead.Load() {
		return errors.New("the session is closed")
	}
	if _, err := s.tc.Write(append(b, '\n')); err != nil {
		s.dead.Store(true)
		s.raw.Close()
		return err
	}
	return nil
}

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
	s.audit.line(evResult, s.hubSession, s.who, s.ref, "id", id, "action", name, "ok", out.ok, "exit", out.exit,
		"took", out.took.Round(time.Millisecond).String(), "truncated", out.truncated, "error", code)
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
	fin := make(chan struct{})
	defer close(fin)
	defer raw.Close()
	goSafe(s.g, func() {
		select {
		case <-ctx.Done():
			raw.Close()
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
	)
	absT := time.NewTimer(s.set.SessionLimit())
	defer absT.Stop()
	idleT := time.NewTimer(s.set.IdleLimit())
	defer idleT.Stop()
	tick := time.NewTicker(s.tm.settings)
	defer tick.Stop()
	hard := time.AfterFunc(s.set.SessionLimit()+hardExtra, func() { raw.Close() })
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
	protocolFail := func(msg string) {
		request("protocol: " + msg)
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
		if pending != "" && running == nil {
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
				case running != nil:
					s.sendDone(m.ID, outcome{exit: -1, err: werr(codeBusy, "another action is running")})
					continue
				case pending != "":
					s.sendDone(m.ID, outcome{exit: -1, err: werr(codeRefused, "the session is ending")})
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
				actx, acancel := context.WithCancel(ctx)
				running = &runningAction{id: m.ID, p: p, cancel: acancel}
				idleC = nil
				id := m.ID
				goSafe(s.g, func() { actDone <- s.execute(actx, id, p) })
			case typeCancel:
				var m cancelMsg
				if err := decodeStrict(ev.line, &m); err != nil {
					protocolFail("bad cancel message")
					continue
				}
				switch {
				case running == nil || running.id != m.ID:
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
		case r := <-actDone:
			running.cancel()
			running = nil
			if !r.doneSent {
				s.auditResult(r.id, r.p.name, r.out)
				s.sendDone(r.id, r.out)
			}
			res.Reboot = res.Reboot || r.reboot
			if r.endAfter != "" && pending == "" {
				pending = r.endAfter
			}
			if pending == "" {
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
	res.Reason = pending
	s.finish(pending, started, !theirEnd)
	return res
}

// finish says goodbye and records the end of a ready session.
func (s *session) finish(reason string, started time.Time, sayEnd bool) {
	if sayEnd && !s.dead.Load() {
		// A peer that does not read must not hold the agent: the connection is closed if the write hangs.
		t := time.AfterFunc(5*time.Second, func() { s.raw.Close() })
		_ = s.send(endMsg{Type: typeEnd, Reason: reason})
		t.Stop()
	}
	actions := s.actionList()
	s.audit.line(evEnd, s.hubSession, s.who, s.ref, "reason", reason, "actions", strings.Join(actions, ","),
		"seconds", int(time.Since(started).Seconds()))
	if !s.endWitnessed.Swap(true) {
		s.wit.send(s.endEvent(reason), 0)
	}
}

// execute runs one action in its own goroutine.
func (s *session) execute(ctx context.Context, id int64, p *plan) actionResult {
	_ = s.send(startedMsg{Type: typeStarted, ID: id})
	if p.reboot {
		return s.reboot(ctx, id, p)
	}
	out := s.runner.run(ctx, p, func(chunk string) { s.sendOutput(id, chunk) })
	return actionResult{id: id, p: p, out: out}
}

// reboot is the one action with its own order: the lock first, then the audit line, the answer and the witness events,
// and only then the command, with the lock still held (a configuration run must not start while the host goes down).
func (s *session) reboot(ctx context.Context, id int64, p *plan) actionResult {
	release, e := s.runner.lock(ctx)
	if e != nil {
		return actionResult{id: id, p: p, out: outcome{exit: -1, err: e}}
	}
	out := outcome{ok: true, result: map[string]any{"note": "rebooting"}}
	s.auditResult(id, p.name, out)
	s.sendDone(id, out)
	s.endWitnessed.Store(true)
	s.wit.send(s.endEvent("reboot"), 5*time.Second)
	eout := s.runner.exec(ctx, p, func(chunk string) { s.sendOutput(id, chunk) })
	if eout.ok {
		holdForever(release)
		return actionResult{id: id, p: p, doneSent: true, endAfter: "reboot", reboot: true}
	}
	release()
	msg := "systemctl reboot failed"
	if eout.err != nil {
		msg = eout.err.Error()
	}
	s.audit.line(evResult, s.hubSession, s.who, s.ref, "id", id, "action", p.name, "ok", false, "exit", eout.exit,
		"took", eout.took.Round(time.Millisecond).String(), "truncated", eout.truncated, "error", msg)
	return actionResult{id: id, p: p, doneSent: true, endAfter: "reboot failed"}
}
