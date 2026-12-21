package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"filippo.io/age"

	"github.com/kazuhahub/rackbook/internal/ansiblerepo"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/infraconsole"
)

// The remote console of a machine (docs/design-remote-console.md, README "The remote console", docs/api.md "Console").
// It is mounted only when --infra-console is on. Both routes are for the infra administrators, whoever infraAdminVia admits (the
// --infra-admins list, or with --infra-dir the admin role of auth.roles): a person's own session, never an API token, MCP or
// OAuth grant, MCPHub or an auditor. They go through the same gate as the secrets and the editors. An action needs a fresh
// sign-in, the one of every path that acts as root (auth.RequireFreshSignIn: auth.FreshSignInWindow, 12 hours, by single
// sign-on, a passkey with user verification, or a local account's password and second factor), and one action is one session
// with the machine.

// ConsoleClient is what the routes need of internal/infraconsole.Client; the tests give them a fake.
type ConsoleClient interface {
	// Hosts lists the machines that have an agent listening at the hub.
	Hosts(ctx context.Context) ([]string, error)
	// Open pairs a connection with the machine and goes through the opening (TLS, challenge to recipient, hello, ready).
	Open(ctx context.Context, host string, recipient age.Recipient, who, ref string) (ConsoleSession, error)
}

// ConsoleSession is one open session with a machine.
type ConsoleSession interface {
	HubSession() string
	Offers(action string) bool
	Run(ctx context.Context, action string, args json.RawMessage, onEvent func(infraconsole.Event)) (infraconsole.Done, error)
	Cancel(id int64) error
	End(reason string)
}

// NewConsoleClient makes the ConsoleClient of a client of the hub's socket.
func NewConsoleClient(c *infraconsole.Client) ConsoleClient { return consoleClient{c} }

type consoleClient struct{ c *infraconsole.Client }

func (c consoleClient) Hosts(ctx context.Context) ([]string, error) { return c.c.Hosts(ctx) }

func (c consoleClient) Open(ctx context.Context, host string, recipient age.Recipient, who, ref string) (ConsoleSession, error) {
	s, err := c.c.Open(ctx, host, recipient, who, ref)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// ConsoleOptions turns the console on.
type ConsoleOptions struct {
	Client ConsoleClient
	// HostsCache is how long the list of listening machines is kept (0 = 5 seconds, negative = not kept). It protects the hub,
	// which serves 8 connections at once.
	HostsCache time.Duration
	// WaitEvery is how often a quiet stream gets a wait event (0 = 15 seconds).
	WaitEvery time.Duration

	state *consoleState // set by api.New; Shutdown works on it
}

const (
	consoleMaxSessions = 8
	consoleWriteWindow = time.Minute
	consoleMaxBody     = 64 << 10
)

// consoleState is what the routes remember: which machines have a session going, and the last list of listening machines.
type consoleState struct {
	mu   sync.Mutex
	busy map[string]bool

	hmu   sync.Mutex
	hosts []string
	herr  error
	hat   time.Time

	// the runs in flight (consoleStream), listed for Shutdown
	rmu  sync.Mutex
	runs map[*consoleRun]struct{}
}

// consoleRun is what Shutdown can do to a run that is going on.
type consoleRun struct {
	leave   func()           // the browser is gone: a cancellable action is cancelled, the rest goes on
	abandon func(why string) // records the end of the run as lost, ends the session
	done    chan struct{}    // closed when the run's goroutine is over
}

// Shutdown is for the moment the server stops: call it after http.Server.Shutdown and before the audit log is closed. Actions
// that can be cancelled are cancelled; the others are waited for until ctx is done. A run that is still going then gets its
// console_finished line (outcome lost, reason rackbook_stopped) and its session is ended, so that every console_started has its
// console_finished. It returns once that is done.
func (c *ConsoleOptions) Shutdown(ctx context.Context) {
	if c == nil || c.state == nil {
		return
	}
	st := c.state
	st.rmu.Lock()
	rs := make([]*consoleRun, 0, len(st.runs))
	for r := range st.runs {
		r.leave()
		rs = append(rs, r)
	}
	st.rmu.Unlock()
	for _, r := range rs {
		select {
		case <-r.done:
		case <-ctx.Done():
		}
	}
	for _, r := range rs {
		select {
		case <-r.done:
		default:
			if ctx.Err() != nil {
				r.abandon("rackbook_stopped")
			}
		}
	}
}

func (s *server) infraConsoleRoutes(mux *routeMux) {
	mux.HandleFunc("GET /api/infra/hosts/{name}/console", s.infraConsoleState)
	mux.HandleFunc("POST /api/infra/hosts/{name}/console/run", s.infraConsoleRun)
}

// consoleOn: the console is configured and the server is not read-only.
func (s *server) consoleOn() bool {
	return s.o.Infra != nil && s.o.Infra.Console != nil && !s.o.ReadOnly
}

// consoleHostKnown answers 404 for a name that is not in the inventory.
func (s *server) consoleHostKnown(w http.ResponseWriter, host string) bool {
	hosts, err := s.o.Infra.Repo.Hosts()
	if err != nil {
		s.internal(w, err)
		return false
	}
	for _, h := range hosts {
		if h.Name == host {
			return true
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "no such host")
	return false
}

// consoleListening is the list of machines that have an agent waiting, kept for a few seconds across requests. The hub is asked
// with a context of its own, with its own time limit: one visitor who closes the page must not leave the others an error that
// was never the hub's.
func (s *server) consoleListening() ([]string, error) {
	c := s.o.Infra.Console
	ttl := c.HostsCache
	if ttl == 0 {
		ttl = 5 * time.Second
	}
	st := s.console
	st.hmu.Lock()
	defer st.hmu.Unlock()
	if ttl > 0 && !st.hat.IsZero() && time.Since(st.hat) < ttl {
		return st.hosts, st.herr
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	hosts, err := c.Client.Hosts(ctx)
	st.hosts, st.herr, st.hat = hosts, err, time.Now()
	return st.hosts, st.herr
}

func (s *server) infraConsoleState(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.infraAdminVia(w, r); !ok {
		return
	}
	if s.o.ReadOnly {
		writeError(w, http.StatusForbidden, "read_only", "the console is switched off here")
		return
	}
	host := r.PathValue("name")
	if !s.consoleHostKnown(w, host) {
		return
	}
	state := "hub_unavailable"
	if hosts, err := s.consoleListening(); err == nil {
		state = "not_listening"
		for _, h := range hosts {
			if h == host {
				state = "listening"
			}
		}
	}
	who := s.who(r)
	now := s.now()
	// the sign-in as the infra editors' state shows it (fresh, maxAgeSeconds, signedInAt, and how to renew it or why it cannot be)
	out := auth.FreshState(who, now)
	out["state"], out["actions"] = state, infraconsole.Catalog()
	if out["fresh"] == true && who != nil && !who.FreshAt.IsZero() {
		out["freshUntil"] = who.FreshAt.Add(auth.FreshSignInWindow).UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, out)
}

// consoleRefused records a request that did not start a session. ref is "" before the console_started line was written.
func (s *server) consoleRefused(who *auth.Identity, host, action, code, reason, ref string) {
	if s.o.Audit == nil {
		return
	}
	e := audit.Event{Event: "console_refused", Area: "infra", Host: host, Action: action, Code: code, Reason: reason}
	e.By(who)
	if ref != "" {
		e.Detail = append(e.Detail, "ref:"+ref)
	}
	s.o.Audit.Record(e)
}

// consoleAcquire takes the machine's place for one session: one at a time per machine, and at most consoleMaxSessions in all.
// The returned function lets it go.
func (s *server) consoleAcquire(host string) (release func(), code string) {
	st := s.console
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.busy[host] {
		return nil, "busy"
	}
	if len(st.busy) >= consoleMaxSessions {
		return nil, "too_many"
	}
	if st.busy == nil {
		st.busy = map[string]bool{}
	}
	st.busy[host] = true
	var once sync.Once
	return func() {
		once.Do(func() {
			st.mu.Lock()
			delete(st.busy, host)
			st.mu.Unlock()
		})
	}, ""
}

type consoleRunBody struct {
	Action  string          `json:"action"`
	Args    json.RawMessage `json:"args"`
	Confirm bool            `json:"confirm"`
}

func (s *server) infraConsoleRun(w http.ResponseWriter, r *http.Request) {
	host := r.PathValue("name")
	via, ok := s.infraAdminVia(w, r)
	if !ok { // not audited, like the other infra routes: anyone signed in could fill the audit log with it
		return
	}
	who := stampInfra(s.who(r), via)
	if s.o.ReadOnly {
		writeError(w, http.StatusForbidden, "read_only", "the console is switched off here")
		return
	}
	if auth.RequireFreshSignIn(w, r, s.now()) {
		s.consoleRefused(who, host, "", "fresh_signin_required", "", "")
		return
	}
	if !s.consoleHostKnown(w, host) {
		return
	}

	var body consoleRunBody
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, consoleMaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return
	}
	if _, err := dec.Token(); err != io.EOF { // nothing may follow the object
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body: unexpected data after the object")
		return
	}
	act, known := infraconsole.Lookup(body.Action)
	if !known {
		writeError(w, http.StatusBadRequest, "bad_request", "no such action", "action", body.Action)
		return
	}
	args, err := infraconsole.ValidateArgs(body.Action, body.Args)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error(), "action", body.Action)
		return
	}
	if act.Confirm && !body.Confirm {
		writeError(w, http.StatusBadRequest, "confirm_required", body.Action+" needs the administrator's confirmation (confirm: true)", "action", body.Action)
		return
	}
	if !infraconsole.ValidWho(who.ID) {
		writeError(w, http.StatusBadRequest, "bad_request", "this sign-in name cannot be sent to a machine")
		return
	}

	release, code := s.consoleAcquire(host)
	if release == nil {
		if code == "busy" {
			s.consoleRefused(who, host, body.Action, "busy", "", "")
			writeError(w, http.StatusConflict, "busy", "another console session is open on this machine", "scope", "host")
			return
		}
		s.consoleRefused(who, host, body.Action, "too_many", "", "")
		writeError(w, http.StatusServiceUnavailable, "too_many", "too many console sessions are open")
		return
	}
	streaming := false
	defer func() {
		if !streaming {
			release()
		}
	}()

	key, head, err := s.o.Infra.Repo.ConsoleRecipient(r.Context(), host)
	if err != nil {
		reason := ""
		switch {
		case errors.Is(err, ansiblerepo.ErrNoAgeKey):
			reason = "missing"
		case errors.Is(err, ansiblerepo.ErrAgeKeyNotInRule):
			reason = "not_in_sops_rule"
		case errors.Is(err, ansiblerepo.ErrAgeKeyOfOtherHost):
			reason = "not_this_host"
		}
		if reason == "" {
			s.internal(w, err)
			return
		}
		s.consoleRefused(who, host, body.Action, "host_key", reason, "")
		writeError(w, http.StatusUnprocessableEntity, "host_key", err.Error(), "reason", reason)
		return
	}
	rcpt, err := age.ParseX25519Recipient(key)
	if err != nil {
		s.consoleRefused(who, host, body.Action, "host_key", "missing", "")
		writeError(w, http.StatusUnprocessableEntity, "host_key", "the host's age_public_key is not an age key", "reason", "missing")
		return
	}

	// The line is written, and made durable, before anything is dialled: no line, no session.
	started := audit.Event{Event: "console_started", Area: "infra", Host: host, Action: body.Action, Detail: []string{"args:" + string(args)}}
	if head != "" {
		started.Detail = append(started.Detail, "commit:"+head[:min(len(head), 12)])
	}
	started.By(who)
	seq, err := s.o.Audit.RecordSync(started)
	if err != nil {
		s.log.Error("console: the audit line could not be written", "err", err)
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "The console cannot be used: the server cannot write its audit log. An administrator must check the server")
		return
	}
	ref := "rb-" + strconv.FormatInt(seq, 10)

	sess, err := s.o.Infra.Console.Client.Open(r.Context(), host, rcpt, who.ID, ref)
	if err == nil && !sess.Offers(body.Action) {
		sess.End("done")
		err = &infraconsole.SessionError{Reason: "action_not_offered"}
	}
	if err == nil && r.Context().Err() != nil {
		sess.End("done")
		err = r.Context().Err()
	}
	if err != nil {
		s.consoleOpenFailed(w, who, host, body.Action, ref, err)
		return
	}

	streaming = true
	s.consoleStream(w, r, sess, who, host, body.Action, args, act, ref, release)
}

// consoleOpenFailed answers an Open that did not give a session, and records it.
func (s *server) consoleOpenFailed(w http.ResponseWriter, who *auth.Identity, host, action, ref string, err error) {
	var se *infraconsole.SocketError
	var de *infraconsole.DialError
	switch {
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		s.consoleRefused(who, host, action, "cancelled", "", ref) // the browser went away; nobody reads an answer
		return
	case errors.As(err, &se) && (se.Code == "not_listening" || se.Code == "unknown_host"):
		s.consoleRefused(who, host, action, "not_listening", se.Code, ref)
		writeError(w, http.StatusConflict, "not_listening", "this machine is not listening for the console", "hub", se.Code)
	case errors.As(err, &se) && se.Code == "busy":
		s.consoleRefused(who, host, action, "busy", "", ref)
		writeError(w, http.StatusConflict, "busy", "another console session is open on this machine", "scope", "host")
	case errors.As(err, &se):
		s.consoleRefused(who, host, action, "hub_unavailable", se.Code, ref)
		writeError(w, http.StatusServiceUnavailable, "hub_unavailable", "the console hub refused the request", "detail", se.Code)
	case errors.As(err, &de):
		s.consoleRefused(who, host, action, "hub_unavailable", de.Detail, ref)
		writeError(w, http.StatusServiceUnavailable, "hub_unavailable", "the console hub cannot be reached", "detail", de.Detail)
	case errors.Is(err, infraconsole.ErrInvalid):
		s.consoleRefused(who, host, action, "bad_request", "", ref)
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	default:
		if reason, ok := infraconsole.AgentReason(err); ok {
			s.consoleRefused(who, host, action, "agent_refused:"+reason, reason, ref)
			writeError(w, http.StatusBadGateway, "agent_refused", "the machine did not accept the console session", "reason", reason)
			return
		}
		if errors.Is(err, infraconsole.ErrLost) || errors.Is(err, infraconsole.ErrTimeout) { // the connection went or timed out in the middle of the opening
			s.consoleRefused(who, host, action, "agent_refused:connection", "connection", ref)
			writeError(w, http.StatusBadGateway, "agent_refused", "the machine did not accept the console session", "reason", "connection")
			return
		}
		// what is left is Rackbook's own: the certificate, the encryption, the randomness, or something nobody foresaw
		s.consoleRefused(who, host, action, "internal", "", ref)
		s.internal(w, err)
	}
}

// The events of the stream (docs/api.md "Console").
type consoleDoneError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Reason  string `json:"reason,omitempty"`
}

type consoleDone struct {
	Type      string            `json:"type"`
	OK        bool              `json:"ok"`
	Exit      int               `json:"exit"`
	TookMs    int64             `json:"tookMs"`
	Truncated bool              `json:"truncated"`
	Result    json.RawMessage   `json:"result,omitempty"`
	Error     *consoleDoneError `json:"error,omitempty"`
}

// refusalReason names why the machine refused an action, from the texts of docs/fleet/console.md.
func refusalReason(msg string) string {
	switch {
	case strings.Contains(msg, "a configuration run is in progress"):
		return "config_run"
	case strings.Contains(msg, "the infra lock was let go"):
		return "cooldown"
	case strings.Contains(msg, "another console action is still running"):
		return "console_busy"
	case strings.Contains(msg, "the session is ending"):
		return "ending"
	}
	return "other"
}

// consoleOutputQueue is how many output events wait for a browser that is slower than the machine, and consoleOutputBytes how
// many bytes of them: whichever is reached first, the rest is dropped.
const (
	consoleOutputQueue = 256
	consoleOutputBytes = 4 << 20
)

// consoleQueued is an output event in the queue and its size.
type consoleQueued struct {
	ev any
	n  int
}

// consoleSafely runs f so that a panic in it is logged and goes no further: what must always follow (the release of the machine,
// the end of the session) is not skipped, and the process does not stop for it.
func (s *server) consoleSafely(what, host, action, ref string, f func()) {
	defer func() {
		if v := recover(); v != nil {
			s.log.Error("console: "+what+" failed", "host", host, "action", action, "ref", ref, "panic", v, "stack", string(debug.Stack()))
		}
	}()
	f()
}

// consoleStream runs the action and sends what happens to the browser as server-sent events. The run does not belong to the
// request: when the browser goes away a cancellable action is cancelled and the rest, to the machine's answer, the audit line
// and the end of the session, goes on without it. Nothing the session does ever waits for the browser: output that the browser
// is too slow to take is dropped (the closing event then says truncated), and the closing event is kept apart from the output,
// so that it is always delivered to a browser that is still there. The run is counted in consoleState so that Shutdown can wait
// for it.
func (s *server) consoleStream(w http.ResponseWriter, r *http.Request, sess ConsoleSession, who *auth.Identity, host, action string, args json.RawMessage, act infraconsole.Action, ref string, release func()) {
	launched := false
	var finishOnce, endOnce sync.Once
	base := audit.Event{Event: "console_finished", Area: "infra", Host: host, Action: action}
	base.By(who)
	base.Detail = []string{"ref:" + ref}
	// finish writes the one console_finished line of the session; the first caller wins (the run, or Shutdown giving it up).
	finish := func(e audit.Event) {
		finishOnce.Do(func() {
			s.consoleSafely("the audit line of the end", host, action, ref, func() {
				if s.o.Audit != nil {
					s.o.Audit.Record(e)
				}
			})
		})
	}
	endSession := func() {
		endOnce.Do(func() { s.consoleSafely("ending the session", host, action, ref, func() { sess.End("done") }) })
	}
	defer func() {
		if !launched { // something failed between taking the machine and starting the run: nothing else will let them go
			e := base
			e.Outcome = "internal"
			finish(e)
			endSession()
			release()
		}
	}()
	hub := sess.HubSession()

	events := make(chan consoleQueued, consoleOutputQueue) // output only; closed when the session is over
	var queuedBytes atomic.Int64
	var final any // the closing event: set before events is closed, read after
	stopped := make(chan struct{})
	var stopOnce sync.Once
	gone := func() { stopOnce.Do(func() { close(stopped) }) }
	var running atomic.Bool // the machine has answered the run: a cancel now has something to cancel
	var cancelOnce sync.Once
	cancel := func() {
		if act.Cancellable {
			cancelOnce.Do(func() { go func() { _ = sess.Cancel(1) }() })
		}
	}
	leave := func() {
		gone()
		if running.Load() {
			cancel()
		}
	}
	st := s.console
	me := &consoleRun{leave: leave, done: make(chan struct{})}
	me.abandon = func(why string) {
		e := base
		e.Detail = []string{"ref:" + ref, "session:" + hub}
		e.Outcome, e.Code, e.Reason = "lost", "shutdown", why
		finish(e)
		endSession()
	}

	run := func() {
		fin := base
		fin.Detail = []string{"ref:" + ref, "session:" + hub}
		defer close(me.done)
		defer func() {
			st.rmu.Lock()
			delete(st.runs, me)
			st.rmu.Unlock()
		}()
		defer close(events)
		defer release() // the machine is free for the next click before the browser sees the stream end
		defer func() {
			if v := recover(); v != nil {
				s.log.Error("console: the session failed", "host", host, "action", action, "ref", ref, "panic", v, "stack", string(debug.Stack()))
				fin.Outcome, fin.Code = "internal", ""
				final = consoleDone{Type: "done", Error: &consoleDoneError{Code: "internal", Message: "internal error"}}
			}
			finish(fin)
			endSession()
		}()

		select {
		case <-stopped: // the browser left before the run was sent: nobody wants the answer, so nothing is sent, whatever the action
			fin.Outcome = "cancelled"
			return
		default:
		}
		dropped := false
		done, err := sess.Run(context.Background(), action, args, func(ev infraconsole.Event) {
			running.Store(true)
			select {
			case <-stopped:
				cancel() // the browser left while the run was on its way
			default:
			}
			if ev.Type == "output" {
				n := int64(len(ev.Data))
				if queuedBytes.Add(n) > consoleOutputBytes {
					queuedBytes.Add(-n)
					dropped = true
					return
				}
				select {
				case events <- consoleQueued{map[string]any{"type": "output", "data": ev.Data}, int(n)}:
				default:
					queuedBytes.Add(-n)
					dropped = true
				}
			}
		})
		var ended *infraconsole.EndedError
		switch {
		case err == nil:
			ev := consoleDone{Type: "done", OK: done.OK, Exit: done.Exit, TookMs: done.TookMs, Truncated: done.Truncated || dropped, Result: done.Result}
			fin.Outcome = "ok"
			if !done.OK || done.Error != nil {
				code, msg := "failed", ""
				if done.Error != nil {
					code, msg = done.Error.Code, done.Error.Message
				}
				ev.Error = &consoleDoneError{Code: code, Message: msg}
				if code == "refused" {
					ev.Error.Reason = refusalReason(msg)
					fin.Code = ev.Error.Reason
				}
				fin.Outcome = code
			}
			fin.Detail = append(fin.Detail, "exit:"+strconv.Itoa(done.Exit))
			final = ev
		case errors.As(err, &ended):
			fin.Outcome, fin.Code = "ended", ended.Reason
			m := map[string]any{"type": "ended", "reason": ended.Reason}
			if dropped {
				m["truncated"] = true
			}
			final = m
		default:
			fin.Outcome = "lost"
			if errors.Is(err, infraconsole.ErrTimeout) {
				fin.Code = "timeout"
			}
			m := map[string]any{"type": "lost"}
			if dropped {
				m["truncated"] = true
			}
			final = m
		}
	}

	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{}) // the server's read timeout must not cut a long action short
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	write := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_ = rc.SetWriteDeadline(time.Now().Add(consoleWriteWindow))
		if _, err := fmt.Fprintf(w, "data: %s\n\n", b); err != nil {
			return err
		}
		return rc.Flush()
	}
	// The run starts once the browser has been told it began, so that a browser that is already gone is known by then.
	started := write(map[string]any{"type": "started", "ref": ref, "session": hub})
	if started != nil || r.Context().Err() != nil {
		gone()
	}
	st.rmu.Lock()
	if st.runs == nil {
		st.runs = map[*consoleRun]struct{}{}
	}
	st.runs[me] = struct{}{}
	st.rmu.Unlock()
	launched = true
	go run()
	if started != nil {
		return
	}
	every := s.o.Infra.Console.WaitEvery
	if every <= 0 {
		every = 15 * time.Second
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	send := func(ev any) bool {
		if err := write(ev); err != nil {
			leave()
			return false
		}
		tick.Reset(every)
		return true
	}
	// next handles what the channel gave; false ends the loop.
	next := func(q consoleQueued, open bool) bool {
		if !open {
			if final != nil {
				send(final)
			}
			return false
		}
		queuedBytes.Add(-int64(q.n))
		return send(q.ev)
	}
	for {
		select {
		case ev, open := <-events:
			if !next(ev, open) {
				return
			}
		case <-tick.C:
			// an event that is already waiting goes first: a wait never follows the end of the action
			select {
			case ev, open := <-events:
				if !next(ev, open) {
					return
				}
			default:
				if !send(map[string]any{"type": "wait"}) {
					return
				}
			}
		case <-r.Context().Done():
			leave()
			return
		}
	}
}
