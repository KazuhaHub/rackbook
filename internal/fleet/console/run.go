//go:build linux

package console

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/kazuhahub/rackbook/internal/fleet/agent"
)

// Options are what the console needs from the agent. Nothing is shared with the apply cycle except the read-only
// identity, the path of the infra lock and the log handler.
type Options struct {
	// Host is this host's name (INFRA_AGENT_HOST); Hubs and Pins are the hubs of the join token and their pins.
	Host string
	Hubs []string
	Pins []string
	ID   *agent.Identity
	// InfraLock is the infra lock file (agent.DefaultInfraLock), the one the configuration cycle takes.
	InfraLock string
	// SettingsPath and OffPath are console.json and console.off (the defaults when empty).
	SettingsPath, OffPath string
	// Paths are the programs of the actions (DefaultPaths when empty).
	Paths Paths
	// Audit receives the audit lines. Its level must be info, whatever the agent's log level is.
	Audit *slog.Logger

	// tune replaces timings and limits in tests.
	tune *tuning
}

// timing is every wait of the console.
type timing struct {
	offWait time.Duration // between two reads of the settings while the console is off
	gap     time.Duration // between a 204 (or a session) and the next attach
	errMin  time.Duration // backoff after a failed challenge or attach
	errMax  time.Duration
	failMin time.Duration // backoff after a session that failed before it was ready
	failMax time.Duration
	// A hub that answered 404 (no console endpoints) is left alone noConsoleMin, then twice as long each time, up to
	// noConsoleMax. Short at first: a hub that is given its console in the same change as this machine's console.json has
	// no endpoints for the moment in between, and an hour of "not listening" would follow. An older hub costs a request an hour.
	noConsoleMin time.Duration
	noConsoleMax time.Duration
	faultWait    time.Duration // after a panic
	handshake    time.Duration
	authWait     time.Duration
	settings     time.Duration // how often a session reads the settings again
	witness      time.Duration // one challenge and one event
	witnessRetry time.Duration
	watchdog     time.Duration // an attach without response headers
	write        time.Duration // one write to the peer; the connection is closed when it takes longer
	lockCool     time.Duration // the console does not take the infra lock again this soon after it let go (zero: no pause)
	rebootHold   time.Duration // a reboot keeps the infra lock this long if the host does not go down
	// A 204 that comes sooner than shortHold (zero: no check) after the attach is not a normal hold; the next attach
	// waits shortMin, then twice as long, up to shortMax.
	shortHold, shortMin, shortMax time.Duration
}

// writeWait is how long one write to the peer may take.
func (t timing) writeWait() time.Duration {
	if t.write > 0 {
		return t.write
	}
	return 30 * time.Second
}

func defaultTiming() timing {
	return timing{
		offWait: 60 * time.Second, gap: time.Second,
		errMin: 15 * time.Second, errMax: 5 * time.Minute,
		failMin: 30 * time.Second, failMax: 10 * time.Minute,
		noConsoleMin: time.Minute, noConsoleMax: time.Hour, faultWait: time.Minute,
		handshake: 20 * time.Second, authWait: 20 * time.Second, settings: 10 * time.Second,
		witness: 30 * time.Second, witnessRetry: 30 * time.Second, watchdog: holdWatchdog,
		write: 30 * time.Second, lockCool: DefaultLockCool, rebootHold: DefaultRebootHold,
		shortHold: 30 * time.Second, shortMin: 15 * time.Second, shortMax: 5 * time.Minute,
	}
}

// tuning is for tests.
type tuning struct {
	timing    timing
	killGrace time.Duration
	timeouts  map[string]time.Duration
	hook      func(name string)
	now       func() time.Time
}

type console struct {
	o       Options
	tm      timing
	hubs    map[string]*hubClient
	list    []*hubClient
	top     *guard
	wit     *witness
	tune    *tuning
	lastOff string

	errBackoff, failBackoff, shortBackoff, noConsoleBackoff time.Duration
	// rebooting is true while the host is going down; rebootEnd is closed when the hold of the reboot is over.
	rebooting bool
	rebootEnd <-chan struct{}

	root  context.Context
	locks *lockState
}

func newConsole(ctx context.Context, o Options) *console {
	if o.SettingsPath == "" {
		o.SettingsPath = DefaultSettingsPath
	}
	if o.OffPath == "" {
		o.OffPath = DefaultOffPath
	}
	if o.Paths == (Paths{}) {
		o.Paths = DefaultPaths()
	}
	c := &console{o: o, tm: defaultTiming(), hubs: map[string]*hubClient{}, tune: o.tune, root: ctx, locks: &lockState{}}
	if o.tune != nil {
		c.tm = o.tune.timing
	}
	for _, u := range o.Hubs {
		h, err := newHubClient(u, o.Pins, o.Host, o.ID)
		if err != nil {
			slog.Warn("console: cannot make a client for a hub", "hub", u, "err", err)
			continue
		}
		h.watchdog = c.tm.watchdog
		c.hubs[u] = h
		c.list = append(c.list, h)
	}
	c.top = newGuard(context.WithoutCancel(ctx))
	c.wit = &witness{hubs: c.list, g: c.top, host: o.Host, stop: ctx, base: context.WithoutCancel(ctx),
		timeout: c.tm.witness, retry: c.tm.witnessRetry}
	c.errBackoff, c.failBackoff, c.shortBackoff, c.noConsoleBackoff = c.tm.errMin, c.tm.failMin, c.tm.shortMin, c.tm.noConsoleMin
	return c
}

// Start runs the console in the background until ctx ends, and returns a channel that is closed when it has stopped.
// It never returns an error and never stops the agent: whatever goes wrong stays inside the console.
func Start(ctx context.Context, o Options) <-chan struct{} {
	done := make(chan struct{})
	goSafe(nil, func() {
		defer close(done)
		Run(ctx, o)
	})
	return done
}

// Run is the console's loop. It returns when ctx ends.
func Run(ctx context.Context, o Options) {
	c := newConsole(ctx, o)
	for ctx.Err() == nil {
		if c.rebooting {
			select {
			case <-ctx.Done():
				continue
			case <-c.rebootEnd:
				c.rebooting = false
			}
		}
		g := newGuard(ctx)
		passDone := make(chan struct{})
		goSafe(g, func() {
			defer close(passDone)
			c.pass(g.ctx, g)
		})
		<-passDone
		g.cancel()
		if !g.wait(15 * time.Second) {
			slog.Warn("console: goroutines of a session are still running")
		}
		if g.faulted.Load() {
			c.sleep(ctx, c.tm.faultWait)
		}
	}
	c.top.wait(8 * time.Second)
}

// sleep waits d, or until ctx ends.
func (c *console) sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// logOff records why the console is off: a host without console.json only at debug level (its journal stays as it
// is); any other reason at WARN, once per change of reason.
func (c *console) logOff(reason string, err error) {
	if reason == c.lastOff {
		return
	}
	c.lastOff = reason
	if errors.Is(err, ErrMissing) {
		slog.Debug("console is off", "reason", reason)
		return
	}
	slog.Warn("console is off", "reason", reason)
}

// pass is one turn of the loop: read the settings, then wait for a pairing at the hub, then run the session.
func (c *console) pass(ctx context.Context, g *guard) {
	set, reason, err := Load(c.o.SettingsPath, c.o.OffPath, c.o.Host, c.o.Hubs)
	if err != nil {
		c.logOff(reason, err)
		c.sleep(ctx, c.tm.offWait)
		return
	}
	c.lastOff = ""
	hub := c.hubs[set.Hub]
	if hub == nil {
		c.logOff("the hub of console.json cannot be used", nil)
		c.sleep(ctx, c.tm.offWait)
		return
	}
	if hub.suspended(time.Now()) {
		c.sleep(ctx, c.tm.offWait)
		return
	}
	nonce, err := hub.challenge(ctx)
	if err == nil {
		var res *attachResult
		began := time.Now()
		res, err = hub.attach(ctx, nonce)
		if err == nil {
			c.errBackoff, c.noConsoleBackoff = c.tm.errMin, c.tm.noConsoleMin
			if !res.Paired {
				if held := time.Since(began); c.tm.shortHold > 0 && held < c.tm.shortHold {
					// A hub that answers 204 long before its hold is over would get two handshakes a second out of us.
					slog.Warn("console: the hub ended the wait early, waiting before the next attach", "hub", hub.url, "after", held.Round(time.Millisecond).String())
					c.sleep(ctx, agent.Jitter(c.shortBackoff))
					c.shortBackoff = min(c.shortBackoff*2, c.tm.shortMax)
					return
				}
				c.shortBackoff = c.tm.shortMin
				c.sleep(ctx, c.tm.gap)
				return
			}
			c.shortBackoff = c.tm.shortMin
			c.runSession(ctx, g, hub, set, res)
			return
		}
	}
	switch {
	case ctx.Err() != nil:
	case errors.Is(err, errNoConsole):
		slog.Info("hub has no console endpoints, not asking it again for a while", "hub", hub.url, "for", c.noConsoleBackoff.String())
		hub.suspend(time.Now().Add(c.noConsoleBackoff))
		c.noConsoleBackoff = min(c.noConsoleBackoff*2, c.tm.noConsoleMax)
	default:
		slog.Warn("console attach failed", "hub", hub.url, "err", err)
		c.sleep(ctx, agent.Jitter(c.errBackoff))
		c.errBackoff = min(c.errBackoff*2, c.tm.errMax)
	}
}

// runSession runs the session on a paired stream and backs off after one that failed before it was ready.
func (c *console) runSession(ctx context.Context, g *guard, hub *hubClient, set Settings, res *attachResult) {
	// The settings may have changed while the hub held the request: the session starts only on what is there now.
	if now, _, err := Load(c.o.SettingsPath, c.o.OffPath, c.o.Host, c.o.Hubs); err != nil || !now.Same(set) {
		res.Conn.Close()
		slog.Info("console settings changed while waiting for a session; not starting it")
		c.sleep(ctx, c.tm.gap)
		return
	}
	r := &runner{paths: c.o.Paths, infraLock: c.o.InfraLock, now: time.Now, g: g, locks: c.locks,
		cool: c.tm.lockCool, rebootHold: c.tm.rebootHold}
	now := time.Now
	if c.tune != nil {
		r.killGrace, r.timeouts, r.hook = c.tune.killGrace, c.tune.timeouts, c.tune.hook
		if c.tune.now != nil {
			now = c.tune.now
		}
	}
	r.now = now
	s := &session{host: c.o.Host, hubURL: hub.url, hubSession: res.Session, id: c.o.ID, set: set,
		settingsPath: c.o.SettingsPath, offPath: c.o.OffPath, hubs: c.o.Hubs, runner: r,
		audit: &auditor{log: c.o.Audit, hub: hub.url}, wit: c.wit, tm: c.tm, now: now, g: g, root: c.root}
	out := s.run(ctx, res.Conn)
	switch {
	case out.Reboot:
		c.rebooting, c.rebootEnd = true, out.RebootEnd
	case ctx.Err() != nil:
	case out.Refused:
		slog.Warn("console session refused", "hub", hub.url, "reason", out.Reason)
		c.sleep(ctx, agent.Jitter(c.failBackoff))
		c.failBackoff = min(c.failBackoff*2, c.tm.failMax)
	default:
		c.failBackoff = c.tm.failMin
		c.sleep(ctx, c.tm.gap)
	}
}
