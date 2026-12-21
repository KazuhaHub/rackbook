//go:build linux

package console

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

// Audit event names of the journal lines (message "console").
const (
	evStart   = "start"
	evAction  = "action"
	evResult  = "result"
	evEnd     = "end"
	evRefused = "refused"
)

// auditor writes the console's audit lines to the journal: message "console", and the keys event, session, who, ref and
// hub on every line. The logger is the agent's audit logger, whose level is fixed at info so that a quiet log level
// cannot drop them.
type auditor struct {
	log *slog.Logger
	hub string
}

func (a *auditor) line(event, session, who, ref string, kv ...any) {
	if a == nil || a.log == nil {
		return
	}
	args := append([]any{"event", event, "session", session, "who", who, "ref", ref, "hub", a.hub}, kv...)
	a.log.Info("console", args...)
}

// witness tells every hub of the token about the start and the end of a session, and about a session that was refused.
// Each send runs on its own, so that a slow hub holds nothing up.
type witness struct {
	hubs []*hubClient
	g    *guard
	host string
	// stop ends the wait before a retry (the agent is stopping); base carries the sends themselves, which still go out.
	stop    context.Context
	base    context.Context
	timeout time.Duration
	retry   time.Duration

	// inflight holds a channel for every send that has not finished, closed when it does: a send that waits (a reboot)
	// waits for those too, so that a start event still on its way reaches the hubs before the host goes down, if it gets
	// there within the wait. While such a send waits, hurry is closed: a send waiting to try again does so at once instead
	// of after retry. hurrying counts the sends that wait; when the last one is done, hurry is a new open channel.
	mu       sync.Mutex
	inflight map[chan struct{}]struct{}
	hurry    chan struct{}
	hurrying int
}

// send reports ev to every hub. With wait above zero it also waits that long for the sends to finish, its own and any
// still on their way from before, whose retries it hurries (a reboot).
func (w *witness) send(ev wireEvent, wait time.Duration) {
	if ev.Time == "" {
		ev.Time = time.Now().UTC().Format(time.RFC3339)
	}
	for _, h := range w.hubs {
		finished := w.track()
		goSafe(w.g, func() {
			defer w.untrack(finished)
			w.one(h, ev)
		})
	}
	if wait <= 0 {
		return
	}
	w.startHurry()
	defer w.endHurry()
	pending := w.pending()
	done := make(chan struct{})
	goSafe(w.g, func() {
		for _, ch := range pending {
			<-ch
		}
		close(done)
	})
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	}
}

func (w *witness) track() chan struct{} {
	ch := make(chan struct{})
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.inflight == nil {
		w.inflight = map[chan struct{}]struct{}{}
	}
	w.inflight[ch] = struct{}{}
	return ch
}

func (w *witness) untrack(ch chan struct{}) {
	w.mu.Lock()
	delete(w.inflight, ch)
	w.mu.Unlock()
	close(ch)
}

// startHurry and endHurry bracket a waiting send: while it waits, a retry that is waiting goes at once.
func (w *witness) startHurry() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hurrying++
	if w.hurrying == 1 {
		if w.hurry == nil {
			w.hurry = make(chan struct{})
		}
		close(w.hurry)
	}
}

func (w *witness) endHurry() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.hurrying--
	if w.hurrying == 0 {
		w.hurry = make(chan struct{})
	}
}

// hurried is what a retry waits on beside its timer: a channel that is closed while a send waits.
func (w *witness) hurried() <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.hurry == nil {
		w.hurry = make(chan struct{})
	}
	return w.hurry
}

func (w *witness) pending() []chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]chan struct{}, 0, len(w.inflight))
	for ch := range w.inflight {
		out = append(out, ch)
	}
	return out
}

// one sends ev to one hub: a challenge and the event, with one retry. A hub without the endpoint is not an error.
func (w *witness) one(h *hubClient, ev wireEvent) {
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-w.stop.Done():
				slog.Warn("console event not sent: the agent is stopping", "hub", h.url, "kind", ev.Kind, "err", err)
				return
			case <-time.After(w.retry):
			case <-w.hurried():
			}
		}
		ctx, cancel := context.WithTimeout(w.base, w.timeout)
		err = h.event(ctx, ev)
		cancel()
		if err == nil {
			return
		}
		if errors.Is(err, errNoConsole) {
			slog.Debug("the hub has no console event endpoint", "hub", h.url)
			return
		}
	}
	slog.Warn("console event not sent", "hub", h.url, "kind", ev.Kind, "err", err)
}
