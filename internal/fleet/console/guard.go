//go:build linux

package console

import (
	"context"
	"log/slog"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// guard tracks the goroutines of one unit of work (a pass of the run loop, or the witness senders) and turns a panic in
// any of them into a logged fault: the work is cancelled and the caller backs off. No goroutine of the console is
// started any other way (a test checks it): a fault in the console must never take the agent's apply cycle down.
type guard struct {
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	faulted atomic.Bool
}

func newGuard(parent context.Context) *guard {
	ctx, cancel := context.WithCancel(parent)
	return &guard{ctx: ctx, cancel: cancel}
}

// wait waits for every goroutine of the guard, at most d. It reports whether they all ended.
func (g *guard) wait(d time.Duration) bool {
	done := make(chan struct{})
	goSafe(nil, func() {
		g.wg.Wait()
		close(done)
	})
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

// goSafe runs fn in a goroutine of g (g may be nil: then only the recovery applies). A panic is logged at ERROR, which
// cancels g's context, and is remembered in g.faulted.
func goSafe(g *guard, fn func()) {
	if g != nil {
		g.wg.Add(1)
	}
	go func() {
		defer func() {
			if v := recover(); v != nil {
				slog.Error("console stopped by a fault", "panic", v, "stack", string(debug.Stack()))
				if g != nil {
					g.faulted.Store(true)
					g.cancel()
				}
			}
			if g != nil {
				g.wg.Done()
			}
		}()
		fn()
	}()
}
