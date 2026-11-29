package localauth

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kazuhahub/rackbook/internal/audit"
)

// Aggregated events (docs/design-local-accounts.md, 10). A refusal writes no line of its own and does no I/O: it is counted here, in
// memory, and the tick writes one summary per network and interval, with a histogram of the reasons, in the same append as everything else
// the interval has to say. The summary is keyed by the network and the interval only: it does not name the accounts that were refused, or
// say how many there were (a line per account would be written only for the accounts that exist, which would tell them apart; owner's
// decision of 2026-11-28). The audit log is kept forever, and an attacker's refusals must not fill it: beyond 100 networks in one interval
// the rest fold into one summary without addr.
const maxAggBuckets = 100

type bucketAgg struct {
	addr     string
	count    int
	reasons  map[string]int
	from, to time.Time
}

type aggregator struct {
	mu     sync.Mutex
	event  string
	by     map[string]*bucketAgg
	folded *bucketAgg
}

func newAggregator(event string) *aggregator {
	return &aggregator{event: event, by: map[string]*bucketAgg{}}
}

// Note counts a refusal of the network. It is memory only, a few instructions under a mutex nothing holds across an I/O.
func (a *aggregator) Note(now time.Time, bucket, addr, reason string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	b := a.by[bucket]
	if b == nil {
		if len(a.by) >= maxAggBuckets {
			if a.folded == nil {
				a.folded = &bucketAgg{reasons: map[string]int{}}
			}
			b = a.folded
		} else {
			b = &bucketAgg{addr: addr, reasons: map[string]int{}}
			a.by[bucket] = b
		}
	}
	b.count++
	b.reasons[reason]++
	if b.from.IsZero() || now.Before(b.from) {
		b.from = now
	}
	if now.After(b.to) {
		b.to = now
	}
}

// Drain takes the summaries of the interval that has just ended and starts the next one: one event per network, in a fixed order.
func (a *aggregator) Drain() []audit.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []audit.Event
	keys := make([]string, 0, len(a.by))
	for k := range a.by {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, a.summary(a.by[k], a.by[k].addr))
	}
	if a.folded != nil {
		out = append(out, a.summary(a.folded, ""))
	}
	a.by, a.folded = map[string]*bucketAgg{}, nil
	return out
}

func (a *aggregator) summary(b *bucketAgg, addr string) audit.Event {
	var rs []string
	for r, n := range b.reasons {
		rs = append(rs, r+"="+strconv.Itoa(n))
	}
	slices.Sort(rs)
	return audit.Event{
		Event: a.event, Method: "local", Addr: addr, Code: "summary",
		Detail: []string{
			fmt.Sprintf("count:%d", b.count), "reasons:" + strings.Join(rs, ","),
			"from:" + b.from.UTC().Format(time.RFC3339), "to:" + b.to.UTC().Format(time.RFC3339),
		},
	}
}
