//go:build !race

package localauth

import (
	"math"
	"testing"
)

// The strict statistical check of the sleepers' timing (docs/design-local-accounts.md, 8.6). It runs without the race detector, which slows
// every population unevenly and makes a statistical claim meaningless: CI runs it in its own step (make test-timing), and the
// race-detector build has a light version (timing_light_test.go) that checks only that the sleepers draw from the ring.
//
// n = 1500 per population. The LOCATION: the medians of the sleepers and of the real checks, not shifted, differ by at most 3% or 0.5 ms,
// whichever is larger. The SHAPE: the sleepers' distribution against the real checks', with the location taken out, differs no more than
// the real checks differ from each other, plus 0.05. One run, no retry.
func TestPastTheBudgetTimingFollowsARealCheck(t *testing.T) {
	r := measureTiming(t, 1500)
	pooled := r.pooled()
	mr, mg := median(pooled), median(r.ghost)
	bound := math.Max(0.03*mr, 0.5e6)
	t.Logf("medians: real checks %.3fms (%.3f and %.3f), sleepers %.3fms, difference %+.3fms (%+.1f%%), bound %.3fms", mr/1e6, median(r.realA)/1e6, median(r.realB)/1e6, mg/1e6, (mg-mr)/1e6, (mg-mr)/mr*100, bound/1e6)
	if math.Abs(mr-mg) > bound {
		t.Fatalf("the sleepers' median is %.3fms from a real check's %.3fms: more than %.3fms", math.Abs(mr-mg)/1e6, mr/1e6, bound/1e6)
	}
	shift := func(x []float64, by float64) []float64 {
		out := make([]float64, len(x))
		for i, v := range x {
			out[i] = v - by
		}
		return out
	}
	dRealReal := ks(shift(r.realA, median(r.realA)), shift(r.realB, median(r.realB)))
	dGhostReal := ks(shift(r.ghost, mg), shift(pooled, mr))
	t.Logf("shape: real vs real D = %.3f, sleepers vs real D = %.3f", dRealReal, dGhostReal)
	if dGhostReal > dRealReal+0.05 {
		t.Fatalf("the sleepers' times differ in shape from a real check's more than a real check's differ from each other: D = %.3f against a baseline of %.3f (margin 0.05)", dGhostReal, dRealReal)
	}
	if r.e.svc.fromRing.Load() < 1000 {
		t.Fatalf("only %d of the sleepers drew from the ring", r.e.svc.fromRing.Load())
	}
}
