//go:build race

package localauth

import "testing"

// With the race detector every population runs several times slower and unevenly, so no statistical claim is made here (the strict test,
// timing_strict_test.go, runs without it: make test-timing). This only checks that the sleepers run, that they draw from the ring of real
// checks, and that they are of the same order as a real check.
func TestPastTheBudgetTimingFollowsARealCheck(t *testing.T) {
	r := measureTiming(t, 200)
	mr, mg := median(r.pooled()), median(r.ghost)
	t.Logf("light check under the race detector: real median %.3fms, sleepers %.3fms", mr/1e6, mg/1e6)
	if got := r.e.svc.fromRing.Load(); got < 150 {
		t.Fatalf("only %d of the 200 sleepers drew from the ring", got)
	}
	if mg < mr/3 || mg > mr*3 {
		t.Fatalf("a sleeper takes %.3fms, a real check %.3fms: not of the same order", mg/1e6, mr/1e6)
	}
}
