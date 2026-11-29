//go:build !race

package localauth

import "testing"

// The strict statistical checks (docs/design-local-accounts.md, 8.6 and 8.8), without the race detector, which slows the populations
// unevenly and makes a statistical claim meaningless: CI runs them in their own step (make test-timing), and the race-detector build has
// light versions (timing_light_test.go) that check the hash counts and that the populations are of the same order.
//
// In each of three phases (quiet; under a concurrent load from many networks; quiet right after it), 500 paired requests (candidate and
// baseline one after the other from the same worker, in alternating order): the median of the paired differences within the fixed bound of
// max(3%, 0.5 ms), and the shapes, with the location taken out, within the baseline's own halves plus 0.05. A phase that fails is measured
// again, up to three times; the test fails only if every attempt fails.

func TestUnknownNameIsNotDistinguishableFromAWrongPassword(t *testing.T) {
	runThreePhases(t, "unknown name vs wrong password", unknownVsWrongPassword(t, 3*3*500), 500, 6, 8, true)
}

func TestSSOOnlyNonAdminIsNotDistinguishableFromAnAdminsWrongCode(t *testing.T) {
	runThreePhases(t, "sso_only, non-admin right password vs admin right password and wrong code", ssoOnlyRefusals(t, 400), 400, 6, 8, true)
}
