//go:build !race

package localauth

import "testing"

// The strict statistical checks (docs/design-local-accounts.md, 8.6 and 8.8), without the race detector, which slows the populations
// unevenly and makes a statistical claim meaningless: CI runs them in their own step (make test-timing), and the race-detector build has
// light versions (timing_light_test.go) that check the hash counts and that the populations are of the same order.
//
// In each of three phases (quiet; under a concurrent load from many networks; quiet right after it), 500 requests per population (400 for
// sso_only): the medians, not shifted, differ by at most 3% or 0.5 ms or twice the baseline halves' own difference, whichever is largest, and the shapes, with the location taken out, differ by no more
// than the baseline's own halves differ plus 0.05. One run, no retry.

func TestUnknownNameIsNotDistinguishableFromAWrongPassword(t *testing.T) {
	report(t, "unknown name vs wrong password", unknownVsWrongPassword(t, 500, 6, 8), true)
}

func TestSSOOnlyNonAdminIsNotDistinguishableFromAnAdminsWrongCode(t *testing.T) {
	report(t, "sso_only, non-admin right password vs admin right password and wrong code", ssoOnlyRefusals(t, 400, 6, 8), true)
}
