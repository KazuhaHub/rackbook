//go:build race

package localauth

import "testing"

// Under the race detector every population runs several times slower and unevenly, so no statistical claim is made here (the strict tests,
// timing_strict_test.go, run without it: make test-timing). These check what holds in any build: every request hashed exactly once (inside
// unknownVsWrongPassword), every sso_only refusal is the same 403, and the populations are of the same order in all three phases.

func TestUnknownNameIsNotDistinguishableFromAWrongPassword(t *testing.T) {
	runThreePhases(t, "unknown name vs wrong password", unknownVsWrongPassword(t, 3*3*80), 80, 6, 8, false)
}

func TestSSOOnlyNonAdminIsNotDistinguishableFromAnAdminsWrongCode(t *testing.T) {
	runThreePhases(t, "sso_only, non-admin right password vs admin right password and wrong code", ssoOnlyRefusals(t, 80), 80, 6, 8, false)
}
