//go:build linux

package bundle

import "testing"

// The prefix is part of the protocol between the hub and the agent: a change would lock every agent out of every hub.
func TestChallengePrefixIsPinned(t *testing.T) {
	if ChallengePrefix != "infra-hub challenge v2\n" {
		t.Errorf("ChallengePrefix is %q", ChallengePrefix)
	}
}
