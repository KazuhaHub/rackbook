//go:build linux

package bundle

// ChallengePrefix starts the plaintext of a format 2 challenge (POST /v1/challenge with "format":2): the hub encrypts
// this text followed by the 32 byte nonce, and the agent refuses a plaintext that does not start with it. The prefix
// is what keeps the agent from decrypting for a hub something that was not meant as a challenge: a SOPS data key is
// also 32 bytes, so a bare 32 byte plaintext proves nothing. Both programs import it from here; the text is part of
// the protocol and never changes within format 2.
const ChallengePrefix = "infra-hub challenge v2\n"
