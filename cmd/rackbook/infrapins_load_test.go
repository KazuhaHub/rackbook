package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/gitstore"
	"github.com/kazuhahub/rackbook/internal/login"
	"github.com/kazuhahub/rackbook/internal/testutil"
)

// With --infra-dir a rackbook.yml that configures single sign-on without the pins, or with a risky identity claim, is
// refused like any config that does not load: a local-only deployment cannot gain an unpinned provider later.
func TestInfraDirRefusesALaterUnpinnedProvider(t *testing.T) {
	t.Parallel()
	dir := testutil.CopyExample(t)
	cfg := filepath.Join(dir, "rackbook.yml")
	base, _ := os.ReadFile(cfg)
	write := func(block string) {
		t.Helper()
		if err := os.WriteFile(cfg, append(append([]byte{}, base...), block...), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("\nauth:\n  roles:\n    admin: [me@kazuha.org]\n")
	pins := login.Pins{}
	s, err := gitstore.Open(context.Background(), gitstore.Options{ConfigPath: cfg, InfraDir: "infra", NoGit: true, ConfigCheck: withInfraPins(checkPins(pins), pins),
		Committer: gitstore.Identity{Name: "Rackbook", Email: "rackbook@example.org"}})
	if err != nil {
		t.Fatalf("local-only: %v", err)
	}
	for name, block := range map[string]string{
		"a provider without pins": "\nauth:\n  roles:\n    admin: [me@kazuha.org]\n  oidc:\n    issuer: https://idp.example/\n    client_id: c\n    identity: subject\n",
		"a risky claim":           "\nauth:\n  roles:\n    admin: [me@kazuha.org]\n  oidc:\n    issuer: https://idp.example/\n    client_id: c\n",
	} {
		write(block)
		s.Config() // a server without Git re-reads the file
		if got := s.ConfigProblem(); !strings.Contains(got, "--infra-dir") {
			t.Errorf("%s: problem %q", name, got)
		}
		if len(s.Config().Auth.Roles.Admin) != 1 || s.Config().Auth.Login.OIDC.Issuer != "" {
			t.Errorf("%s: the last good configuration is not kept", name)
		}
	}
	// with the pins in place the same provider loads
	pins = login.Pins{Issuer: "https://idp.example/", ClientID: "c", IdentityClaim: "sub"}
	write("\nauth:\n  roles:\n    admin: [me@kazuha.org]\n  oidc:\n    issuer: https://idp.example/\n    client_id: c\n    identity: subject\n")
	s2, err := gitstore.Open(context.Background(), gitstore.Options{ConfigPath: cfg, InfraDir: "infra", NoGit: true, ConfigCheck: withInfraPins(checkPins(pins), pins),
		Committer: gitstore.Identity{Name: "Rackbook", Email: "rackbook@example.org"}})
	if err != nil {
		t.Fatalf("pinned: %v", err)
	}
	if s2.Config(); s2.ConfigProblem() != "" {
		t.Errorf("pinned provider refused: %s", s2.ConfigProblem())
	}
}
