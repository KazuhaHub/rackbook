package gitstore

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/testutil"
)

const infraListsBlock = "\nauth:\n  roles:\n    admin: [me@kazuha.org, d@kazuha.org]\n    editor: [\"*@kazuha.org\"]\n    viewer: [\"*\"]\n"

// With --infra-dir the admin list of auth.roles and auth.auditors are the infra administrators and auditors, so a
// rackbook.yml with a wildcard or a group display name in them does not load: the server does not start with one, and
// a pulled one is refused like any other bad config (the last good one stays).
func TestInfraDirRefusesInexactAdminLists(t *testing.T) {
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
	open := func(infra string) (*Store, error) {
		return Open(context.Background(), Options{ConfigPath: cfg, InfraDir: infra, NoGit: true, Committer: Identity{"Rackbook", "rackbook@example.org"}})
	}
	bad := map[string]string{
		"*":                          "admin: [me@kazuha.org, \"*\"]",
		"*@kazuha.org":               "admin: [me@kazuha.org, \"*@kazuha.org\"]",
		"a group's name":             "admin: [me@kazuha.org, \"group:Infra Admins\"]",
		"local:*":                    "admin: [me@kazuha.org, \"local:*\"]",
		"an app role":                "admin: [me@kazuha.org, \"app-role:Infra.Admin\"]",
		"a group GUID without Entra": "admin: [me@kazuha.org, \"group:0b4c1f6e-6f0e-4a3b-9d6a-1c2d3e4f5a6b\"]",
	}
	for name, admin := range bad {
		write("\nauth:\n  roles:\n    " + admin + "\n")
		if _, err := open("infra"); err == nil || !strings.Contains(err.Error(), "auth.roles.admin") {
			t.Errorf("%s: %v", name, err)
		}
		// without --infra-dir the file is as valid as it always was
		if _, err := open(""); err != nil {
			t.Errorf("%s without --infra-dir: %v", name, err)
		}
	}
	write("\nauth:\n  roles:\n    admin: [me@kazuha.org]\n  auditors: [\"*@kazuha.org\"]\n")
	if _, err := open("infra"); err == nil || !strings.Contains(err.Error(), "auth.auditors") {
		t.Errorf("a wildcard auditor: %v", err)
	}
	// editors and viewers keep their wildcards, and the production list passes
	write(infraListsBlock)
	s, err := open("infra")
	if err != nil {
		t.Fatalf("the production list: %v", err)
	}
	if !s.Config().ExactInfraLists {
		t.Error("the configuration is not marked")
	}
	// a reload that brings a wildcard keeps the last good configuration and says why
	write("\nauth:\n  roles:\n    admin: [me@kazuha.org, \"*@kazuha.org\"]\n")
	cur := s.Config()
	if got := s.ConfigProblem(); !strings.Contains(got, "auth.roles.admin") || !strings.Contains(got, "*@kazuha.org") {
		t.Fatalf("problem: %q", got)
	}
	if len(cur.Auth.Roles.Admin) != 2 || cur.Auth.Roles.Admin[1] != "d@kazuha.org" {
		t.Fatalf("the last good configuration is not kept: %v", cur.Auth.Roles.Admin)
	}
	// and fixing the file brings it back
	write(infraListsBlock)
	if s.Config(); s.ConfigProblem() != "" {
		t.Fatalf("still a problem: %q", s.ConfigProblem())
	}
}
