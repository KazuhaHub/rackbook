package main

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/login"
	"github.com/kazuhahub/rackbook/internal/testutil"
)

func TestRequireInfraPins(t *testing.T) {
	t.Parallel()
	plain := config.OIDC{Issuer: "https://idp.example/", ClientID: "c", Identity: config.IdentitySubject}
	entra := config.OIDC{Issuer: "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0", ClientID: "c", Identity: config.IdentitySubject}
	full := login.Pins{Issuer: plain.Issuer, ClientID: "c", IdentityClaim: "sub"}
	cases := map[string]struct {
		pins login.Pins
		o    config.OIDC
		sso  bool
		want string // "" = accepted
	}{
		"no single sign-on needs no pins": {login.Pins{}, plain, false, ""},
		"all pinned":                      {full, plain, true, ""},
		"nothing pinned":                  {login.Pins{}, plain, true, "RACKBOOK_OIDC_ISSUER"},
		"no identity claim pin":           {login.Pins{Issuer: plain.Issuer, ClientID: "c"}, plain, true, "RACKBOOK_OIDC_IDENTITY_CLAIM"},
		"risky claim":                     {login.Pins{Issuer: plain.Issuer, ClientID: "c", IdentityClaim: "preferred_username"}, config.OIDC{Issuer: plain.Issuer, ClientID: "c"}, true, "refuses"},
		"entra without tenants":           {login.Pins{Issuer: entra.Issuer, ClientID: "c", IdentityClaim: "sub"}, entra, true, "RACKBOOK_OIDC_ALLOWED_TENANTS"},
		"entra with tenants":              {login.Pins{Issuer: entra.Issuer, ClientID: "c", IdentityClaim: "sub", AllowedTenants: []string{"t1"}}, entra, true, ""},
		"tenants in the file only":        {full, config.OIDC{Issuer: plain.Issuer, ClientID: "c", Identity: config.IdentitySubject, AllowedTenants: []string{"t1"}}, true, "RACKBOOK_OIDC_ALLOWED_TENANTS"},
	}
	for name, c := range cases {
		err := requireInfraPins(c.pins, c.o, c.sso)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v (want %q)", name, err, c.want)
		}
	}
}

func TestOIDCPinsFromEnvironment(t *testing.T) {
	t.Setenv("RACKBOOK_OIDC_ISSUER", "https://idp.example/")
	t.Setenv("RACKBOOK_OIDC_CLIENT_ID", "c")
	t.Setenv("RACKBOOK_OIDC_IDENTITY_CLAIM", "sub")
	t.Setenv("RACKBOOK_OIDC_ALLOWED_TENANTS", "T1, t2 ,")
	p, err := oidcPins()
	if err != nil || p.IdentityClaim != "sub" || len(p.AllowedTenants) != 2 || p.AllowedTenants[0] != "T1" {
		t.Fatalf("%+v %v", p, err)
	}
	// a rackbook.yml that differs in the claim or the tenants is refused like one with another issuer
	check := checkPins(p)
	for name, o := range map[string]config.OIDC{
		"another claim":  {Issuer: p.Issuer, ClientID: "c", IdentityClaim: "email", AllowedTenants: []string{"T1", "t2"}},
		"other tenants":  {Issuer: p.Issuer, ClientID: "c", Identity: config.IdentitySubject, AllowedTenants: []string{"t1", "t2", "t3"}},
		"another issuer": {Issuer: "https://x.example/", ClientID: "c", Identity: config.IdentitySubject, AllowedTenants: []string{"T1", "t2"}},
	} {
		cfg := &config.Config{}
		cfg.Auth.Login.OIDC = o
		if err := check(cfg); err == nil || !strings.Contains(err.Error(), "must be the values the deployment pins") {
			t.Errorf("%s: %v", name, err)
		}
	}
	cfg := &config.Config{}
	cfg.Auth.Login.OIDC = config.OIDC{Issuer: p.Issuer, ClientID: "c", Identity: config.IdentitySubject, AllowedTenants: []string{"t2", "T1"}}
	if err := check(cfg); err != nil {
		t.Errorf("the pinned values: %v", err)
	}
	t.Setenv("RACKBOOK_OIDC_ISSUER", "")
	t.Setenv("RACKBOOK_OIDC_CLIENT_ID", "")
	if _, err := oidcPins(); err == nil {
		t.Error("claim and tenants pinned without the issuer and client id")
	}
}

// A flag given through the environment counts as given: the checks of which flags go together see it.
func TestEnvironmentFlagsCountAsGiven(t *testing.T) {
	dir := testutil.CopyExample(t)
	cfg := filepath.Join(dir, "rackbook.yml")
	for _, args := range [][]string{{"init", "-b", "main"}, {"add", "."}, {"-c", "user.name=T", "-c", "user.email=t@example.org", "commit", "-m", "seed"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	for env, want := range map[string]string{"RACKBOOK_INFRA_ADMINS": "two lists of who is root", "RACKBOOK_INFRA_AUDITORS": "--infra-auditors: that would be two lists"} {
		t.Setenv(env, "a@x.org")
		_, err := run(t, "serve", "--listen", "127.0.0.1:0", "--config", cfg, "--auth", "oidc", "--infra-dir", "infra")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v (want %q)", env, err, want)
		}
		t.Setenv(env, "")
	}
	cmd := newServe()
	t.Setenv("RACKBOOK_INFRA_ADMINS", "a@x.org")
	if err := applyEnv(cmd.Flags()); err != nil {
		t.Fatal(err)
	}
	if !cmd.Flags().Changed("infra-admins") {
		t.Fatal("a flag from the environment is not Changed")
	}
	var buf bytes.Buffer
	warnDeprecatedInfraFlags(cmd.Flags(), slog.New(slog.NewTextHandler(&buf, nil)))
	if !strings.Contains(buf.String(), "flag=--infra-admins") {
		t.Errorf("no deprecation warning for an environment-supplied flag: %s", buf.String())
	}
}

// The ledger's CI runs check without flags: an infra/ directory in the data repository is enough to need exact lists.
func TestCheckWithAnInfraDirectoryNeedsExactLists(t *testing.T) {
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
	blocks := []string{
		"\nauth:\n  roles:\n    admin: [me@kazuha.org, \"*@kazuha.org\"]\n",
		"\nauth:\n  roles:\n    admin: [me@kazuha.org, \"app-role:Infra.Admin\"]\n",
		"\nauth:\n  roles:\n    admin: [me@kazuha.org, \"group:0b4c1f6e-6f0e-4a3b-9d6a-1c2d3e4f5a6b\"]\n", // not Entra
		"\nauth:\n  roles:\n    admin: [me@kazuha.org]\n  auditors: [\"*\"]\n",
	}
	for _, block := range blocks {
		write(block)
		if out, err := run(t, "check", "--config", cfg); err != nil || !strings.HasPrefix(out, "ok:") {
			t.Errorf("without infra/: %v %s", err, out)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "infra", "inventory"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, block := range blocks {
		write(block)
		out, err := run(t, "check", "--config", cfg)
		var ee exitError
		if !errors.As(err, &ee) {
			t.Errorf("with infra/: %v %s\n%s", err, out, block)
		}
	}
	write("\nauth:\n  roles:\n    admin: [me@kazuha.org]\n    viewer: [\"*\"]\n")
	if out, err := run(t, "check", "--config", cfg); err != nil || !strings.HasPrefix(out, "ok:") || strings.Contains(out, "warning") {
		t.Errorf("exact lists: %v %s", err, out)
	}
}
