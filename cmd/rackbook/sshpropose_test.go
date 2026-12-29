package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/kazuhahub/rackbook/internal/api"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/auth"
)

func TestOffersSSHProposals(t *testing.T) {
	t.Parallel()
	oneList := &api.InfraOptions{Write: true, Access: &auth.InfraAccess{OneList: true}} // --infra-dir
	twoLists := &api.InfraOptions{Write: true, Admins: &auth.InfraAdmins{}}             // --infra-repo with --infra-admins
	for _, c := range []struct {
		name              string
		infra             *api.InfraOptions
		readOnly, builtin bool
		want              bool
	}{
		{"one list", oneList, false, true, true},
		{"two lists", twoLists, false, true, true},
		{"no infra", nil, false, true, false},
		{"editors off", &api.InfraOptions{}, false, true, false},
		{"read-only", oneList, true, true, false},
		{"no authorization server", twoLists, false, false, false},
	} {
		if got := offersSSHProposals(c.infra, c.readOnly, c.builtin); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestSSHProposalsAreAuditedOnceAndEndWithTheGrant(t *testing.T) {
	t.Parallel()
	log, err := audit.Open(filepath.Join(t.TempDir(), "audit"), audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	grants := []string{"g1"}
	s := newSSHProposals(func(string) []string { return grants }, log, slog.New(slog.NewTextHandler(io.Discard, nil)))
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ssh.NewPublicKey(pub)
	who := &auth.Identity{ID: "alice@example.org", Method: auth.MethodOAuth, Grant: "g1", Client: "Test Client"}
	for range 2 { // the second call renews: no second record
		if _, err := s.Add(who, string(ssh.MarshalAuthorizedKey(k)), "alice-laptop"); err != nil {
			t.Fatal(err)
		}
	}
	res, err := log.Read(audit.Query{})
	if err != nil {
		t.Fatal(err)
	}
	var got []audit.Event
	for _, e := range res.Events {
		if e.Event == "ssh_key_proposed" {
			got = append(got, e)
		}
	}
	if len(got) != 1 || got[0].Identity != "alice@example.org" || got[0].Area != "infra" ||
		!slices.Equal(got[0].Detail, []string{"name:alice-laptop", "fingerprint:" + ssh.FingerprintSHA256(k), "client:Test Client"}) {
		t.Fatalf("%+v", got)
	}
	if strings.Contains(strings.Join(got[0].Detail, " "), "AAAA") {
		t.Fatal("the key itself is in the record")
	}
	grants = nil
	if len(s.List("alice@example.org")) != 0 {
		t.Fatal("a revoked grant keeps its proposal")
	}
}
