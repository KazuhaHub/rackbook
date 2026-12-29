package api_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/api"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/sshpropose"
)

const proposalsPath = sshPath + "/proposals"

func propose(t *testing.T, s *sshpropose.Store, owner, name string) sshpropose.Proposal {
	t.Helper()
	p, err := s.Add(&auth.Identity{ID: owner, Grant: "g1", Client: "Test Client"}, pubLine(t, false, "comment"), name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The list shows a person their own proposals only, and neither route writes anything.
func checkProposalRoutes(t *testing.T, e *wEnv, s *sshpropose.Store, other map[string]string) {
	t.Helper()
	p := propose(t, s, "me@kazuha.org", "me-laptop")
	head := e.remote(t, "%H")

	code, body, _ := e.do(t, "GET", proposalsPath, nil, me)
	if code != 200 {
		t.Fatalf("%d %v", code, body)
	}
	list := arr(t, body["proposals"])
	if len(list) != 1 {
		t.Fatalf("%v", list)
	}
	got := list[0].(map[string]any)
	if len(got) != 6 || got["id"] != p.ID || got["name"] != "me-laptop" || got["key"] != p.Key || got["type"] != "ssh-ed25519" || got["client"] != "Test Client" || got["expiresInSeconds"] != float64(3600) {
		t.Fatalf("%v", got)
	}

	// another administrator sees nothing and cannot dismiss it
	code, body, _ = e.do(t, "GET", proposalsPath, nil, other)
	if code != 200 || len(arr(t, body["proposals"])) != 0 {
		t.Fatalf("other: %d %v", code, body)
	}
	if code, body, _ := e.do(t, "DELETE", proposalsPath+"/"+p.ID, nil, other); code != http.StatusNotFound || body["error"] != "not_found" {
		t.Fatalf("other: %d %v", code, body)
	}
	for name, hdr := range map[string]map[string]string{
		"not an administrator": {"X-User": "editor@kazuha.org"},
		"API token":            {"Authorization": "Bearer token"},
		"OAuth grant":          {"Authorization": "Bearer oauth"},
	} {
		for _, c := range []struct{ method, path string }{{"GET", proposalsPath}, {"DELETE", proposalsPath + "/" + p.ID}} {
			if code, body, _ := e.do(t, c.method, c.path, nil, hdr); code != http.StatusForbidden {
				t.Errorf("%s %s: %d %v", name, c.method, code, body)
			}
		}
	}
	cross := map[string]string{"X-User": "me@kazuha.org", "Sec-Fetch-Site": "cross-site"}
	if code, _, _ := e.do(t, "DELETE", proposalsPath+"/"+p.ID, nil, cross); code != http.StatusForbidden {
		t.Errorf("cross-site: %d", code)
	}
	if len(s.List("me@kazuha.org")) != 1 {
		t.Fatal("a refused request dismissed it")
	}
	if code, body, _ := e.do(t, "DELETE", proposalsPath+"/"+p.ID, nil, me); code != 200 || body["ok"] != true {
		t.Fatalf("%d %v", code, body)
	}
	if code, _, _ := e.do(t, "DELETE", proposalsPath+"/"+p.ID, nil, me); code != http.StatusNotFound {
		t.Fatalf("twice: %d", code)
	}
	if e.remote(t, "%H") != head {
		t.Fatal("the branch moved")
	}
}

// --infra-repo with --infra-admins.
func TestSSHProposalsWithTheInfraAdminsList(t *testing.T) {
	t.Parallel()
	s := &sshpropose.Store{}
	var e *wEnv
	s.Now = func() time.Time { return e.now }
	e = newWEnv(t, func(_ *api.Options, io *api.InfraOptions) { io.Proposals = s }, "me@kazuha.org", "d@kazuha.org")
	checkProposalRoutes(t, e, s, map[string]string{"X-User": "d@kazuha.org"})
}

// --infra-dir: the admin role of rackbook.yml, and an auditor who gets nothing.
func TestSSHProposalsWithOneList(t *testing.T) {
	t.Parallel()
	s := &sshpropose.Store{}
	var e *oneListEnv
	s.Now = func() time.Time { return e.now }
	pins := &auth.OIDCPins{Issuer: testIssuer, ClientID: testClient, IdentityClaim: "preferred_username", AllowedTenants: []string{testTenant}}
	e = newOneListEnv(t, oneListBlock, oneListOpts{git: false, pins: pins, proposals: s})
	for _, c := range []struct{ method, path string }{{"GET", proposalsPath}, {"DELETE", proposalsPath + "/x"}} {
		if code, body, _ := e.do(t, c.method, c.path, nil, map[string]string{"X-User": "aud@kazuha.org"}); code != http.StatusForbidden {
			t.Errorf("auditor %s: %d %v", c.method, code, body)
		}
	}
	checkProposalRoutes(t, e.wEnv, s, map[string]string{"X-User": "d@kazuha.org"})
}

// Without a store (the tool is off) the list is empty, not absent.
func TestSSHProposalsOff(t *testing.T) {
	t.Parallel()
	e := newWEnv(t, nil)
	code, body, _ := e.do(t, "GET", proposalsPath, nil, me)
	if code != 200 || len(arr(t, body["proposals"])) != 0 {
		t.Fatalf("%d %v", code, body)
	}
	if code, _, _ := e.do(t, "DELETE", proposalsPath+"/x", nil, me); code != http.StatusNotFound {
		t.Fatalf("%d", code)
	}
}
