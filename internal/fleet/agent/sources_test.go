//go:build linux

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/fleet/agenttest"
	"github.com/kazuhahub/rackbook/internal/fleet/bundle"
	"github.com/kazuhahub/rackbook/internal/fleet/sigstorever/sigstoretest"
)

func TestParseSources(t *testing.T) {
	got, err := ParseSources("KazuhaHub/infra=1462297697,KazuhaHub/ledger=1462697883")
	if err != nil || len(got) != 2 || got[0] != (Source{"KazuhaHub/infra", "1462297697"}) || got[1] != (Source{"KazuhaHub/ledger", "1462697883"}) {
		t.Fatalf("%+v %v", got, err)
	}
	if got, err := ParseSources("a/b=1"); err != nil || len(got) != 1 {
		t.Fatalf("%+v %v", got, err)
	}
	for name, v := range map[string]string{
		"empty":          "",
		"no id":          "a/b",
		"no owner":       "b=1",
		"three parts":    "a/b/c=1",
		"id not number":  "a/b=x1",
		"id zero":        "a/b=0",
		"id sign":        "a/b=-1",
		"empty item":     "a/b=1,",
		"leading comma":  ",a/b=1",
		"space":          "a/b=1, c/d=2",
		"duplicate":      "a/b=1,a/b=2",
		"duplicate case": "a/b=1,A/B=2",
		"bad chars":      "a/b;c=1",
		"second equals":  "a/b=1=2",
	} {
		if _, err := ParseSources(v); err == nil {
			t.Errorf("%s: %q was accepted", name, v)
		}
	}
}

func TestConfigSources(t *testing.T) {
	tok := testToken(t)
	base := "INFRA_AGENT_TOKEN=" + tok + "\nINFRA_AGENT_HOST=web1\n"
	owner := "INFRA_AGENT_SIGSTORE_OWNER_ID=165913136\n"
	load := func(content string) (Config, error) {
		p := filepath.Join(t.TempDir(), "agent.env")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadConfig(p, nil)
	}
	// The list replaces the single repository ID: no SIGSTORE_REPO_ID is needed.
	c, err := load(base + owner + "INFRA_AGENT_SOURCES=KazuhaHub/infra=1462297697,KazuhaHub/ledger=1462697883\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.TrustedSources(); len(got) != 2 || got[1].Repo != "KazuhaHub/ledger" || c.SigstoreOwnerID != "165913136" {
		t.Fatalf("%+v", c)
	}
	// Without it: today's single source.
	c, err = load(base + owner + "INFRA_AGENT_SIGSTORE_REPO_ID=1462297697\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.TrustedSources(); len(got) != 1 || got[0] != (Source{DefaultRepo, "1462297697"}) {
		t.Fatalf("%+v", got)
	}
	// The single ID next to the list is ignored, with a warning, when it is one of the listed IDs.
	c, err = load(base + owner + "INFRA_AGENT_SOURCES=a/b=1,c/d=2\nINFRA_AGENT_SIGSTORE_REPO_ID=2\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.TrustedSources(); len(got) != 2 || len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], "SIGSTORE_REPO_ID is ignored") {
		t.Fatalf("%+v", c)
	}
	for name, c := range map[string]struct{ content, want string }{
		"both settings, different ID": {base + owner + "INFRA_AGENT_SOURCES=a/b=1\nINFRA_AGENT_SIGSTORE_REPO_ID=2\n", "none of the repository IDs"},
		"bad list":                    {base + owner + "INFRA_AGENT_SOURCES=a/b\n", "INFRA_AGENT_SOURCES"},
		"duplicate":                   {base + owner + "INFRA_AGENT_SOURCES=a/b=1,a/b=2\n", "listed twice"},
		"neither":                     {base + owner, "SIGSTORE_REPO_ID is required"},
		"owner required":              {base + "INFRA_AGENT_SOURCES=a/b=1\n", "SIGSTORE_OWNER_ID is required"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := load(c.content)
			if err == nil || !isConfigError(err) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
		})
	}
}

const (
	srcA = "Org/infra"
	srcB = "Org/ledger"
)

// sourcesAgent trusts srcA and srcB.
func sourcesAgent(t *testing.T, w *agenttest.World) *Agent {
	t.Helper()
	a := sigAgent(t, w, w.StartHub())
	a.Cfg.SigstoreRepoID = ""
	a.Cfg.Sources = []Source{{srcA, "11"}, {srcB, "22"}}
	return a
}

func publishFrom(w *agenttest.World, statementRepo, certRepo string, tm int64) agenttest.Published {
	return w.Publish(agenttest.Options{Repo: statementRepo, Time: tm, Sigstore: &sigstoretest.Options{Repo: certRepo}})
}

func TestEachListedSourceIsAccepted(t *testing.T) {
	for _, repo := range []string{srcA, srcB} {
		t.Run(repo, func(t *testing.T) {
			w := agenttest.NewWorld(t)
			a := sourcesAgent(t, w)
			p := publishFrom(w, repo, repo, 1790000100)
			if o := cycle(t, a); o.Result != ResultVerified {
				t.Fatalf("%+v", o)
			}
			if st := mustState(t, w); st.Verified == nil || st.Verified.Commit != p.Commit {
				t.Errorf("state %+v", st.Verified)
			}
		})
	}
}

func TestSourcesAreMovedForwardAcrossRepositories(t *testing.T) {
	w := agenttest.NewWorld(t)
	a := sourcesAgent(t, w)
	publishFrom(w, srcA, srcA, 1790000100)
	if o := cycle(t, a); o.Result != ResultVerified {
		t.Fatalf("A: %+v", o)
	}
	pb := publishFrom(w, srcB, srcB, 1790000200)
	if o := cycle(t, a); o.Result != ResultVerified {
		t.Fatalf("B after A: %+v", o)
	}
	// A bundle of A signed before the one of B that is already verified is not taken, whichever source it comes from.
	publishFrom(w, srcA, srcA, 1790000150)
	if o := cycle(t, a); o.Result != ResultUnchanged {
		t.Fatalf("older A after B: %+v", o)
	}
	if st := mustState(t, w); st.Verified == nil || st.Verified.Commit != pb.Commit {
		t.Errorf("state %+v", st.Verified)
	}
}

func TestStatementAndCertificateMustBeTheSameSource(t *testing.T) {
	for name, c := range map[string]struct{ statement, cert string }{
		"statement A, certificate B": {srcA, srcB},
		"statement B, certificate A": {srcB, srcA},
	} {
		t.Run(name, func(t *testing.T) {
			w := agenttest.NewWorld(t)
			a := sourcesAgent(t, w)
			publishFrom(w, c.statement, c.cert, 1790000100)
			if o := cycle(t, a); o.Result != ResultRejected || !strings.Contains(o.Message, "does not verify") {
				t.Fatalf("%+v", o)
			}
			if st := mustState(t, w); st.Verified != nil {
				t.Errorf("recorded %+v", st.Verified)
			}
		})
	}
}

func TestAnUnlistedSourceIsRejected(t *testing.T) {
	w := agenttest.NewWorld(t)
	a := sourcesAgent(t, w)
	// A valid statement and certificate of a repository that is not on the list.
	publishFrom(w, "Org/other", "Org/other", 1790000100)
	if o := cycle(t, a); o.Result != ResultRejected || !strings.Contains(o.Message, "not one of the trusted sources") {
		t.Fatalf("%+v", o)
	}
	stmt := "infra-bundle v1\nrepo Org/other\nref refs/heads/main\ncommit " + strings.Repeat("a", 40) + "\ntime 1\nsha256 " + strings.Repeat("0", 64) + "\nsize 1\n"
	_, err := a.verifyFiles(context.Background(), bundle.Files{Statement: []byte(stmt), Sigstore: []byte("{}")})
	var rj *RejectError
	if !errors.As(err, &rj) || !strings.Contains(rj.Reason, "not one of the trusted sources") {
		t.Fatalf("%v", err)
	}
}

// With a list, the default repository is not trusted unless it is listed.
func TestTheDefaultRepositoryIsNotTrustedWhenAListIsSet(t *testing.T) {
	w := agenttest.NewWorld(t)
	a := sourcesAgent(t, w)
	w.Publish(agenttest.Options{})
	if o := cycle(t, a); o.Result != ResultRejected || !strings.Contains(o.Message, "not one of the trusted sources") {
		t.Fatalf("%+v", o)
	}
}

// Without the list the behaviour is the single source of today.
func TestWithoutSourcesOneSourceIsTrusted(t *testing.T) {
	w := agenttest.NewWorld(t)
	a := sigAgent(t, w, w.StartHub())
	if got := a.Cfg.TrustedSources(); len(got) != 1 || got[0] != (Source{DefaultRepo, "1462297697"}) {
		t.Fatalf("%+v", got)
	}
	publishFrom(w, srcB, srcB, 1790000100)
	if o := cycle(t, a); o.Result != ResultRejected || !strings.Contains(o.Message, "not one of the trusted sources") {
		t.Fatalf("another repository: %+v", o)
	}
	w.Publish(agenttest.Options{Time: 1790000200})
	if o := cycle(t, a); o.Result != ResultVerified {
		t.Fatalf("the default: %+v", o)
	}
}

// The strict policy (embedded root) checks the numeric ID of the source the statement names, not of the first one.
func TestRealCIBundleWithSources(t *testing.T) {
	read := func(n string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "sigstorever", "testdata", n))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	files := bundle.Files{Statement: read("bundle"), Sigstore: read("bundle.sigstore.json")}
	w := agenttest.NewWorld(t)
	a, _ := newAgentURLs(t, w, ModeVerify, []string{agenttest.DeadURL(t)}, []string{testPin})
	a.SigstoreRoot = nil
	a.Cfg.SigstoreRepoID = ""
	a.Cfg.Sources = []Source{{"Org/ledger", "5"}, {DefaultRepo, "1462297697"}}
	if sig, err := a.verifyFiles(context.Background(), files); err != nil || sig != SigSigstore {
		t.Fatalf("%q %v", sig, err)
	}
	a.Cfg.Sources = []Source{{"Org/ledger", "5"}, {DefaultRepo, "1"}}
	_, err := a.verifyFiles(context.Background(), files)
	var rj *RejectError
	if !errors.As(err, &rj) || !strings.Contains(rj.Reason, "Identifier") {
		t.Fatalf("wrong ID: %v", err)
	}
}

// The right ID on the wrong name does not pass: the real bundle is KazuhaHub/infra's, and a source that carries its ID
// under another name is not it.
func TestRealCIBundleWithItsIDOnTheWrongName(t *testing.T) {
	read := func(n string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "sigstorever", "testdata", n))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	files := bundle.Files{Statement: read("bundle"), Sigstore: read("bundle.sigstore.json")}
	w := agenttest.NewWorld(t)
	a, _ := newAgentURLs(t, w, ModeVerify, []string{agenttest.DeadURL(t)}, []string{testPin})
	a.SigstoreRoot = nil
	a.Cfg.SigstoreRepoID = ""
	a.Cfg.Sources = []Source{{DefaultRepo, "1"}, {"Org/x", "1462297697"}}
	_, err := a.verifyFiles(context.Background(), files)
	var rj *RejectError
	if !errors.As(err, &rj) || !strings.Contains(rj.Reason, "Identifier") {
		t.Fatalf("%v", err)
	}
}

func TestACaseOnlyMismatchSaysSo(t *testing.T) {
	w := agenttest.NewWorld(t)
	a := sourcesAgent(t, w)
	stmt := "infra-bundle v1\nrepo org/INFRA\nref refs/heads/main\ncommit " + strings.Repeat("a", 40) + "\ntime 1\nsha256 " + strings.Repeat("0", 64) + "\nsize 1\n"
	_, err := a.verifyFiles(context.Background(), bundle.Files{Statement: []byte(stmt), Sigstore: []byte("{}")})
	var rj *RejectError
	if !errors.As(err, &rj) || !strings.Contains(rj.Reason, "without regard to case") {
		t.Fatalf("%v", err)
	}
}
