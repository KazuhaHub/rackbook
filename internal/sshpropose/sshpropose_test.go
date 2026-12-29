package sshpropose

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/kazuhahub/rackbook/internal/auth"
)

func line(t *testing.T, pub any) string {
	t.Helper()
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func edKey(t *testing.T) string {
	t.Helper()
	p, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return line(t, p)
}

// skLine builds a security-key line of typ: the fields of the plain key, then the application.
func skLine(typ string, fields ...[]byte) string {
	var blob []byte
	for _, f := range append([][]byte{[]byte(typ)}, fields...) {
		blob = append(blob, ssh.Marshal(struct{ B []byte }{f})...)
	}
	return typ + " " + base64.StdEncoding.EncodeToString(blob)
}

func who(id, grant string) *auth.Identity {
	return &auth.Identity{ID: id, Grant: grant, Client: "Test Client"}
}

func TestAddAcceptsTheKeyTypesOfTheRole(t *testing.T) {
	t.Parallel()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := ec.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	ed, _, _ := ed25519.GenerateKey(rand.Reader)
	s := &Store{}
	for typ, l := range map[string]string{
		"ssh-ed25519":                        edKey(t),
		"ecdsa-sha2-nistp256":                line(t, &ec.PublicKey),
		"sk-ssh-ed25519@openssh.com":         skLine("sk-ssh-ed25519@openssh.com", ed, []byte("ssh:")),
		"sk-ecdsa-sha2-nistp256@openssh.com": skLine("sk-ecdsa-sha2-nistp256@openssh.com", []byte("nistp256"), point, []byte("ssh:")),
	} {
		p, err := s.Add(who("Alice@Example.org", "g1"), "  "+l+" alice@laptop\n", "alice-laptop")
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		if p.Type != typ || p.Key != l || !strings.HasPrefix(p.Fingerprint, "SHA256:") || p.Client != "Test Client" || p.ID == "" {
			t.Fatalf("%s: %+v", typ, p)
		}
	}
	if got := s.List("alice@example.org"); len(got) != 4 {
		t.Fatalf("the owner is the folded identity: %v", got)
	}
}

func TestAddRefusesWithoutEchoingTheInput(t *testing.T) {
	t.Parallel()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	good := edKey(t)
	const marker = "zzmarkerzz"
	cases := map[string]struct{ key, name, code string }{
		"RSA":          {line(t, &rk.PublicKey), "a", "ssh.key_rsa"},
		"private key":  {"-----BEGIN OPENSSH PRIVATE KEY-----\n" + marker + "\n-----END OPENSSH PRIVATE KEY-----", "a", "ssh.key_format"},
		"two lines":    {good + "\n" + marker, "a", "ssh.key_format"},
		"split line":   {strings.Replace(good, " ", "\n", 1), "a", "ssh.key_format"},
		"too long":     {good + " " + strings.Repeat("x", 1024), "a", "ssh.key_format"},
		"options":      {"no-pty " + good, "a", "ssh.key_format"},
		"not base64":   {"ssh-ed25519 " + marker + "AAAA", "a", "ssh.key_decode"},
		"empty":        {"", "a", "ssh.key_format"},
		"no name":      {good, "", "ssh.name"},
		"capital name": {good, "Alice-" + marker, "ssh.name"},
		"long name":    {good, strings.Repeat("a", 65), "ssh.name"},
		"newline name": {good, "a\n", "ssh.name"},
	}
	s := &Store{}
	for n, c := range cases {
		_, err := s.Add(who("a@example.org", "g1"), c.key, c.name)
		var ie *InputError
		if !errors.As(err, &ie) || ie.Code != c.code {
			t.Errorf("%s: %v, want %s", n, err, c.code)
			continue
		}
		if strings.Contains(err.Error(), marker) || c.key != "" && strings.Contains(err.Error(), c.key) {
			t.Errorf("%s: the message echoes the input: %v", n, err)
		}
	}
	if len(s.List("a@example.org")) != 0 {
		t.Fatal("something was kept")
	}
	for _, w := range []*auth.Identity{nil, who("a@example.org", ""), who("", "g1")} {
		if _, err := s.Add(w, good, "a"); !errors.Is(err, ErrNoGrant) {
			t.Errorf("%+v: %v", w, err)
		}
	}
}

func TestExpiryCapAndRenewal(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var news []string
	s := &Store{Now: func() time.Time { return now }, OnNew: func(_ *auth.Identity, p Proposal) { news = append(news, p.Name) }}
	a := who("a@example.org", "g1")
	keys := make([]string, MaxPerOwner+1)
	for i := range keys {
		keys[i] = edKey(t)
	}
	first, err := s.Add(a, keys[0], "k0")
	if err != nil || first.Expires != now.Add(time.Hour) {
		t.Fatal(first, err)
	}
	for i := 1; i < MaxPerOwner; i++ {
		now = now.Add(time.Minute)
		if _, err := s.Add(a, keys[i], "k"); err != nil {
			t.Fatal(err)
		}
	}
	// a sixth is refused, also from another grant of the same person, and nothing is pushed out
	for _, w := range []*auth.Identity{a, who("a@example.org", "g2")} {
		if _, err := s.Add(w, keys[MaxPerOwner], "more"); !errors.Is(err, ErrFull) {
			t.Fatal(err)
		}
	}
	if _, err := s.Add(who("b@example.org", "g3"), keys[MaxPerOwner], "other"); err != nil {
		t.Fatal("another person has their own cap: ", err)
	}
	now = now.Add(time.Minute)
	// the same key again renews, keeps the id and is not reported twice, even when the cap is reached
	again, err := s.Add(&auth.Identity{ID: "a@example.org", Grant: "g1", Client: "Renamed"}, keys[0]+" comment", "k0-new")
	if err != nil || again.ID != first.ID || again.Name != "k0-new" || again.Client != "Renamed" || again.Expires != now.Add(time.Hour) {
		t.Fatal(again, err)
	}
	if len(news) != MaxPerOwner+1 {
		t.Fatalf("OnNew: %v", news)
	}
	if l := s.List("a@example.org"); len(l) != MaxPerOwner || l[0].ID != first.ID {
		t.Fatalf("oldest first: %v", l)
	}
	now = now.Add(time.Hour - time.Second)
	if l := s.List("a@example.org"); len(l) != 1 || l[0].ID != first.ID {
		t.Fatalf("only the renewed one is left: %v", l)
	}
	now = now.Add(time.Second)
	if len(s.List("a@example.org")) != 0 || s.Remove("a@example.org", first.ID) {
		t.Fatal("expired")
	}
}

func TestOwnersAndDeadGrants(t *testing.T) {
	t.Parallel()
	dead := map[string]bool{}
	s := &Store{Live: func(_, grant string) bool { return !dead[grant] }}
	p, err := s.Add(who("a@example.org", "g1"), edKey(t), "a")
	if err != nil {
		t.Fatal(err)
	}
	if len(s.List("b@example.org")) != 0 || s.Remove("b@example.org", p.ID) || s.Remove("a@example.org", "nope") {
		t.Fatal("another person reached it")
	}
	dead["g1"] = true
	if len(s.List("a@example.org")) != 0 || s.Remove("a@example.org", p.ID) {
		t.Fatal("a dead grant keeps its proposals")
	}
	dead["g1"] = false
	p, _ = s.Add(who("a@example.org", "g1"), edKey(t), "a")
	if !s.Remove("a@example.org", p.ID) || len(s.List("a@example.org")) != 0 {
		t.Fatal("not removed")
	}
	var none *Store
	if none.List("a") != nil || none.Remove("a", "b") {
		t.Fatal("a nil store has nothing")
	}
}

func TestConcurrentUse(t *testing.T) {
	t.Parallel()
	s := &Store{OnNew: func(*auth.Identity, Proposal) {}}
	k := edKey(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				p, err := s.Add(who("a@example.org", "g1"), k, "a")
				if err != nil {
					t.Error(err)
					return
				}
				s.List("a@example.org")
				s.Remove("a@example.org", p.ID)
			}
		})
	}
	wg.Wait()
}
