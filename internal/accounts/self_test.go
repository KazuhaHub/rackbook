package accounts

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// The changes an account makes to itself (5.12): password, factors, sessions, notices.

func (e *env) pk(id string, name string) Passkey {
	return Passkey{ID: []byte(id), PublicKey: []byte("pub-" + id), UserHandle: []byte("handle"), Name: name, Added: e.clk.Now()}
}

func TestChangePasswordEndsEverySessionAndIsAudited(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice")
	before := s.Snapshot().Accounts["alice"]
	phc, _ := hashPassword("another long passphrase here")
	if _, err := s.ChangePassword(SessionRef{}, "alice", "203.0.113.9", phc); err != nil {
		t.Fatal(err)
	}
	after := s.Snapshot().Accounts["alice"]
	if after.SID == before.SID || bytes.Equal(after.SessionSecret, before.SessionSecret) {
		t.Fatal("a password change must end every session")
	}
	if after.Password != phc {
		t.Fatal("the password was not stored")
	}
	evs := e.eventsNamed("password_changed")
	if len(evs) != 1 || evs[0].Identity != "local:alice" || evs[0].Method != "local" || evs[0].Addr != "203.0.113.9" || !hasChange(evs[0]) || evs[0].Target != "" {
		t.Fatalf("%+v", evs)
	}
	b, _ := json.Marshal(e.events())
	if strings.Contains(string(b), "$argon2id") || strings.Contains(string(b), "another long") {
		t.Fatal("the audit log holds the password or its hash")
	}
}

func TestSelfChangesRefuseAnAccountThatIsNotLive(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice")
	if err := s.Disable(rootActor, "alice", nil, Revocations{}, e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ChangePassword(SessionRef{}, "alice", "", "x"); !errors.Is(err, ErrNotLive) {
		t.Fatalf("%v", err)
	}
	if _, err := s.ChangePassword(SessionRef{}, "nobody", "", "x"); !errors.Is(err, ErrNoSuchUser) {
		t.Fatalf("%v", err)
	}
}

func TestTheLastSecondFactorCannotBeRemoved(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice") // a TOTP only
	if _, err := s.RemoveTOTP(SessionRef{}, "alice", ""); !errors.Is(err, ErrLastFactor) {
		t.Fatalf("the only factor was removed: %v", err)
	}
	if s.Snapshot().Accounts["alice"].TOTP == nil {
		t.Fatal("the TOTP is gone")
	}
	if err := s.AddPasskey(SessionRef{}, "alice", "", e.pk("cred-1", "Laptop")); err != nil {
		t.Fatal(err)
	}
	// now either may go, but not both
	if _, err := s.RemoveTOTP(SessionRef{}, "alice", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RemovePasskey(SessionRef{}, "alice", "", CredentialID([]byte("cred-1"))); !errors.Is(err, ErrLastFactor) {
		t.Fatalf("the only passkey was removed: %v", err)
	}
	a := s.Snapshot().Accounts["alice"]
	if a.TOTP != nil || len(a.Passkeys) != 1 {
		t.Fatalf("%+v", a)
	}
	if _, err := s.RemovePasskey(SessionRef{}, "alice", "", "nope"); !errors.Is(err, ErrNoSuchFactor) {
		t.Fatalf("%v", err)
	}
}

func TestFactorChangesAreAuditedAndNeverCarryMaterial(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice")
	sid := s.Snapshot().Accounts["alice"].SID
	if err := s.AddPasskey(SessionRef{}, "alice", "203.0.113.9", e.pk("cred-1", "Laptop")); err != nil {
		t.Fatal(err)
	}
	if s.Snapshot().Accounts["alice"].SID != sid {
		t.Fatal("adding a factor must not end the sessions")
	}
	if err := s.RenamePasskey(SessionRef{}, "alice", "", CredentialID([]byte("cred-1")), "Work laptop"); err != nil {
		t.Fatal(err)
	}
	if s.Snapshot().Accounts["alice"].Passkeys[0].Name != "Work laptop" {
		t.Fatal("not renamed")
	}
	sec, _ := NewTOTPSecret()
	f, _ := NewTOTPFactor(sec, TOTPCode(sec, TOTPStep(e.clk.Now())), e.clk.Now())
	if _, err := s.SetTOTP(SessionRef{}, "alice", "", f); err != nil { // a replacement
		t.Fatal(err)
	}
	if s.Snapshot().Accounts["alice"].SID == sid {
		t.Fatal("replacing the authenticator must end the sessions")
	}
	if _, err := s.RemovePasskey(SessionRef{}, "alice", "", CredentialID([]byte("cred-1"))); err != nil {
		t.Fatal(err)
	}
	for name, n := range map[string]int{"factor_added": 2, "factor_renamed": 1, "factor_removed": 1} {
		if got := len(e.eventsNamed(name)); got != n {
			t.Errorf("%s: %d events, want %d", name, got, n)
		}
	}
	var all strings.Builder
	for _, ev := range e.events() {
		b, _ := json.Marshal(ev)
		all.Write(b)
	}
	for _, secret := range []string{string(sec), "pub-cred-1", TOTPBase32(sec)} {
		if strings.Contains(all.String(), secret) {
			t.Fatalf("the audit log holds key material %q", secret[:4])
		}
	}
	add := e.eventsNamed("factor_added")
	if add[0].Code != "passkey" || !contains(add[0].Detail, "name:Laptop") || !contains(add[0].Detail, "credential:"+CredentialID([]byte("cred-1"))) {
		t.Fatalf("%+v", add[0])
	}
	e.verifyChain()
}

func TestPasskeyLimitsAndDuplicates(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice")
	e.setupActive(s, "bob")
	if err := s.AddPasskey(SessionRef{}, "alice", "", e.pk("shared", "A")); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPasskey(SessionRef{}, "bob", "", e.pk("shared", "B")); !errors.Is(err, ErrCredentialUsed) {
		t.Fatalf("a credential of another account was registered: %v", err)
	}
	for i := 1; i < MaxPasskeys; i++ {
		if err := s.AddPasskey(SessionRef{}, "alice", "", e.pk(strings.Repeat("k", i), "K")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddPasskey(SessionRef{}, "alice", "", e.pk("one-too-many", "K")); !errors.Is(err, ErrTooManyPasskeys) {
		t.Fatalf("%v", err)
	}
}

func TestEndSessionsRevokingRecordsThePendingRevocations(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice")
	before := s.Snapshot().Accounts["alice"]
	self := Self("alice", "Alice", "203.0.113.9")
	if err := s.EndSessionsRevoking(self, "alice", "self", Revocations{Tokens: []string{"ci"}, Grants: []string{"g1"}}, e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	a := s.Snapshot().Accounts["alice"]
	if a.SID == before.SID || len(a.PendingRevocations.Tokens) != 1 || len(a.PendingRevocations.Grants) != 1 || !a.CredentialsValidAfter.Equal(e.clk.Now().UTC()) {
		t.Fatalf("%+v", a)
	}
	ev := e.eventsNamed("sessions_ended")[0]
	if ev.Reason != "self" || ev.Target != "" || !contains(ev.Detail, "tokens:ci") || !contains(ev.Detail, "grants:g1") {
		t.Fatalf("%+v", ev)
	}
	// without revocations it is the plain EndSessions
	if err := s.EndSessionsRevoking(self, "alice", "self", Revocations{}, e.clk.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestNoticesSeenClearsOnlyWhatWasShown(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice")
	if err := s.Unlock(rootActor, "alice", e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	shown := s.Snapshot().Accounts["alice"].Notices
	if len(shown) == 0 {
		t.Fatal("an unlock leaves a notice")
	}
	e.clk.Set(e.clk.Now().Add(time.Minute))
	if err := s.Disable(rootActor, "alice", nil, Revocations{}, e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Enable(rootActor, "alice", e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.NoticesSeen(SessionRef{}, "alice", "", shown[len(shown)-1].Time); err != nil {
		t.Fatal(err)
	}
	for _, n := range s.Snapshot().Accounts["alice"].Notices {
		if !n.Time.After(shown[len(shown)-1].Time) {
			t.Fatalf("a notice that was shown is still there: %+v", n)
		}
	}
	if len(s.Snapshot().Accounts["alice"].Notices) == 0 {
		t.Fatal("a notice that was not shown was cleared")
	}
	// nothing to clear writes nothing
	n := len(e.eventsNamed("account_notices_seen"))
	_ = s.NoticesSeen(SessionRef{}, "alice", "", e.clk.Now().Add(time.Hour))
	n2 := len(e.eventsNamed("account_notices_seen"))
	_ = s.NoticesSeen(SessionRef{}, "alice", "", e.clk.Now().Add(time.Hour))
	if len(e.eventsNamed("account_notices_seen")) != n2 || n2 != n+1 {
		t.Fatal("a second call with nothing to clear wrote an event")
	}
}

// A session that was ended while its request was being prepared makes no change: the writer checks it, for every self change that keeps
// the session going, and for the ones that do not.
func TestAStaleSessionMakesNoSelfChange(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice")
	if err := s.AddPasskey(SessionRef{}, "alice", "", e.pk("k1", "Key")); err != nil {
		t.Fatal(err)
	}
	stale := SessionRef{SID: s.Snapshot().Accounts["alice"].SID, Issued: e.clk.Now()}
	if err := s.EndSessions(Self("alice", "Alice", ""), "alice", "self", e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	before := s.Snapshot().Accounts["alice"]
	phc, _ := hashPassword("another long passphrase here")
	sec, _ := NewTOTPSecret()
	f, _ := NewTOTPFactor(sec, TOTPCode(sec, TOTPStep(e.clk.Now())), e.clk.Now())
	id := CredentialID([]byte("k1"))
	calls := map[string]error{
		"password": func() error { _, err := s.ChangePassword(stale, "alice", "", phc); return err }(),
		"totp":     func() error { _, err := s.SetTOTP(stale, "alice", "", f); return err }(),
		"rmtotp":   func() error { _, err := s.RemoveTOTP(stale, "alice", ""); return err }(),
		"add":      s.AddPasskey(stale, "alice", "", e.pk("k2", "Two")),
		"rename":   s.RenamePasskey(stale, "alice", "", id, "x"),
		"rmkey":    func() error { _, err := s.RemovePasskey(stale, "alice", "", id); return err }(),
		"notices":  nil,
	}
	for name, err := range calls {
		if name != "notices" && !errors.Is(err, ErrSessionEnded) {
			t.Errorf("%s: %v", name, err)
		}
	}
	after := s.Snapshot().Accounts["alice"]
	if after.Password != before.Password || after.SID != before.SID || len(after.Passkeys) != 1 || string(after.TOTP.Secret) == string(sec) {
		t.Fatal("a stale session changed the account")
	}
	// the current session may
	cur := SessionRef{SID: after.SID, Issued: e.clk.Now()}
	sid, err := s.ChangePassword(cur, "alice", "", phc)
	if err != nil || sid == "" || sid == after.SID {
		t.Fatalf("%q %v", sid, err)
	}
}

// In passkey_only only a passkey signs the account in: its last passkey stays even with an authenticator beside it.
func TestThePasskeyOfAPasskeyOnlyAccountStays(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice")
	if err := s.AddPasskey(SessionRef{}, "alice", "", e.pk("k1", "Key")); err != nil {
		t.Fatal(err)
	}
	if err := s.Counter(nil, func(st *State) error { st.Accounts["alice"].State = StatePasskeyOnly; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RemovePasskey(SessionRef{}, "alice", "", CredentialID([]byte("k1"))); !errors.Is(err, ErrLastFactor) {
		t.Fatalf("%v", err)
	}
	if _, err := s.RemoveTOTP(SessionRef{}, "alice", ""); err != nil {
		t.Fatalf("the authenticator does not sign a passkey_only account in, so it may go: %v", err)
	}
}
