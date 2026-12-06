//go:build !windows

package localauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/accountview"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/config"
)

// The console's side of local accounts (design 5, 12; piece 7): the administrators' operations, run by the code of the command line
// with the administrator as the actor, and My account. Everything is real but the clock and the people.

var aliceAdmin = accountview.Actor{Identity: "local:alice", Name: "Alice", Method: "local", Addr: "203.0.113.5"}
var ssoAdmin = accountview.Actor{Identity: "root@example.com", Name: "Root", Method: "oidc", Addr: "203.0.113.6"}

func tokenOf(l *accountview.Link) string {
	if l == nil {
		return ""
	}
	return l.URL[strings.Index(l.URL, "#")+1:]
}

// signedIn signs the person in and returns the browser.
func (e *env) signedIn(p *person) *browser {
	e.t.Helper()
	b := e.browser(addrA)
	if r := e.login1(b, p, goodPassword, e.code(p)); r.Status != 200 {
		e.t.Fatalf("sign-in: %d %s", r.Status, r.Body)
	}
	return b
}

// call runs a console method with the browser's cookies and takes back the cookies it set.
func (e *env) call(b *browser, f func(w http.ResponseWriter, r *http.Request) error) (*httptest.ResponseRecorder, error) {
	r := httptestRequest(b)
	r.RemoteAddr = b.addr + ":4000"
	w := httptest.NewRecorder()
	err := f(w, r)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	return w, err
}

func (e *env) mine(b *browser, name string) (accountview.Mine, error) {
	r := httptestRequest(b)
	return e.svc.Mine(r, name)
}

func errCode(err error) string {
	var ae *accountview.Error
	if errors.As(err, &ae) {
		return ae.Code
	}
	if err != nil {
		return "other:" + err.Error()
	}
	return ""
}

// ---- Users

func TestConsoleOperationsAreTheCommandLinesWithTheAdministratorAsActor(t *testing.T) {
	e := newEnv(t, envOpts{sso: true})
	e.addAccount("alice")
	e.rev.own("bob", []string{"ci"}, []string{"grant-1"})
	e.addAccount("bob")
	e.addAccount("carol")
	e.rev.own("carol", []string{"ci"}, []string{"grant-1"})

	// the invite
	inv := e.svc.AccountDo(aliceAdmin, accountview.Op{Cmd: "invite", Username: "dana", Name: "Dana"})
	if !inv.OK || inv.Link == nil || inv.Link.Kind != "invite" || inv.Account == nil || inv.Account.State != accounts.StateInvited || inv.Account.Pending == nil {
		t.Fatalf("%+v", inv)
	}
	tok := tokenOf(inv.Link)
	b := e.browser(addrB)
	if o := e.open(b, tok); o.Status != 200 {
		t.Fatalf("the link made on the console does not open: %d %s", o.Status, o.Body)
	}

	// the same operation by the command line on a twin gives the same account
	for _, c := range []struct {
		op    accountview.Op
		cli   AdminRequest
		check func(a *accounts.Account) string
	}{
		{accountview.Op{Cmd: "reset", Username: "bob", Scope: "password"}, AdminRequest{Cmd: "reset", Username: "carol", Scope: "password"},
			func(a *accounts.Account) string {
				return strings.Join([]string{a.State, a.Pending.Kind, a.Pending.Scope, yes(a.Password != ""), yes(a.TOTP != nil), yes(len(a.PendingRevocations.Tokens) == 0), a.Notices[len(a.Notices)-1].Kind}, "|")
			}},
	} {
		got := e.svc.AccountDo(aliceAdmin, c.op)
		if !got.OK || got.Link == nil || got.Link.Scope != "password" {
			t.Fatalf("%+v", got)
		}
		cli := e.svc.AdminEnv().Do(c.cli)
		if !cli.OK {
			t.Fatalf("%+v", cli)
		}
		if a, b := c.check(e.store.Lookup("bob")), c.check(e.store.Lookup("carol")); a != b {
			t.Fatalf("the console and the command line differ:\n  console %s\n  cli     %s", a, b)
		}
		// both revoked what the account owned
		if got.Revoked == nil || got.Revoked.Tokens != 1 || got.Revoked.Grants != 1 || got.Revoked.Pending {
			t.Fatalf("revoked: %+v", got.Revoked)
		}
		if cli.Revoked == nil || cli.Revoked.Tokens != got.Revoked.Tokens || cli.Revoked.Grants != got.Revoked.Grants {
			t.Fatalf("the command line revoked %+v", cli.Revoked)
		}
	}

	// the events: the administrator is the identity and the method says how, the account is the target, a change id is carried
	var seen = map[string]bool{}
	for _, ev := range e.events("") {
		switch ev.Event {
		case "account_invited":
			if ev.Target != "local:dana" {
				continue
			}
			if ev.Identity != "local:alice" || ev.Method != "local" || ev.Target != "local:dana" || ev.Addr != "203.0.113.5" || !hasChange(ev) {
				t.Fatalf("%+v", ev)
			}
			seen[ev.Event] = true
		case "account_reset_issued":
			if ev.Target == "local:bob" {
				if ev.Identity != "local:alice" || ev.Method != "local" || ev.Code != "password" || !hasChange(ev) {
					t.Fatalf("%+v", ev)
				}
				seen[ev.Event] = true
			}
		}
	}
	if !seen["account_invited"] || !seen["account_reset_issued"] {
		t.Fatalf("events missing: %v", seen)
	}
}

func yes(b bool) string {
	if b {
		return "y"
	}
	return "n"
}

func hasChange(ev audit.Event) bool {
	for _, d := range ev.Detail {
		if strings.HasPrefix(d, "change:") {
			return true
		}
	}
	return false
}

// configWith is the test configuration with these lines under auth.roles (the admin list, say).
func configWith(t *testing.T, roleLines string) *config.Config {
	t.Helper()
	y := "collections:\n  a: {file: a.yml, schema: s.json}\nauth:\n  roles:\n    " + roleLines + "\n    editor: [\"local:bob\"]\n    viewer: [\"local:*\"]\n"
	c, err := config.Parse([]byte(y), "/r/rackbook.yml")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestConsoleDisableEnableRemoveUnlockEndSessions(t *testing.T) {
	e := newEnv(t, envOpts{sso: true})
	alice := e.addAccount("alice")
	bob := e.addAccount("bob")
	e.rev.own("bob", []string{"ci"}, nil)
	bobSession := e.signedIn(bob)
	_ = alice

	// end sessions: bob's cookie dies
	if r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "end-sessions", Username: "bob"}); !r.OK {
		t.Fatalf("%+v", r)
	}
	if _, err := e.mine(bobSession, "bob"); errCode(err) != "local_only" {
		t.Fatalf("a session survived: %v", err)
	}
	ev := last(e.events("sessions_ended"))
	if ev.Reason != "admin" || ev.Target != "local:bob" || ev.Identity != "root@example.com" || ev.Method != "oidc" {
		t.Fatalf("%+v", ev)
	}

	// disable revokes the token, enable brings the account back
	d := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "disable", Username: "bob"})
	if !d.OK || d.Account.State != accounts.StateDisabled || d.Revoked == nil || d.Revoked.Tokens != 1 {
		t.Fatalf("%+v", d)
	}
	if ev := last(e.events("account_disabled")); ev.Target != "local:bob" || ev.Identity != "root@example.com" {
		t.Fatalf("%+v", ev)
	}
	if r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "disable", Username: "bob"}); r.OK || r.Code != "bad_state" {
		t.Fatalf("disabling twice: %+v", r)
	}
	en := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "enable", Username: "bob"})
	if !en.OK || en.Account.State != accounts.StateActive {
		t.Fatalf("%+v", en)
	}

	// unlock
	e.store.Counter(nil, func(st *accounts.State) error { st.Accounts["bob"].ConsecutiveFailures = 4; return nil })
	if r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "unlock", Username: "bob"}); !r.OK {
		t.Fatalf("%+v", r)
	}
	if e.store.Lookup("bob").ConsecutiveFailures != 0 {
		t.Fatal("the counters are still there")
	}
	if ev := last(e.events("account_unlocked")); ev.Target != "local:bob" {
		t.Fatalf("%+v", ev)
	}

	// remove leaves a tombstone, and the name stays used
	rm := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "remove", Username: "bob"})
	if !rm.OK || rm.Account.State != accounts.StateRemoved {
		t.Fatalf("%+v", rm)
	}
	if r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "invite", Username: "bob"}); r.OK || r.Code != "username_used" {
		t.Fatalf("a removed name was invited again: %+v", r)
	}
	if ev := last(e.events("account_removed")); ev.Target != "local:bob" {
		t.Fatalf("%+v", ev)
	}
	// unknown account and operation
	if r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "disable", Username: "nobody"}); r.OK || r.Code != "no_such_account" {
		t.Fatalf("%+v", r)
	}
	if r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "recover", Username: "bob"}); r.OK {
		t.Fatal("recover is the command line's alone")
	}
}

func last(evs []audit.Event) audit.Event {
	if len(evs) == 0 {
		return audit.Event{}
	}
	return evs[len(evs)-1]
}

func TestConsoleRefusesYourselfAndTheLastAdministrator(t *testing.T) {
	// no single sign-on: local accounts are the only way in as an administrator
	e := newEnv(t, envOpts{})
	e.addAccount("alice")
	e.addAccount("bob")
	for _, cmd := range []string{"disable", "remove", "reset"} {
		r := e.svc.AccountDo(aliceAdmin, accountview.Op{Cmd: cmd, Username: "alice", Scope: "all"})
		if r.OK || r.Code != "not_yourself" {
			t.Fatalf("%s on yourself: %+v", cmd, r)
		}
	}
	if a := e.store.Lookup("alice"); a.State != accounts.StateActive || a.Password == "" {
		t.Fatalf("a refused operation changed the account: %+v", a)
	}
	// another administrator (an SSO one) may not take the last local administrator away: nobody could sign in as an administrator
	for _, cmd := range []string{"disable", "remove", "reset"} {
		r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: cmd, Username: "alice", Scope: "all"})
		if r.OK || r.Code != "last_local_admin" {
			t.Fatalf("%s of the last local administrator: %+v", cmd, r)
		}
	}
	// a second administrator makes it allowed
	e.cfg.Store(configWith(t, "admin: [\"local:alice\", \"local:bob\"]"))
	if r := e.svc.AccountDo(aliceAdmin, accountview.Op{Cmd: "disable", Username: "bob"}); !r.OK {
		t.Fatalf("%+v", r)
	}
	// and now alice is the last one again
	if r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "remove", Username: "alice"}); r.OK || r.Code != "last_local_admin" {
		t.Fatalf("%+v", r)
	}
	// the refusals wrote no event
	for _, n := range []string{"account_removed", "account_reset_issued"} {
		if len(e.events(n)) != 0 {
			t.Fatalf("a refused %s left an event", n)
		}
	}
}

func TestPendingRevocationsAreShownAndRetried(t *testing.T) {
	e := newEnv(t, envOpts{sso: true})
	e.addAccount("alice")
	e.addAccount("bob")
	rv := &failingRevoker{fakeRevoker: e.rev}
	e.svc.SetRevoker(rv)
	e.rev.own("bob", []string{"ci"}, []string{"grant-1"})
	rv.fail = true

	d := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "disable", Username: "bob"})
	if !d.OK || d.Revoked == nil || !d.Revoked.Pending || d.Account.Revocations.Empty() {
		t.Fatalf("a revocation that could not be made must stay pending and be shown: %+v", d)
	}
	var row accountview.Row
	for _, r := range e.svc.AccountList("").Accounts {
		if r.Username == "bob" {
			row = r
		}
	}
	if !row.Revocations.All || row.State != accounts.StateDisabled {
		t.Fatalf("the list does not show the pending revocation: %+v", row)
	}
	// enable is refused while they are pending
	if r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "enable", Username: "bob"}); r.OK || r.Code != "revocations_pending" {
		t.Fatalf("%+v", r)
	}
	// the retry fails while it is down, and succeeds when it is back
	if r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "revocations", Username: "bob"}); r.OK || r.Code != "revocations_failed" || !r.Revoked.Pending {
		t.Fatalf("%+v", r)
	}
	rv.fail = false
	r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "revocations", Username: "bob"})
	if !r.OK || r.Revoked.Pending || r.Revoked.Tokens != 1 || r.Revoked.Grants != 1 || !r.Account.Revocations.Empty() {
		t.Fatalf("%+v", r)
	}
	if !e.store.IsRevoked(accounts.KindToken, "id-ci") || !e.store.IsRevoked(accounts.KindGrant, "grant-1") {
		t.Fatal("the token or the grant is not on the store's revocation list")
	}
	if r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "enable", Username: "bob"}); !r.OK {
		t.Fatalf("%+v", r)
	}
	// a server whose revoker is not set cannot retry
	e.svc.SetRevoker(nil)
	if r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "revocations", Username: "bob"}); r.OK || r.Code != "no_revoker" {
		t.Fatalf("%+v", r)
	}
}

func TestResetRevokesTokensAndGrantsAndEndsSessions(t *testing.T) {
	e := newEnv(t, envOpts{sso: true})
	e.addAccount("alice")
	bob := e.addAccount("bob")
	e.rev.own("bob", []string{"ci", "deploy"}, []string{"grant-9"})
	b := e.signedIn(bob)
	r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "reset", Username: "bob", Scope: "all"})
	if !r.OK || r.Revoked.Tokens != 2 || r.Revoked.Grants != 1 || r.Account.State != accounts.StateResetPending {
		t.Fatalf("%+v", r)
	}
	if _, err := e.mine(b, "bob"); errCode(err) != "local_only" {
		t.Fatal("the session of a reset account must end")
	}
	ev := last(e.events("account_reset_issued"))
	if !contains(ev.Detail, "tokens:*,ci,deploy") && !contains(ev.Detail, "tokens:ci,deploy,*") && !strings.Contains(strings.Join(ev.Detail, ";"), "tokens:") {
		t.Fatalf("the event does not list the revocations: %+v", ev.Detail)
	}
}

// ---- links and secrets

type captureLog struct{ bytes.Buffer }

func TestLinksAreShownOnceAndNeverLoggedRecordedOrListed(t *testing.T) {
	var logs captureLog
	e := newEnv(t, envOpts{sso: true, mutate: func(o *Options) {
		o.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}})
	e.addAccount("alice")
	e.addAccount("bob")
	inv := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "invite", Username: "dana", Name: "Dana"})
	rst := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "reset", Username: "bob", Scope: "second_factor"})
	tokens := []string{tokenOf(inv.Link), tokenOf(rst.Link)}
	if tokens[0] == "" || tokens[1] == "" || tokens[0] == tokens[1] {
		t.Fatal("no links")
	}
	// the list, read afterwards, has no link and no token; neither has the row an operation returns
	list, _ := json.Marshal(e.svc.AccountList(""))
	row, _ := json.Marshal(inv.Account)
	resJSON, _ := json.Marshal(rst)
	e.svc.Tick()
	// everything on disk (the audit log, the encrypted store) and the logs
	files := map[string][]byte{"logs": logs.Bytes(), "list": list, "row": row}
	_ = filepath.Walk(e.dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			if b, rerr := os.ReadFile(p); rerr == nil {
				files[p] = b
			}
		}
		return nil
	})
	for _, tok := range tokens {
		for name, b := range files {
			if bytes.Contains(b, []byte(tok)) {
				t.Errorf("the link token is in %s", name)
			}
		}
	}
	// the result of the operation is where the link is, and nowhere else: it is for the one who made it
	if !strings.Contains(string(resJSON), tokens[1]) {
		t.Fatal("the link is not in the operation's own answer")
	}
	// what the store keeps is the hash
	a := e.store.Lookup("dana")
	if len(a.Pending.TokenHash) != 32 {
		t.Fatal("the store holds something other than the hash")
	}
}

// ---- My account

func TestMineShowsTheAccountAndNeverItsSecrets(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.addAccount("alice")
	b := e.signedIn(alice)
	if err := e.store.AddPasskey(accounts.SessionRef{}, "alice", "", accounts.Passkey{ID: []byte("cred-id-1"), PublicKey: []byte("PUBLIC-KEY-MATERIAL"), UserHandle: []byte("h"), Name: "Laptop", Added: e.clk.Now()}); err != nil {
		t.Fatal(err)
	}
	m, err := e.mine(b, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if m.Username != "alice" || !m.HasPassword || m.TOTP == nil || len(m.Passkeys) != 1 || m.Passkeys[0].Name != "Laptop" || m.Session.Factor != "totp" || !m.Session.Recent || m.MinLength != 12 || m.MaxPasskeys != 10 {
		t.Fatalf("%+v", m)
	}
	if m.LastLogin == nil {
		t.Fatal("no last sign-in")
	}
	raw, _ := json.Marshal(m)
	a := e.store.Lookup("alice")
	for _, secret := range []string{a.Password, "PUBLIC-KEY-MATERIAL", accounts.TOTPBase32(a.TOTP.Secret), string(a.TOTP.Secret), "$argon2", string(a.SessionSecret)} {
		if secret != "" && strings.Contains(string(raw), secret) {
			t.Fatalf("My account holds secret material %q", secret[:4])
		}
	}
	// somebody else's account is not reachable by naming it
	if _, err := e.mine(b, "bob"); errCode(err) != "local_only" {
		t.Fatalf("%v", err)
	}
	// nor without a session
	if _, err := e.svc.Mine(httptest.NewRequest("GET", "/", nil), "alice"); errCode(err) != "local_only" {
		t.Fatalf("%v", err)
	}
}

func TestMineWarningsAndNotices(t *testing.T) {
	e := newEnv(t, envOpts{sso: true})
	e.addAccount("alice")
	bob := e.addAccount("bob")
	b := e.signedIn(bob)
	m, _ := e.mine(b, "bob")
	if !contains(m.Warnings, "one_factor") {
		t.Fatalf("a single second factor is a warning: %v", m.Warnings)
	}
	if r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "unlock", Username: "bob"}); !r.OK {
		t.Fatalf("%+v", r)
	}
	m, _ = e.mine(b, "bob")
	if len(m.Notices) != 1 || m.Notices[0].Kind != "unlocked" || m.Notices[0].By != "root@example.com" {
		t.Fatalf("%+v", m.Notices)
	}
	if err := e.svc.NoticesSeen(httptestRequest(b), "bob", m.Notices[0].Time); err != nil {
		t.Fatal(err)
	}
	if m, _ = e.mine(b, "bob"); len(m.Notices) != 0 {
		t.Fatalf("a notice that was shown is still there: %+v", m.Notices)
	}
}

func TestChangingThePasswordEndsOtherSessionsAndKeepsThisOne(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.addAccount("alice")
	here, elsewhere := e.signedIn(alice), e.signedIn(alice)
	before, _ := e.mine(here, "alice")

	// the rules: weak and common passwords are refused with the rule, nothing changes
	for pw, rule := range map[string]string{"aaaaaaaaaaaaaaaa": "weak", "password1234": "common", "short": "too_short"} {
		_, err := e.call(here, func(w http.ResponseWriter, r *http.Request) error { return e.svc.ChangePassword(w, r, "alice", pw) })
		var ae *accountview.Error
		if !errors.As(err, &ae) || ae.Code != "password_rules" || ae.Extra["rule"] == nil {
			t.Fatalf("%q: %v", pw, err)
		}
		if got := ae.Extra["rule"]; got != rule {
			t.Errorf("%q is refused with rule %v, want %s", pw, got, rule)
		}
	}
	if len(e.events("password_changed")) != 0 {
		t.Fatal("a refused password change left an event")
	}

	const next = "a fresh passphrase for the ledger 2026"
	w, err := e.call(here, func(w http.ResponseWriter, r *http.Request) error { return e.svc.ChangePassword(w, r, "alice", next) })
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Result().Cookies()) == 0 {
		t.Fatal("the browser that changed the password was not given a session again")
	}
	after, err := e.mine(here, "alice")
	if err != nil {
		t.Fatalf("this session did not continue: %v", err)
	}
	if !after.Session.AuthAt.Equal(before.Session.AuthAt) {
		t.Fatalf("the time of the authentication moved: %v -> %v", before.Session.AuthAt, after.Session.AuthAt)
	}
	if _, err := e.mine(elsewhere, "alice"); errCode(err) != "local_only" {
		t.Fatalf("another session survived a password change: %v", err)
	}
	// the new password signs in, the old does not
	b := e.browser(addrB)
	if r := e.login1(b, alice, goodPassword, e.code(alice)); r.Status == 200 {
		t.Fatal("the old password still signs in")
	}
	if r := e.login1(b, alice, next, e.code(alice)); r.Status != 200 {
		t.Fatalf("the new password does not sign in: %d %s", r.Status, r.Body)
	}
	ev := last(e.events("password_changed"))
	if ev.Identity != "local:alice" || ev.Method != "local" || ev.Target != "" {
		t.Fatalf("%+v", ev)
	}
	for _, evl := range e.events("") {
		raw, _ := json.Marshal(evl)
		if strings.Contains(string(raw), next) || strings.Contains(string(raw), "argon2") {
			t.Fatal("the audit log holds the password or its hash")
		}
	}
}

func TestReplacingTheAuthenticatorAndTheLastFactorRule(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.addAccount("alice")
	b := e.signedIn(alice)

	// the last factor cannot go
	_, err := e.call(b, func(w http.ResponseWriter, r *http.Request) error { return e.svc.RemoveTOTP(w, r, "alice") })
	if errCode(err) != "last_factor" {
		t.Fatalf("%v", err)
	}
	// a new authenticator replaces the old: the begin shows the secret once, the finish needs a code of it
	en, err := e.svc.BeginTOTP(httptestRequest(b), "alice")
	if err != nil || en.Secret == "" || en.Enrol == "" || !strings.HasPrefix(en.URI, "otpauth://totp/") {
		t.Fatalf("%v %+v", err, en)
	}
	sec, _ := decodeBase32(en.Secret)
	e.clk.Advance(31 * time.Second)
	_, err = e.call(b, func(w http.ResponseWriter, r *http.Request) error {
		return e.svc.FinishTOTP(w, r, "alice", en.Enrol, "000000")
	})
	if errCode(err) != "bad_code" {
		t.Fatalf("a wrong code confirmed an authenticator: %v", err)
	}
	_, err = e.call(b, func(w http.ResponseWriter, r *http.Request) error {
		return e.svc.FinishTOTP(w, r, "alice", en.Enrol, accounts.TOTPCode(sec, accounts.TOTPStep(e.clk.Now())))
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.mine(b, "alice"); err != nil {
		t.Fatalf("the session did not continue: %v", err)
	}
	if string(e.store.Lookup("alice").TOTP.Secret) != string(sec) {
		t.Fatal("the authenticator was not replaced")
	}
	// a token of another account's enrolment, or of nobody's, is no good
	if _, err := e.call(b, func(w http.ResponseWriter, r *http.Request) error {
		return e.svc.FinishTOTP(w, r, "alice", "junk", "123456")
	}); errCode(err) != "bad_code" {
		t.Fatalf("%v", err)
	}
	// with a passkey beside it the authenticator may go
	if err := e.store.AddPasskey(accounts.SessionRef{}, "alice", "", accounts.Passkey{ID: []byte("k1"), PublicKey: []byte("p"), UserHandle: []byte("h"), Name: "Key", Added: e.clk.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.call(b, func(w http.ResponseWriter, r *http.Request) error { return e.svc.RemoveTOTP(w, r, "alice") }); err != nil {
		t.Fatal(err)
	}
	// and the passkey is now the last
	id := accounts.CredentialID([]byte("k1"))
	if _, err := e.call(b, func(w http.ResponseWriter, r *http.Request) error { return e.svc.RemovePasskey(w, r, "alice", id) }); errCode(err) != "last_factor" {
		t.Fatalf("%v", err)
	}
	if err := e.svc.RenamePasskey(httptestRequest(b), "alice", id, "Work key"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RenamePasskey(httptestRequest(b), "alice", id, "  "); errCode(err) != "bad_name" {
		t.Fatalf("%v", err)
	}
	if err := e.svc.RenamePasskey(httptestRequest(b), "alice", "nope", "x"); errCode(err) != "no_such_factor" {
		t.Fatalf("%v", err)
	}
	if got := e.store.Lookup("alice").Passkeys[0].Name; got != "Work key" {
		t.Fatalf("%q", got)
	}
}

func TestPasskeyRegistrationNeedsARealAttestation(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.addAccount("alice")
	b := e.signedIn(alice)
	begin, err := e.svc.BeginPasskey(httptestRequest(b), "alice")
	if err != nil || begin.Ceremony == "" {
		t.Fatalf("%v", err)
	}
	var opts map[string]any
	if json.Unmarshal(begin.Options, &opts) != nil || opts["publicKey"] == nil {
		t.Fatalf("the options are not a credential creation: %s", begin.Options)
	}
	if err := e.svc.FinishPasskey(httptestRequest(b), "alice", begin.Ceremony, json.RawMessage(`{"id":"x"}`), "Phone"); errCode(err) != "passkey_failed" {
		t.Fatalf("%v", err)
	}
	if len(e.store.Lookup("alice").Passkeys) != 0 {
		t.Fatal("a junk attestation was stored")
	}
}

func TestSignOutEverywhereEndsEverySessionAndCanRevoke(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.addAccount("alice")
	e.addAccount("bob")
	e.rev.own("alice", []string{"ci"}, []string{"grant-1"})
	e.rev.own("bob", []string{"theirs"}, nil)
	here, elsewhere := e.signedIn(alice), e.signedIn(alice)
	m, _ := e.mine(here, "alice")
	if len(m.Tokens) != 1 || m.Tokens[0] != "ci" || len(m.Grants) != 1 {
		t.Fatalf("the list of what can be revoked: %+v %+v", m.Tokens, m.Grants)
	}
	w, err := e.call(here, func(w http.ResponseWriter, r *http.Request) error {
		out, err := e.svc.EndMySessions(w, r, "alice", true)
		if err == nil && (out.Revoked == nil || out.Revoked.Tokens != 1 || out.Revoked.Grants != 1 || out.Revoked.Pending) {
			t.Errorf("%+v", out.Revoked)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = w
	for _, b := range []*browser{here, elsewhere} {
		if _, err := e.mine(b, "alice"); errCode(err) != "local_only" {
			t.Fatalf("a session survived: %v", err)
		}
	}
	if !e.store.IsRevoked(accounts.KindToken, "id-ci") || e.store.IsRevoked(accounts.KindToken, "id-theirs") {
		t.Fatal("the revocation list is wrong")
	}
	ev := last(e.events("sessions_ended"))
	if ev.Reason != "self" || ev.Identity != "local:alice" || ev.Target != "" || !strings.Contains(strings.Join(ev.Detail, ";"), "tokens:") {
		t.Fatalf("%+v", ev)
	}
	// without revoking, the tokens stay
	again := e.signedIn(alice)
	e.rev.own("alice", []string{"second"}, nil)
	if _, err := e.call(again, func(w http.ResponseWriter, r *http.Request) error {
		_, err := e.svc.EndMySessions(w, r, "alice", false)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if e.store.IsRevoked(accounts.KindToken, "id-second") {
		t.Fatal("a token was revoked that was not asked for")
	}
}

func TestAnAccountCannotActOnAnotherOrWithoutASession(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.addAccount("alice")
	e.addAccount("bob")
	b := e.signedIn(alice)
	bobBefore := e.store.Lookup("bob")
	checks := []func() error{
		func() error {
			_, err := e.svc.EndMySessions(httptest.NewRecorder(), httptestRequest(b), "bob", true)
			return err
		},
		func() error {
			return e.svc.ChangePassword(httptest.NewRecorder(), httptestRequest(b), "bob", "another long passphrase 99")
		},
		func() error { return e.svc.RemoveTOTP(httptest.NewRecorder(), httptestRequest(b), "bob") },
		func() error { return e.svc.RemovePasskey(httptest.NewRecorder(), httptestRequest(b), "bob", "x") },
		func() error { return e.svc.RenamePasskey(httptestRequest(b), "bob", "x", "x") },
		func() error { return e.svc.NoticesSeen(httptestRequest(b), "bob", time.Time{}) },
		func() error { _, err := e.svc.BeginTOTP(httptestRequest(b), "bob"); return err },
		func() error { _, err := e.svc.BeginPasskey(httptestRequest(b), "bob"); return err },
	}
	for i, c := range checks {
		if code := errCode(c()); code != "local_only" {
			t.Errorf("check %d: %q", i, code)
		}
	}
	// no session at all
	nobody := httptest.NewRequest("POST", "/", nil)
	if err := e.svc.ChangePassword(httptest.NewRecorder(), nobody, "alice", "another long passphrase 99"); errCode(err) != "local_only" {
		t.Fatalf("%v", err)
	}
	if after := e.store.Lookup("bob"); after.Password != bobBefore.Password || after.SID != bobBefore.SID || after.TOTP == nil {
		t.Fatal("bob's account changed")
	}
}

// ---- the sign-in path

// The sign-in path holds no name-dependent I/O of the console: the files of the sign-in (and of the CAPTCHA, the throttle, the
// counters) do not call the console's operations or the role lists (8.8, Non-interference). The piece 5 trace tests, which run on
// every package test, hold the behaviour itself.
func TestTheSignInPathDoesNotReachTheConsole(t *testing.T) {
	for _, f := range []string{"signin.go", "reserve.go", "tables.go", "aggregate.go", "captcha.go", "captchasets.go", "reauth.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{"AccountDo", "AccountList", "staticRole", "rolesedit", "ConsoleGuard", "consoleGuard", "EndSessionsRevoking", "NoticesSeen", "accountview"} {
			if bytes.Contains(b, []byte(banned)) {
				t.Errorf("%s mentions %s", f, banned)
			}
		}
	}
}

// The browser that changed the password keeps its session's start (the absolute lifetime does not begin again), and no sign-in is recorded.
func TestReissuedSessionKeepsItsStartAndRecordsNoSignIn(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.addAccount("alice")
	b := e.signedIn(alice)
	before, _ := e.mine(b, "alice")
	logins := len(e.events("login"))
	e.clk.Advance(5 * time.Minute)
	if _, err := e.call(b, func(w http.ResponseWriter, r *http.Request) error {
		return e.svc.ChangePassword(w, r, "alice", "a fresh passphrase for the ledger 2026")
	}); err != nil {
		t.Fatal(err)
	}
	after, err := e.mine(b, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if !after.Session.Issued.Equal(before.Session.Issued) || !after.Session.AuthAt.Equal(before.Session.AuthAt) {
		t.Fatalf("issued %v -> %v, authAt %v -> %v", before.Session.Issued, after.Session.Issued, before.Session.AuthAt, after.Session.AuthAt)
	}
	if got := len(e.events("login")); got != logins {
		t.Fatalf("a re-issued session recorded %d sign-ins", got-logins)
	}
}

// Sessions ended between the change and the cookie: nothing is issued, and the cookie is cleared.
func TestNothingIsIssuedToASessionEndedAfterTheChange(t *testing.T) {
	e := newEnv(t, envOpts{sso: true})
	alice := e.addAccount("alice")
	b := e.signedIn(alice)
	info, err := e.svc.selfInfo(httptestRequest(b), "alice")
	if err != nil {
		t.Fatal(err)
	}
	sid, err := e.store.RemovePasskey(e.svc.ref(httptestRequest(b), info), "alice", "", "none")
	if err == nil {
		t.Fatalf("%q", sid)
	}
	phc, _ := e.svc.hasher.Hash(context.Background(), accounts.ClassNormal, "a fresh passphrase for the ledger 2026")
	sid, err = e.store.ChangePassword(e.svc.ref(httptestRequest(b), info), "alice", "", phc)
	if err != nil {
		t.Fatal(err)
	}
	// an administrator ends the sessions before the cookie is issued
	if r := e.svc.AccountDo(ssoAdmin, accountview.Op{Cmd: "end-sessions", Username: "alice"}); !r.OK {
		t.Fatalf("%+v", r)
	}
	w := httptest.NewRecorder()
	rerr := e.svc.reissue(w, httptestRequest(b), info, sid)
	if errCode(rerr) != "changed_signed_out" {
		t.Fatalf("%v", rerr)
	}
	for _, c := range w.Result().Cookies() {
		if c.MaxAge >= 0 && c.Value != "" {
			t.Fatalf("a session cookie was issued after the sessions ended: %s", c.Name)
		}
	}
	// and a session that began before the end cannot change anything afterwards
	if _, err := e.store.ChangePassword(e.svc.ref(httptestRequest(b), info), "alice", "", phc); !errors.Is(err, accounts.ErrSessionEnded) {
		t.Fatalf("%v", err)
	}
}

func TestPasskeyNamesAreCleaned(t *testing.T) {
	for in, want := range map[string]string{
		"  Work laptop  ":             "Work laptop",
		"a\u202eevil\u202c":           "aevil",
		"zero\u200bwidth\u2060joined": "zerowidthjoined",
		"bell\x07\x1b[31mred":         "bell[31mred",
		"c1\u0085\u009fcontrols":      "c1controls",
		"line\u2028break":             "linebreak",
		"iso\u2066late\u2069":         "isolate",
		strings.Repeat("长", 100):      strings.Repeat("长", 60),
		"\u202e\u200b  ":              "",
	} {
		if got := cleanKeyName(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestTheLastWorkingFactorOfAPasskeyOnlyAccountStays(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.addAccount("alice")
	b := e.signedIn(alice)
	if err := e.store.AddPasskey(accounts.SessionRef{}, "alice", "", accounts.Passkey{ID: []byte("k1"), PublicKey: []byte("p"), UserHandle: []byte("h"), Name: "Key", Added: e.clk.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.Counter(nil, func(st *accounts.State) error { st.Accounts["alice"].State = accounts.StatePasskeyOnly; return nil }); err != nil {
		t.Fatal(err)
	}
	_, err := e.call(b, func(w http.ResponseWriter, r *http.Request) error {
		return e.svc.RemovePasskey(w, r, "alice", accounts.CredentialID([]byte("k1")))
	})
	if errCode(err) != "last_factor" {
		t.Fatalf("%v", err)
	}
}

// The last local administrator under sso_only, restricted after failures (and the same for anyone restricted): changing the password keeps
// the network the holder is on, so they can sign in again from there, and forgets the network somebody else made known (Mallory's), which
// would otherwise let that person push the account to passkey_only again.
func TestARestrictedHolderCanSignInFromTheCurrentNetworkAfterAPasswordChange(t *testing.T) {
	e := newEnv(t, envOpts{sso: true, auth: "  login: {sso_only: true}\n"})
	alice := e.addAccount("alice")
	b := e.signedIn(alice)
	rq := httptestRequest(b)
	rq.RemoteAddr = b.addr + ":4000"
	here, _ := e.svc.where(rq)
	const mallory = "192.0.2.0"
	if err := e.store.Counter(nil, func(st *accounts.State) error {
		a := st.Accounts["alice"]
		a.State = accounts.StateRestricted
		a.GoodBuckets = []accounts.GoodBucket{{Bucket: mallory, Last: e.clk.Now()}, {Bucket: here, Last: e.clk.Now()}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !e.svc.LocalAdminExists() {
		t.Fatal("a restricted administrator is still the local administrator")
	}
	const next = "a fresh passphrase for the ledger 2026"
	if _, err := e.call(b, func(w http.ResponseWriter, r *http.Request) error { return e.svc.ChangePassword(w, r, "alice", next) }); err != nil {
		t.Fatal(err)
	}
	a := e.store.Lookup("alice")
	if len(a.GoodBuckets) != 1 || a.GoodBuckets[0].Bucket != here || a.State != accounts.StateRestricted || !e.svc.LocalAdminExists() {
		t.Fatalf("%+v", a)
	}
	// from the network that used to be known, it does not
	mal := e.browser("192.0.2.77")
	if r := e.login1(mal, alice, next, e.code(alice)); r.Status == 200 {
		t.Fatal("the network somebody else made known still signs a restricted account in")
	}
	// from the network the holder is on, the restricted account still signs in
	in := e.browser(addrA)
	if r := e.login1(in, alice, next, e.code(alice)); r.Status != 200 {
		t.Fatalf("a restricted holder cannot sign in from the current network: %d %s", r.Status, r.Body)
	}
}

// A restricted holder with no passkey, on a network the account does not know: the change that would lock them out is refused with its own
// code, and the page is told that signing out everywhere would leave only a passkey or an Unlock. From a known network both are fine.
func TestARestrictedHolderOnAnUnknownNetworkIsNotLockedOutByTheirOwnChange(t *testing.T) {
	e := newEnv(t, envOpts{})
	alice := e.addAccount("alice")
	b := e.signedIn(alice)
	rq := httptestRequest(b)
	rq.RemoteAddr = b.addr + ":4000"
	here, _ := e.svc.where(rq)
	seed := func(buckets ...string) {
		if err := e.store.Counter(nil, func(st *accounts.State) error {
			a := st.Accounts["alice"]
			a.State = accounts.StateRestricted
			a.GoodBuckets = nil
			for _, g := range buckets {
				a.GoodBuckets = append(a.GoodBuckets, accounts.GoodBucket{Bucket: g, Last: e.clk.Now()})
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	mine := func() accountview.Mine {
		m, err := e.svc.Mine(rq, "alice")
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	seed("192.0.2.0")
	if !mine().SignOutLocksOut {
		t.Fatal("the page is not warned")
	}
	_, err := e.call(b, func(w http.ResponseWriter, r *http.Request) error {
		return e.svc.ChangePassword(w, r, "alice", "a fresh passphrase for the ledger 2026")
	})
	if errCode(err) != "unknown_network_locks_out" {
		t.Fatalf("%v", err)
	}
	seed(here)
	if mine().SignOutLocksOut {
		t.Fatal("warned on a known network")
	}
	if _, err := e.call(b, func(w http.ResponseWriter, r *http.Request) error {
		return e.svc.ChangePassword(w, r, "alice", "a fresh passphrase for the ledger 2026")
	}); err != nil {
		t.Fatal(err)
	}
}
