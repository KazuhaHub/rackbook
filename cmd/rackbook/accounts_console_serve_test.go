//go:build !windows

package main

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/audit"
)

// Users and My account over the real parts the server is made of (design 5 and 12, piece 7): the account store, the audit log, the
// sign-in service, the role editor's write path and the console's endpoints, wired as serve wires them.

// browser is a client that keeps cookies by hand: the session cookie is Secure and __Host-, and the test server is not https.
type browser struct {
	t       *testing.T
	s       *stack
	cookies map[string]string
}

func (s *stack) browser() *browser { return &browser{t: s.t, s: s, cookies: map[string]string{}} }

func (b *browser) do(method, path string, body any, hdr ...string) (int, map[string]any, string) {
	b.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, b.s.srv.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	for n, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	for _, c := range res.Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return res.StatusCode, m, string(raw)
}

func (b *browser) admin(method, path string, body any) (int, map[string]any, string) {
	return b.do(method, path, body, "X-User", "boss@example.com")
}

// setup follows an invite link as a person would, and returns the TOTP secret they enrolled.
func (b *browser) setup(token, password string) []byte {
	b.t.Helper()
	if code, m, raw := b.do("POST", "/auth/local/setup/open", map[string]any{"token": token}); code != 200 {
		b.t.Fatalf("open: %d %s", code, raw)
	} else if m["kind"] != "invite" {
		b.t.Fatalf("%v", m)
	}
	code, m, raw := b.do("POST", "/auth/local/setup/totp", map[string]any{"token": token})
	if code != 200 {
		b.t.Fatalf("totp: %d %s", code, raw)
	}
	sec, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(m["secret"].(string))
	if err != nil {
		b.t.Fatal(err)
	}
	code, m, raw = b.do("POST", "/auth/local/setup/finish", map[string]any{
		"token": token, "password": password,
		"totp": map[string]any{"enrol": m["enrol"], "code": accounts.TOTPCode(sec, accounts.TOTPStep(time.Now()))},
	})
	if code != 200 || m["signedIn"] != true {
		b.t.Fatalf("finish: %d %s", code, raw)
	}
	return sec
}

func linkToken(m map[string]any) string {
	l, _ := m["link"].(map[string]any)
	u, _ := l["url"].(string)
	return u[strings.Index(u, "#")+1:]
}

func (s *stack) auditEvents(name string) []audit.Event {
	s.t.Helper()
	s.local.Tick()
	var out []audit.Event
	if err := s.log.EachEvent("", func(e audit.Event, _ string) bool {
		if e.Event == name {
			out = append(out, e)
		}
		return true
	}); err != nil {
		s.t.Fatal(err)
	}
	return out
}

// noTokens is a revoker for accounts that own no API token and no OAuth grant.
type noTokens struct{}

func (noTokens) Owned(string) ([]string, []string, error)     { return nil, nil, nil }
func (noTokens) TokenIDs([]string) (map[string]string, error) { return map[string]string{}, nil }
func (noTokens) RecordTokens(context.Context, []string) error { return nil }
func (noTokens) RevokeGrant(context.Context, string) error    { return nil }

func TestUsersAndMyAccountEndToEnd(t *testing.T) {
	s := newStack(t, stackOpts{})
	s.local.SetRevoker(noTokens{})
	const password = "a generated passphrase 4e9c1d77"
	boss := s.browser()

	// an invite with a role: the account, the role in rackbook.yml, and the link, once
	code, m, raw := boss.admin("POST", "/api/admin/accounts", map[string]any{"username": "dana", "name": "Dana", "role": "viewer"})
	if code != 201 || m["role"].(map[string]any)["assigned"] != true {
		t.Fatalf("invite: %d %s", code, raw)
	}
	token := linkToken(m)
	if token == "" {
		t.Fatal("no link")
	}
	if yml, _ := os.ReadFile(s.cfgPath); !strings.Contains(string(yml), `local:dana`) {
		t.Fatalf("the role was not committed:\n%s", yml)
	}

	// the person follows it
	dana := s.browser()
	secret := dana.setup(token, password)

	// My account: hers, with no secret in it
	code, m, raw = dana.do("GET", "/api/account/local", nil)
	if code != 200 || m["username"] != "dana" || m["hasPassword"] != true || m["totp"] == nil {
		t.Fatalf("%d %s", code, raw)
	}
	a := s.acct.Lookup("dana")
	for _, secretValue := range []string{a.Password, accounts.TOTPBase32(secret), string(a.SessionSecret), "$argon2"} {
		if strings.Contains(raw, secretValue) {
			t.Fatal("My account holds secret material")
		}
	}
	// she is a viewer: Users is not hers, and the endpoints refuse her whatever she names
	if code, _, _ := dana.do("GET", "/api/admin/accounts", nil); code != 403 {
		t.Fatalf("a viewer read the Users list: %d", code)
	}
	if code, _, _ := dana.do("POST", "/api/admin/accounts/ops/disable", map[string]any{}); code != 403 {
		t.Fatalf("a viewer disabled an account: %d", code)
	}
	if s.acct.Lookup("ops").State != accounts.StateActive {
		t.Fatal("ops changed")
	}

	// the list: states, roles, factors, no link
	code, m, raw = boss.admin("GET", "/api/admin/accounts", nil)
	if code != 200 || m["available"] != true || strings.Contains(raw, token) {
		t.Fatalf("%d %s", code, raw)
	}
	var row map[string]any
	for _, r := range m["accounts"].([]any) {
		if r.(map[string]any)["username"] == "dana" {
			row = r.(map[string]any)
		}
	}
	if row["state"] != "active" || row["role"] != "viewer" || row["roleEntry"] != true || row["totp"] != true || row["passkeys"] != float64(0) {
		t.Fatalf("%v", row)
	}

	// a new password ends the other sessions and keeps this one
	other := s.browser()
	other.cookies = copyMap(dana.cookies)
	code, _, raw = dana.do("POST", "/api/account/local/password", map[string]any{"password": "another generated passphrase 2b6f08a3"})
	if code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	if code, _, _ := dana.do("GET", "/api/account/local", nil); code != 200 {
		t.Fatalf("the session that changed the password did not continue: %d", code)
	}
	if code, _, _ := other.do("GET", "/api/account/local", nil); code == 200 {
		t.Fatal("another session survived a password change")
	}
	if code, m, _ := dana.do("POST", "/api/account/local/password", map[string]any{"password": "aaaaaaaaaaaaaaaaaa"}); code != 422 || m["error"] != "password_rules" || m["rule"] != "weak" {
		t.Fatalf("%d %v", code, m)
	}
	if code, m, _ := dana.do("DELETE", "/api/account/local/totp", nil); code != 409 || m["error"] != "last_factor" {
		t.Fatalf("the last factor was removed: %d %v", code, m)
	}

	// an administrator ends her sessions, disables, enables, resets
	if code, _, raw := boss.admin("POST", "/api/admin/accounts/dana/end-sessions", map[string]any{}); code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	if code, _, _ := dana.do("GET", "/api/account/local", nil); code == 200 {
		t.Fatal("a session survived an administrator ending it")
	}
	if code, m, raw := boss.admin("POST", "/api/admin/accounts/dana/disable", map[string]any{}); code != 200 || m["account"].(map[string]any)["state"] != "disabled" {
		t.Fatalf("%d %s", code, raw)
	}
	if code, m, _ := boss.admin("POST", "/api/admin/accounts/dana/disable", map[string]any{}); code != 409 || m["error"] != "bad_state" {
		t.Fatalf("%d %v", code, m)
	}
	if code, _, raw := boss.admin("POST", "/api/admin/accounts/dana/enable", map[string]any{}); code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	code, m, raw = boss.admin("POST", "/api/admin/accounts/dana/reset", map[string]any{"scope": "password"})
	if code != 200 || m["link"] == nil || m["account"].(map[string]any)["state"] != "reset_pending" {
		t.Fatalf("%d %s", code, raw)
	}
	resetToken := linkToken(m)

	// the audit log says who did what to whom, with the shared writer's change ids, and never a link
	byBoss := func(name string) audit.Event {
		evs := s.auditEvents(name)
		for _, e := range evs {
			if e.Target == "local:dana" && e.Identity == "boss@example.com" {
				return e
			}
		}
		t.Fatalf("no %s event by the administrator on dana: %+v", name, evs)
		return audit.Event{}
	}
	for _, name := range []string{"account_invited", "account_disabled", "account_enabled", "account_reset_issued", "sessions_ended"} {
		e := byBoss(name)
		if e.Method != "oidc" || !hasChangeID(e) {
			t.Errorf("%s: %+v", name, e)
		}
	}
	if e := byBoss("sessions_ended"); e.Reason != "admin" {
		t.Errorf("%+v", e)
	}
	if evs := s.auditEvents("password_changed"); len(evs) == 0 || evs[len(evs)-1].Identity != "local:dana" || evs[len(evs)-1].Target != "" {
		t.Errorf("%+v", evs)
	}
	for place, text := range s.everywhere() {
		for _, secretValue := range []string{token, resetToken, password, "another generated passphrase 2b6f08a3"} {
			if strings.Contains(text, secretValue) {
				t.Errorf("%s holds a link or a password", place)
			}
		}
	}
}

func hasChangeID(e audit.Event) bool {
	for _, d := range e.Detail {
		if strings.HasPrefix(d, "change:") {
			return true
		}
	}
	return false
}

func copyMap(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}
