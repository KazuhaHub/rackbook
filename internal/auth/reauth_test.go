package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type recentStub struct {
	fakeSessions
	recent bool
}

func (r *recentStub) RecentAuth(*http.Request, time.Duration) bool { return r.recent }

// RequireRecentAuth also sends a person from single sign-on through the provider; RequireRecentLocalAuth (approving an MCP client) asks local accounts only (6).
func TestRecentSignInAlsoAsksSingleSignOnPeople(t *testing.T) {
	for _, c := range []struct {
		method     string
		recent     bool
		auth, sign string // where RequireRecentAuth and RequireRecentLocalAuth send the person ("" = they let the request through)
	}{
		{MethodLocal, false, ReauthPath, ReauthPath},
		{MethodLocal, true, "", ""},
		{MethodOIDC, false, OIDCReauthPath, ""},
		{MethodOIDC, true, "", ""},
		{MethodToken, false, "", ""},
		{MethodOAuth, false, "", ""},
		{MethodMCPHub, false, "", ""},
	} {
		a, err := New(context.Background(), Config{Mode: ModeOIDC, Sessions: &recentStub{recent: c.recent}})
		if err != nil {
			t.Fatal(err)
		}
		for name, f := range map[string]func(http.ResponseWriter, *http.Request) bool{"auth": a.RequireRecentAuth, "sign-in": a.RequireRecentLocalAuth} {
			want := c.auth
			if name == "sign-in" {
				want = c.sign
			}
			r := httptest.NewRequest("POST", "/api/x", nil)
			r = r.WithContext(WithIdentity(r.Context(), &Identity{ID: "x", Method: c.method}))
			w := httptest.NewRecorder()
			asked := f(w, r)
			switch {
			case want == "" && (asked || w.Code != 200):
				t.Errorf("%s %s recent=%v: asked (%d %s)", c.method, name, c.recent, w.Code, w.Body)
			case want != "" && (!asked || w.Code != 403 || !strings.Contains(w.Body.String(), `"reauth_required"`) || !strings.Contains(w.Body.String(), want+"?return=")):
				t.Errorf("%s %s recent=%v: %v %d %s (want a way to %s)", c.method, name, c.recent, asked, w.Code, w.Body, want)
			}
		}
	}
}

// A fresh sign-in is a person's session (single sign-on, a passkey, a local account) whose last proof, by that method, is under
// 12 hours old. Nothing else is ever fresh.
func TestFreshSignIn(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		id   *Identity
		want bool
	}{
		{"nil", nil, false},
		{"ordinary sign-in", &Identity{Method: MethodOIDC}, false},
		{"just now", &Identity{Method: MethodOIDC, FreshAt: now}, true},
		{"11 hours ago", &Identity{Method: MethodOIDC, FreshAt: now.Add(-11 * time.Hour)}, true},
		{"exactly 12 hours ago", &Identity{Method: MethodOIDC, FreshAt: now.Add(-FreshSignInWindow)}, false},
		{"13 hours ago", &Identity{Method: MethodOIDC, FreshAt: now.Add(-13 * time.Hour)}, false},
		{"30 seconds ahead", &Identity{Method: MethodOIDC, FreshAt: now.Add(30 * time.Second)}, true},
		{"2 minutes ahead", &Identity{Method: MethodOIDC, FreshAt: now.Add(2 * time.Minute)}, false},
		// the other methods that have a person behind them
		{"passkey, just now", &Identity{Method: MethodPasskey, FreshAt: now}, true},
		{"passkey, never verified", &Identity{Method: MethodPasskey}, false},
		{"passkey, 13 hours ago", &Identity{Method: MethodPasskey, FreshAt: now.Add(-13 * time.Hour)}, false},
		{"local, just now", &Identity{Method: MethodLocal, FreshAt: now}, true},
		{"local, 11 hours ago", &Identity{Method: MethodLocal, FreshAt: now.Add(-11 * time.Hour)}, true},
		{"local, 13 hours ago", &Identity{Method: MethodLocal, FreshAt: now.Add(-13 * time.Hour)}, false},
		{"local, no second factor", &Identity{Method: MethodLocal, FreshAt: now, NoSecondFactor: true}, false},
		// never fresh, whatever FreshAt says
		{"a token", &Identity{Method: MethodToken, FreshAt: now}, false},
		{"a token of a person", &Identity{Method: MethodOIDC, Token: "ci", FreshAt: now}, false},
		{"an OAuth grant", &Identity{Method: MethodOAuth, FreshAt: now}, false},
		{"MCPHub", &Identity{Method: MethodMCPHub, FreshAt: now}, false},
		{"Cloudflare Access", &Identity{Method: MethodCloudflareAccess, FreshAt: now}, false},
		{"the MCP channel of a server with no authentication", &Identity{Method: MethodNone, Via: "mcp"}, false},
		{"a token on a server with no authentication", &Identity{Method: MethodNone, Token: "ci"}, false},
		// --auth none has no sign-in to renew: it always passed, and still does
		{"a server with no authentication", &Identity{Method: MethodNone}, true},
		{"the MCP channel", &Identity{Method: MethodOIDC, Via: "mcp", FreshAt: now}, false},
	} {
		if got := FreshSignIn(c.id, now); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestRequireFreshSignIn(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	do := func(id *Identity) (bool, *httptest.ResponseRecorder) {
		r := httptest.NewRequest("POST", "/api/x", nil)
		if id != nil {
			r = r.WithContext(WithIdentity(r.Context(), id))
		}
		w := httptest.NewRecorder()
		return RequireFreshSignIn(w, r, now), w
	}
	for _, m := range []string{MethodOIDC, MethodPasskey, MethodLocal} {
		if refused, w := do(&Identity{Method: m, FreshAt: now.Add(-time.Minute)}); refused || w.Body.Len() != 0 || w.Code != 200 {
			t.Fatalf("%s: a fresh sign-in passes without writing: %v %d %s", m, refused, w.Code, w.Body)
		}
	}
	// a person who is not fresh is told which way to renew it, by method
	for _, c := range []struct {
		method, via, signin string
	}{
		{MethodOIDC, FreshSSO, `"signin":"/auth/oidc/start?fresh=1` + "\\u0026" + `return=/"`},
		{MethodPasskey, FreshPasskey, `"signin":"/auth/passkey/fresh"`},
		{MethodLocal, FreshLocal, `"signin":"/auth/local/reauth?return=%2F"`},
	} {
		for name, id := range map[string]*Identity{
			"ordinary": {Method: c.method},
			"old":      {Method: c.method, FreshAt: now.Add(-13 * time.Hour)},
		} {
			refused, w := do(id)
			body := w.Body.String()
			if !refused || w.Code != 403 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, "reauth_required") ||
				!strings.Contains(body, `"error":"fresh_signin_required"`) || !strings.Contains(body, `"method":"`+c.via+`"`) || !strings.Contains(body, c.signin) ||
				!strings.Contains(body, `"maxAgeSeconds":43200`) {
				t.Errorf("%s %s: %v %d %s", c.method, name, refused, w.Code, body)
			}
			if strings.Contains(body, "signedInAt") != !id.FreshAt.IsZero() {
				t.Errorf("%s %s: signedInAt in %s", c.method, name, body)
			}
		}
	}
	if _, w := do(&Identity{Method: MethodOIDC, FreshAt: now.Add(-13 * time.Hour)}); !strings.Contains(w.Body.String(), `"signedInAt":"2026-11-30T21:00:00Z"`) {
		t.Errorf("signedInAt: %s", w.Body)
	}
	// an identity no sign-in can make fresh is told so, with no link to follow
	for name, id := range map[string]*Identity{
		"token":             {Method: MethodToken, FreshAt: now},
		"oauth":             {Method: MethodOAuth},
		"mcphub":            {Method: MethodMCPHub},
		"cloudflare access": {Method: MethodCloudflareAccess},
		"mcp channel":       {Method: MethodOIDC, Via: "mcp", FreshAt: now},
		"none":              nil,
	} {
		refused, w := do(id)
		body := w.Body.String()
		if !refused || w.Code != 403 || !strings.Contains(body, `"error":"fresh_signin_unavailable"`) {
			t.Errorf("%s: %v %d %s", name, refused, w.Code, body)
		}
		if strings.Contains(body, `"signin"`) || strings.Contains(body, "oidc/start") || strings.Contains(body, `"method"`) {
			t.Errorf("%s: no link: %s", name, body)
		}
	}
	// a local account with no second factor can never be fresh: it is not sent round a loop that cannot end
	refused, w := do(&Identity{Method: MethodLocal, FreshAt: now, NoSecondFactor: true})
	body := w.Body.String()
	if !refused || w.Code != 403 || !strings.Contains(body, `"error":"fresh_signin_unavailable"`) || !strings.Contains(body, `"reason":"no_second_factor"`) || strings.Contains(body, `"signin"`) {
		t.Errorf("local without a second factor: %v %d %s", refused, w.Code, body)
	}
}

// What a page shows before anything is refused: how to renew, or why nothing can.
func TestFreshState(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	got := func(id *Identity) map[string]any { return FreshState(id, now) }
	if s := got(&Identity{Method: MethodOIDC, FreshAt: now.Add(-time.Minute)}); s["fresh"] != true || s["method"] != nil || s["reason"] != nil || s["signedInAt"] == nil {
		t.Errorf("fresh: %v", s)
	}
	if s := got(&Identity{Method: MethodOIDC, FreshAt: now.Add(-13 * time.Hour)}); s["fresh"] != false || s["method"] != FreshSSO || s["signin"] != FreshSignInPath || s["reason"] != nil {
		t.Errorf("stale single sign-on: %v", s)
	}
	if s := got(&Identity{Method: MethodLocal, FreshAt: now.Add(-13 * time.Hour)}); s["method"] != FreshLocal || s["signin"] != FreshLocalPath {
		t.Errorf("stale local: %v", s)
	}
	if s := got(&Identity{Method: MethodLocal, FreshAt: now, NoSecondFactor: true}); s["fresh"] != false || s["reason"] != "no_second_factor" || s["method"] != nil || s["signin"] != nil {
		t.Errorf("local with no second factor: %v", s)
	}
	if s := got(&Identity{Method: MethodToken}); s["fresh"] != false || s["reason"] != nil || s["method"] != nil || s["signin"] != nil {
		t.Errorf("a token has neither a way nor a reason: %v", s)
	}
}

// A handler that uses the gate as it is meant to be used: the protected code does not run unless the sign-in is fresh.
func TestRequireFreshSignInGuardsAHandler(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	ran := 0
	h := func(w http.ResponseWriter, r *http.Request) {
		if RequireFreshSignIn(w, r, now) {
			return
		}
		ran++
		w.WriteHeader(http.StatusNoContent)
	}
	for _, c := range []struct {
		name string
		id   *Identity
		code int
		runs int
	}{
		{"stale", &Identity{Method: MethodOIDC, FreshAt: now.Add(-13 * time.Hour)}, 403, 0},
		{"never fresh", &Identity{Method: MethodOIDC}, 403, 0},
		{"local, stale", &Identity{Method: MethodLocal, FreshAt: now.Add(-13 * time.Hour)}, 403, 0},
		{"local, no second factor", &Identity{Method: MethodLocal, FreshAt: now, NoSecondFactor: true}, 403, 0},
		{"a token", &Identity{Method: MethodToken, FreshAt: now}, 403, 0},
		{"no identity", nil, 403, 0},
		{"fresh", &Identity{Method: MethodOIDC, FreshAt: now.Add(-time.Minute)}, 204, 1},
		{"local, fresh", &Identity{Method: MethodLocal, FreshAt: now.Add(-time.Minute)}, 204, 1},
		{"passkey, fresh", &Identity{Method: MethodPasskey, FreshAt: now.Add(-time.Minute)}, 204, 1},
	} {
		ran = 0
		r := httptest.NewRequest("POST", "/api/x", nil)
		if c.id != nil {
			r = r.WithContext(WithIdentity(r.Context(), c.id))
		}
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != c.code || ran != c.runs {
			t.Errorf("%s: %d, protected code ran %d times", c.name, w.Code, ran)
		}
	}
}
