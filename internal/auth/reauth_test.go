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

// A fresh sign-in is an OIDC session whose forced sign-in, as the provider timed it, is under 15 minutes old.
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
		{"14 minutes ago", &Identity{Method: MethodOIDC, FreshAt: now.Add(-14 * time.Minute)}, true},
		{"exactly 15 minutes ago", &Identity{Method: MethodOIDC, FreshAt: now.Add(-FreshSignInWindow)}, false},
		{"16 minutes ago", &Identity{Method: MethodOIDC, FreshAt: now.Add(-16 * time.Minute)}, false},
		{"30 seconds ahead", &Identity{Method: MethodOIDC, FreshAt: now.Add(30 * time.Second)}, true},
		{"2 minutes ahead", &Identity{Method: MethodOIDC, FreshAt: now.Add(2 * time.Minute)}, false},
		{"not OIDC", &Identity{Method: MethodLocal, FreshAt: now}, false},
		{"a token", &Identity{Method: MethodToken, FreshAt: now}, false},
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
	if refused, w := do(&Identity{Method: MethodOIDC, FreshAt: now.Add(-time.Minute)}); refused || w.Body.Len() != 0 || w.Code != 200 {
		t.Fatalf("a fresh sign-in passes without writing: %v %d %s", refused, w.Code, w.Body)
	}
	for name, id := range map[string]*Identity{
		"ordinary": {Method: MethodOIDC},
		"old":      {Method: MethodOIDC, FreshAt: now.Add(-time.Hour)},
	} {
		refused, w := do(id)
		body := w.Body.String()
		if !refused || w.Code != 403 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, "reauth_required") ||
			!strings.Contains(body, `"error":"fresh_signin_required"`) || !strings.Contains(body, `"signin":"/auth/oidc/start?fresh=1`+"\\u0026"+`return=/"`) ||
			!strings.Contains(body, `"maxAgeSeconds":900`) {
			t.Errorf("%s: %v %d %s", name, refused, w.Code, body)
		}
		if strings.Contains(body, "signedInAt") != !id.FreshAt.IsZero() {
			t.Errorf("%s: signedInAt in %s", name, body)
		}
	}
	if _, w := do(&Identity{Method: MethodOIDC, FreshAt: now.Add(-time.Hour)}); !strings.Contains(w.Body.String(), `"signedInAt":"2026-12-01T09:00:00Z"`) {
		t.Errorf("signedInAt: %s", w.Body)
	}
	// an identity no provider sign-in can make fresh is told so, with no link to follow
	for name, id := range map[string]*Identity{
		"local": {Method: MethodLocal, FreshAt: now},
		"token": {Method: MethodToken, FreshAt: now},
		"none":  nil,
	} {
		refused, w := do(id)
		body := w.Body.String()
		if !refused || w.Code != 403 || !strings.Contains(body, `"error":"fresh_signin_unavailable"`) {
			t.Errorf("%s: %v %d %s", name, refused, w.Code, body)
		}
		if strings.Contains(body, `"signin"`) || strings.Contains(body, "oidc/start") {
			t.Errorf("%s: no link: %s", name, body)
		}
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
		{"stale", &Identity{Method: MethodOIDC, FreshAt: now.Add(-time.Hour)}, 403, 0},
		{"never fresh", &Identity{Method: MethodOIDC}, 403, 0},
		{"local", &Identity{Method: MethodLocal, FreshAt: now}, 403, 0},
		{"no identity", nil, 403, 0},
		{"fresh", &Identity{Method: MethodOIDC, FreshAt: now.Add(-time.Minute)}, 204, 1},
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
