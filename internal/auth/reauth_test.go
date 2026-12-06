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
