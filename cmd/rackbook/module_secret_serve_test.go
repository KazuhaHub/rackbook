//go:build !windows

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/tokens"
)

// serve reads the host credential of a certs module, hands it to the authentication and the console, and does not start with a
// file that holds none.
func TestServeModuleSecretFile(t *testing.T) {
	if os.Getenv("RACKBOOK_NO_SIGNALS") != "" {
		t.Skip("signals are off")
	}
	x := newServeStack(t)
	b, err := os.ReadFile(x.cfg)
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, "\nmodules:\n  certs:\n    type: certs\n    token: certs-sync\n    collection: devices\n    fields: [expires]\n"...)
	if err := os.WriteFile(x.cfg, b, 0o644); err != nil {
		t.Fatal(err)
	}
	secret, err := tokens.Generate()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "certs-module.token")
	if err := os.WriteFile(file, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// no sign-in, so that the console's view can be read too
	args := []string{"serve", "--config", x.cfg, "--no-git", "--auth", "none", "--editor", "boss@example.com", "--module-secret-file", "certs=" + file}
	if err := runServeUntil(t, args, func(addr string, out *bytes.Buffer) {
		get := func(path, bearer string, v any) int {
			req, _ := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
			if bearer != "" {
				req.Header.Set("Authorization", "Bearer "+bearer)
			}
			r, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Body.Close()
			if err := json.NewDecoder(r.Body).Decode(v); err != nil {
				t.Errorf("%s: %v", path, err)
			}
			return r.StatusCode
		}
		var settings map[string]any
		if code := get("/api/modules/certs/settings", secret, &settings); code != http.StatusOK {
			t.Errorf("settings: %d %v", code, settings)
		}
		var view struct {
			Modules []struct{ TokenStatus string }
		}
		if code := get("/api/modules", "", &view); code != http.StatusOK || len(view.Modules) != 1 || view.Modules[0].TokenStatus != "host" {
			t.Errorf("modules: %d %+v", code, view)
		}
		// the records of other collections that refer to a device are for the console only
		refs := func(bearer string) int {
			var list struct{ Records []struct{ ID string } }
			get("/api/c/devices", "", &list)
			n := 0
			for _, rec := range list.Records {
				var one struct {
					ID       string
					Backrefs map[string][]any
				}
				if code := get("/api/c/devices/"+rec.ID, bearer, &one); code != http.StatusOK || one.ID != rec.ID {
					t.Errorf("device %s: %d %q", rec.ID, code, one.ID)
				}
				for _, r := range one.Backrefs {
					n += len(r)
				}
			}
			return n
		}
		if all, module := refs(""), refs(secret); all == 0 || module != 0 {
			t.Errorf("related records: %d in the console, %d for the module", all, module)
		}
		if strings.Contains(out.String(), secret) {
			t.Error("the server printed the credential")
		}
	}); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(file, []byte("not-a-credential\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = runServeUntil(t, args, func(string, *bytes.Buffer) { t.Error("it started") })
	if err == nil || !strings.Contains(err.Error(), "--module-secret-file certs") || strings.Contains(err.Error(), "not-a-credential") {
		t.Fatalf("%v", err)
	}
}
