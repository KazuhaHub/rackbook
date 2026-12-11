//go:build linux

package agent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/kazuhahub/rackbook/internal/fleet/bundle"
)

func challengeIdentity(t *testing.T) (*Identity, *age.X25519Identity) {
	t.Helper()
	x, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "age.key")
	if err := os.WriteFile(path, []byte(x.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := LoadIdentity(path)
	if err != nil {
		t.Fatal(err)
	}
	return id, x
}

func armoredTo(t *testing.T, to age.Recipient, plain []byte) string {
	t.Helper()
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, to)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestDecryptChallengeAcceptsFormat2(t *testing.T) {
	id, x := challengeIdentity(t)
	nonce := bytes.Repeat([]byte{0xab}, 32)
	got, err := DecryptChallenge(id, armoredTo(t, x.Recipient(), append([]byte(bundle.ChallengePrefix), nonce...)))
	if err != nil || got != hex.EncodeToString(nonce) {
		t.Fatalf("%q, %v", got, err)
	}
}

// A SOPS data key is 32 bytes; encrypted to the host's key it is exactly a bare 32 byte plaintext. A hub must not be able
// to have the agent decrypt it and hand it back as a nonce.
func TestDecryptChallengeRefusesBareSopsDataKey(t *testing.T) {
	id, x := challengeIdentity(t)
	dataKey := []byte("0123456789abcdef0123456789abcdef")
	got, err := DecryptChallenge(id, armoredTo(t, x.Recipient(), dataKey))
	if err == nil || got != "" {
		t.Fatalf("a bare 32 byte plaintext was accepted: %q, %v", got, err)
	}
	if !strings.Contains(err.Error(), "not a format 2 challenge") {
		t.Errorf("error %q", err)
	}
	if strings.Contains(err.Error(), string(dataKey)) || strings.Contains(err.Error(), hex.EncodeToString(dataKey)) {
		t.Errorf("the error contains the plaintext: %q", err)
	}
}

func TestDecryptChallengeRefusesWrongShapes(t *testing.T) {
	id, x := challengeIdentity(t)
	nonce := bytes.Repeat([]byte{0x42}, 32)
	cases := map[string][]byte{
		"wrong prefix":         append([]byte("infra-hub challenge v3\n"), nonce...),
		"prefix in upper case": append([]byte(strings.ToUpper(bundle.ChallengePrefix)), nonce...),
		"prefix only":          []byte(bundle.ChallengePrefix),
		"short nonce":          append([]byte(bundle.ChallengePrefix), nonce[:31]...),
		"long nonce":           append(append([]byte(bundle.ChallengePrefix), nonce...), 'x'),
		"much too long":        append([]byte(bundle.ChallengePrefix), bytes.Repeat(nonce, 4)...),
		"empty":                nil,
		"prefix after nonce":   append(append([]byte{}, nonce...), []byte(bundle.ChallengePrefix)...),
	}
	for name, plain := range cases {
		got, err := DecryptChallenge(id, armoredTo(t, x.Recipient(), plain))
		if err == nil || got != "" {
			t.Errorf("%s: accepted: %q", name, got)
			continue
		}
		for _, leak := range []string{string(nonce), hex.EncodeToString(nonce), "challenge v3"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s: the error contains plaintext: %q", name, err)
			}
		}
	}
}

func TestDecryptChallengeRefusesAnotherKeyAndGarbage(t *testing.T) {
	id, _ := challengeIdentity(t)
	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	plain := append([]byte(bundle.ChallengePrefix), bytes.Repeat([]byte{1}, 32)...)
	if _, err := DecryptChallenge(id, armoredTo(t, other.Recipient(), plain)); err == nil {
		t.Error("a challenge for another key was accepted")
	}
	if _, err := DecryptChallenge(id, "not age"); err == nil {
		t.Error("garbage was accepted")
	}
}

// An agent never falls back to the bare 32 byte challenge: whatever the hub answers to a format 2 request, Report makes
// exactly one /v1/challenge request, and posts no report.
func TestReportDoesNotFallBackToFormat1(t *testing.T) {
	cases := map[string]func(t *testing.T, rw http.ResponseWriter, x *age.X25519Identity){
		"hub answers a bare 32 byte challenge": func(t *testing.T, rw http.ResponseWriter, x *age.X25519Identity) {
			rw.Header().Set("Content-Type", "application/json")
			json.NewEncoder(rw).Encode(map[string]string{"challenge": armoredTo(t, x.Recipient(), bytes.Repeat([]byte{0x42}, 32))})
		},
		"hub answers 400 bad_request": func(t *testing.T, rw http.ResponseWriter, x *age.X25519Identity) {
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(http.StatusBadRequest)
			io.WriteString(rw, `{"error":{"code":"bad_request","message":"the body must be {\"host\":\"<name>\"}"}}`)
		},
	}
	for name, answer := range cases {
		t.Run(name, func(t *testing.T) {
			id, x := challengeIdentity(t)
			var challenges, reports atomic.Int32
			var format atomic.Value
			url, pin := fakeHubFunc(t, func(rw http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/challenge":
					challenges.Add(1)
					var req map[string]any
					if err := json.NewDecoder(r.Body).Decode(&req); err == nil {
						format.Store(req["format"])
					}
					answer(t, rw, x)
				case "/v1/report":
					reports.Add(1)
					http.Error(rw, "no", http.StatusInternalServerError)
				default:
					http.NotFound(rw, r)
				}
			})
			h, err := NewHub(url, []string{pin})
			if err != nil {
				t.Fatal(err)
			}
			if err := h.Report(context.Background(), "h1", id, ReportBody{}); err == nil {
				t.Error("Report succeeded")
			}
			if n := challenges.Load(); n != 1 {
				t.Errorf("%d challenge requests, want 1", n)
			}
			if f, _ := format.Load().(float64); f != 2 {
				t.Errorf("the challenge request had format %v, want 2", format.Load())
			}
			if n := reports.Load(); n != 0 {
				t.Errorf("%d report requests, want none", n)
			}
		})
	}
}
