package infraconsole

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// zeroSeedPEM is the Ed25519 key of an all-zero seed in the PKCS#8 form `openssl genpkey -algorithm ed25519` writes. Its pin was
// worked out outside this code: sha256 of the DER SubjectPublicKeyInfo (302a300506032b6570032100 and the 32 byte public key
// 3b6a27bc...da29), in standard base64.
const (
	zeroSeedPEM = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END PRIVATE KEY-----\n"
	zeroSeedPin = "sha256//M54v+RdjBQe2pCO1zghOKF0fpl2Ts+J6YZXTu+vJriM="
)

func writeKey(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "console.key")
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPinOfAKnownKey(t *testing.T) {
	k, err := ParseKey([]byte(zeroSeedPEM))
	if err != nil {
		t.Fatal(err)
	}
	if got := Pin(k.Public().(ed25519.PublicKey)); got != zeroSeedPin {
		t.Errorf("pin %s, want %s", got, zeroSeedPin)
	}
	// the key loads from a file with the same result
	got, err := LoadKey(writeKey(t, zeroSeedPEM, 0o600))
	if err != nil || !got.Equal(k) {
		t.Errorf("%v", err)
	}
	if _, err := LoadKey(writeKey(t, zeroSeedPEM, 0o400)); err != nil {
		t.Errorf("a read-only key: %v", err)
	}
}

func TestLoadKeyRefusals(t *testing.T) {
	if runtime.GOOS != "windows" {
		if _, err := LoadKey(writeKey(t, zeroSeedPEM, 0o644)); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("mode 0644: %v", err)
		}
		if _, err := LoadKey(writeKey(t, zeroSeedPEM, 0o640)); err == nil {
			t.Error("mode 0640")
		}
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	for name, c := range map[string]string{
		"not PEM":      "hello",
		"wrong type":   strings.ReplaceAll(zeroSeedPEM, "PRIVATE KEY", "EC PRIVATE KEY"),
		"not Ed25519":  pemOf("PRIVATE KEY", der),
		"two blocks":   zeroSeedPEM + zeroSeedPEM,
		"garbage body": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
		"too large":    zeroSeedPEM + strings.Repeat("#", 5000),
		"empty":        "",
	} {
		if _, err := LoadKey(writeKey(t, c, 0o600)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := LoadKey(t.TempDir()); err == nil {
		t.Error("a directory")
	}
	if _, err := LoadKey(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("a missing file")
	}
}

func pemOf(typ string, der []byte) string {
	return "-----BEGIN " + typ + "-----\n" + base64.StdEncoding.EncodeToString(der) + "\n-----END " + typ + "-----\n"
}

func TestCreateKeyFileNeverOverwrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "console.key")
	k, err := CreateKeyFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%v %v", st, err)
		}
	}
	loaded, err := LoadKey(p)
	if err != nil || !loaded.Equal(k) {
		t.Fatalf("the file does not hold the key: %v", err)
	}
	before, _ := os.ReadFile(p)
	if _, err := CreateKeyFile(p); err == nil {
		t.Fatal("an existing key was overwritten")
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) {
		t.Error("the file changed")
	}
	if !strings.HasPrefix(string(before), "-----BEGIN PRIVATE KEY-----\n") {
		t.Errorf("not the openssl format: %q", before)
	}
}
