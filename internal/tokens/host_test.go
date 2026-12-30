package tokens

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/config"
)

func TestLoadHostSecrets(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	secret, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	file := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good, again := file("good", secret+"\n"), file("again", secret)

	s, err := LoadHostSecrets([]string{"certs=" + good})
	if err != nil {
		t.Fatal(err)
	}
	if name, ok := s.Match(secret); !ok || name != "certs" || s["certs"] != HashSecret(secret) {
		t.Fatalf("%q %v %v", name, ok, s)
	}
	if _, ok := s.Match(Prefix + strings.Repeat("a", secretLen)); ok {
		t.Fatal("another secret matched")
	}
	certs := &config.Module{Type: "certs"}
	if !s.Serves("certs", certs) || s.Serves("certs", nil) || s.Serves("certs", &config.Module{Type: "entra"}) || s.Serves("other", certs) || HostSecrets(nil).Serves("certs", certs) {
		t.Fatal("Serves")
	}
	if s, err := LoadHostSecrets(nil); err != nil || len(s) != 0 {
		t.Fatalf("%v %v", s, err)
	}

	bad := map[string][]string{
		"no =":           {secret},
		"no name":        {"=" + good},
		"no path":        {"certs="},
		"missing file":   {"certs=" + filepath.Join(dir, "nothing")},
		"directory":      {"certs=" + dir},
		"empty":          {"certs=" + file("empty", "")},
		"short":          {"certs=" + file("short", secret[:len(secret)-1])},
		"long":           {"certs=" + file("long", secret+"a")},
		"two lines":      {"certs=" + file("two", secret+"\n"+secret+"\n")},
		"no prefix":      {"certs=" + file("noprefix", strings.TrimPrefix(secret, Prefix)+"abcd")},
		"name twice":     {"certs=" + good, "certs=" + good},
		"secret for two": {"certs=" + good, "other=" + again},
	}
	for name, args := range bad {
		_, err := LoadHostSecrets(args)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), secret[len(Prefix):len(secret)-1]) {
			t.Errorf("%s: the error contains the secret: %v", name, err)
		} else if !strings.Contains(err.Error(), "--module-secret-file") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
