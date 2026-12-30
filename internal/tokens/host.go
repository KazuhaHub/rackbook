package tokens

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/modsettings"
)

// Host credentials: a module that runs on Rackbook's own host authenticates
// with a secret the deployment made there (serve --module-secret-file), instead
// of a token of tokens.yml. No person handles it.

// HostSecrets maps a module name to the HashSecret of its host credential.
type HostSecrets map[string]string

// hostFlag is the serve flag, as errors name it.
const hostFlag = "--module-secret-file"

// hostSecretRe is the shape of what Generate makes.
var hostSecretRe = regexp.MustCompile(fmt.Sprintf(`^%s[0-9A-Za-z]{%d}$`, Prefix, secretLen))

// LoadHostSecrets reads the NAME=PATH values of the flag. Only the hashes are
// kept. No error contains the content of a file, nor a value without "=" (it
// could be the secret itself).
func LoadHostSecrets(args []string) (HostSecrets, error) {
	out := HostSecrets{}
	seen := map[string]string{} // hash to name
	for _, a := range args {
		name, path, ok := strings.Cut(a, "=")
		if !ok || name == "" || path == "" {
			return nil, errors.New(hostFlag + " takes NAME=PATH")
		}
		if _, ok := out[name]; ok {
			return nil, fmt.Errorf("%s: %q is given twice", hostFlag, name)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", hostFlag, name, err)
		}
		secret := strings.TrimSpace(string(b))
		if !hostSecretRe.MatchString(secret) {
			return nil, fmt.Errorf("%s %s: %s does not hold a secret of the form %s and %d letters or digits", hostFlag, name, path, Prefix, secretLen)
		}
		h := HashSecret(secret)
		if other, ok := seen[h]; ok {
			return nil, fmt.Errorf("%s: %q and %q have the same secret", hostFlag, other, name)
		}
		out[name], seen[h] = h, name
	}
	return out, nil
}

// Match returns the module whose host credential secret is, comparing every
// hash in constant time.
func (s HostSecrets) Match(secret string) (name string, ok bool) {
	want := []byte(HashSecret(secret))
	for n, h := range s {
		if subtle.ConstantTimeCompare([]byte(h), want) == 1 {
			name, ok = n, true
		}
	}
	return name, ok
}

// Serves reports whether the module name, configured as m (nil = not in
// rackbook.yml), is served by a host credential. Only certs modules are.
func (s HostSecrets) Serves(name string, m *config.Module) bool {
	_, ok := s[name]
	return ok && m != nil && m.Type == modsettings.TypeCerts
}
