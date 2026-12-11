package infraconsole

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
)

// maxKeyFile is the largest console key file that is read: a PKCS#8 Ed25519 key is 119 bytes in PEM.
const maxKeyFile = 4 << 10

const pemType = "PRIVATE KEY"

// LoadKey reads the console key: a PEM file holding one PKCS#8 Ed25519 private key, the format of
// `openssl genpkey -algorithm ed25519`. The file must be a regular file of at most 4 KiB, and on systems other than Windows
// it must not be readable by anyone but its owner.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() > maxKeyFile {
		return nil, fmt.Errorf("%s is too large for a key file", path)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by other users (mode %v): chmod 600 (or 0400)", path, st.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxKeyFile {
		return nil, fmt.Errorf("%s is too large for a key file", path)
	}
	return ParseKey(raw)
}

// ParseKey parses one PEM block of type PRIVATE KEY that holds a PKCS#8 Ed25519 key. Anything else is refused.
func ParseKey(raw []byte) (ed25519.PrivateKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("not a PEM file")
	}
	if block.Type != pemType {
		return nil, fmt.Errorf("the PEM block is %q, want %q (a PKCS#8 Ed25519 key)", block.Type, pemType)
	}
	if len(block.Headers) != 0 {
		return nil, errors.New("the PEM block has headers; an encrypted key is not supported")
	}
	if more, _ := pem.Decode(rest); more != nil {
		return nil, errors.New("the file holds more than one PEM block")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("not a PKCS#8 private key: %w", err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("the key is not an Ed25519 key")
	}
	return priv, nil
}

// GenerateKey makes a new console key.
func GenerateKey() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

// EncodeKey is the PEM form of key, as LoadKey reads it.
func EncodeKey(key ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der}), nil
}

// CreateKeyFile makes a new console key and writes it to path, which must not exist (the file is made with O_EXCL and mode
// 0600: an existing key is never overwritten).
func CreateKeyFile(path string) (ed25519.PrivateKey, error) {
	key, err := GenerateKey()
	if err != nil {
		return nil, err
	}
	b, err := EncodeKey(key)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(path)
		return nil, werr
	}
	return key, nil
}

// Pin is the pin of a console key as console.json lists it in rackbookKeys: "sha256//" and the standard base64 of the SHA-256
// of the key's SubjectPublicKeyInfo. It is the same pin the hubs use for their certificates.
func Pin(pub ed25519.PublicKey) string {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "" // an Ed25519 key always marshals
	}
	sum := sha256.Sum256(spki)
	return "sha256//" + base64.StdEncoding.EncodeToString(sum[:])
}
