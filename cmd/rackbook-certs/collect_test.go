package main

import (
	"bytes"
	"encoding/pem"
	"testing"

	"github.com/kazuhahub/rackbook/modsettings"
)

func TestCertificatesIn(t *testing.T) {
	a, b := issue(t, nil, certSpec{cn: "a.example.org"}), issue(t, nil, certSpec{cn: "b.example.org"})
	block := func(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }
	key := block("PRIVATE KEY", a.keyDER(t))
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

	certs, code := certificatesIn(join([]byte("Bag Attributes\n"), a.pem(), b.pem()))
	if code != "" || len(certs) != 2 || !bytes.Equal(certs[0], a.cert.Raw) {
		t.Fatalf("%d %q", len(certs), code)
	}
	many := bytes.Repeat(a.pem(), maxPerFile+3)
	if certs, _ = certificatesIn(many); len(certs) != maxPerFile {
		t.Errorf("%d certificates kept", len(certs))
	}
	for name, c := range map[string]struct {
		data []byte
		code string
	}{
		"key after the certificate":     {join(a.pem(), key), modsettings.ErrHasOtherContent},
		"key before the certificate":    {join(key, a.pem()), modsettings.ErrHasOtherContent},
		"key labelled as a certificate": {join(a.pem(), block("CERTIFICATE", a.keyDER(t))), modsettings.ErrHasOtherContent},
		"truncated key":                 {join(a.pem(), key[:len(key)-20]), modsettings.ErrHasOtherContent},
		"truncated leaf before the CA":  {join(a.pem()[:len(a.pem())/2], []byte("\n"), b.pem()), modsettings.ErrHasOtherContent},
		"broken block before":           {join([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n"), a.pem()), modsettings.ErrHasOtherContent},
		"not PEM":                       {a.cert.Raw, modsettings.ErrNoCertificate},
		"empty":                         {nil, modsettings.ErrNoCertificate},
	} {
		certs, code := certificatesIn(c.data)
		if code != c.code || certs != nil {
			t.Errorf("%s: %d certificates, code %q, want %q", name, len(certs), code, c.code)
		}
	}
}

func TestCollectedCertificatesAreLimited(t *testing.T) {
	file := func(n int) collectedFile { return collectedFile{Certs: [][]byte{make([]byte, n)}} }
	total := 0
	f := file(maxFileCerts + 1)
	if f.limit(&total); f.Error != modsettings.ErrTooLarge || f.Certs != nil || total != 0 {
		t.Fatalf("one file: %q %d", f.Error, total)
	}
	for range maxFiles {
		f = file(maxFileCerts)
		f.limit(&total)
	}
	if total != maxTotalCerts || f.Error != modsettings.ErrTooLarge || f.Certs != nil {
		t.Fatalf("all files: %q %d", f.Error, total)
	}
	// base64 and the rest of the JSON still fit in what is read
	if maxTotalCerts/3*4+maxFiles*8<<10 >= maxCollected {
		t.Error("files.json can be larger than what is read")
	}
}
