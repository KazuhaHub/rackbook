package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Certificates and keys are made when the tests run; none is in the repository.

var testSerial atomic.Int64

type testCert struct {
	cert *x509.Certificate
	key  crypto.Signer
}

type certSpec struct {
	cn        string
	org       string
	names     []string // DNS names or IP addresses
	ca        bool
	notBefore time.Time
	notAfter  time.Time
	serial    *big.Int
}

// testNow is the time the decision tests run at.
var testNow = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

// issue makes a certificate, signed by parent (nil: by itself).
func issue(t *testing.T, parent *testCert, s certSpec) *testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if s.notBefore.IsZero() {
		s.notBefore = testNow.AddDate(0, -1, 0)
	}
	if s.notAfter.IsZero() {
		s.notAfter = testNow.AddDate(0, 2, 0)
	}
	if s.serial == nil {
		s.serial = big.NewInt(1000 + testSerial.Add(1))
	}
	tpl := &x509.Certificate{SerialNumber: s.serial, Subject: pkix.Name{CommonName: s.cn}, NotBefore: s.notBefore, NotAfter: s.notAfter,
		BasicConstraintsValid: true, IsCA: s.ca, KeyUsage: x509.KeyUsageDigitalSignature}
	if s.org != "" {
		tpl.Subject.Organization, tpl.Subject.Country = []string{s.org}, []string{"US"}
	}
	if s.ca {
		tpl.KeyUsage |= x509.KeyUsageCertSign
	} else {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	for _, n := range s.names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
	}
	signerCert, signer := tpl, crypto.Signer(key)
	if parent != nil {
		signerCert, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signerCert, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCert{c, key}
}

func newCA(t *testing.T, cn, org string) *testCert {
	t.Helper()
	return issue(t, nil, certSpec{cn: cn, org: org, ca: true, notBefore: testNow.AddDate(-5, 0, 0), notAfter: testNow.AddDate(20, 0, 0)})
}

func pool(certs ...*testCert) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c.cert)
	}
	return p
}

func (c *testCert) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})
}

func (c *testCert) keyDER(t *testing.T) []byte {
	t.Helper()
	b, err := x509.MarshalPKCS8PrivateKey(c.key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// served is the tls.Certificate of a server that sends c and then chain.
func (c *testCert) served(chain ...*testCert) tls.Certificate {
	out := tls.Certificate{Certificate: [][]byte{c.cert.Raw}, PrivateKey: c.key}
	for _, x := range chain {
		out.Certificate = append(out.Certificate, x.cert.Raw)
	}
	return out
}
