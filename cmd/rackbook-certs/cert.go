package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/kazuhahub/rackbook/modsettings"
)

// serialHex is the serial number as the ledger writes it: upper-case hex of its bytes.
func serialHex(n *big.Int) string {
	if n.Sign() == 0 {
		return "00"
	}
	return fmt.Sprintf("%X", n.Bytes())
}

// fingerprint is "sha256:XX:…" of the certificate.
func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return "sha256:" + strings.Join(parts, ":")
}

// selfSigned says the certificate names and signed itself.
func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

// canonName is one spelling of a DNS name or IP address.
func canonName(s string) string {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(s, "."))
}

// sortedNames normalizes, sorts and de-duplicates names.
func sortedNames(in []string) []string {
	var out []string
	for _, s := range in {
		if n := canonName(s); n != "" && n != "tbd" {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// sanNames are the DNS names and IP addresses of the certificate.
func sanNames(c *x509.Certificate) []string {
	names := slices.Clone(c.DNSNames)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	return names
}

// certNames are the names a record must list: the subject alternative names, or
// the common name of a certificate that has none (a CA, say).
func certNames(c *x509.Certificate) []string {
	if n := sanNames(c); len(n) > 0 {
		return sortedNames(n)
	}
	return sortedNames([]string{c.Subject.CommonName})
}

// The longest texts of a certificate in a report, in characters. Whoever makes
// a certificate chooses them, and one must not crowd out the rest of the report.
const (
	maxDNShown     = 300 // subject and issuer
	maxNameShown   = 253 // a DNS name
	maxSerialShown = 128 // RFC 5280 allows 40
)

// clip cuts s to n characters.
func clip(s string, n int) string {
	i := 0
	for at := range s {
		if i == n {
			return s[:at] + "…"
		}
		i++
	}
	return s
}

func info(c *x509.Certificate) modsettings.CertInfo {
	names := sortedNames(sanNames(c))
	i := modsettings.CertInfo{Names: []string{}, Subject: clip(c.Subject.String(), maxDNShown), Issuer: clip(c.Issuer.String(), maxDNShown),
		NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(), Serial: clip(serialHex(c.SerialNumber), maxSerialShown), Fingerprint: fingerprint(c), SelfSigned: selfSigned(c)}
	if len(names) > modsettings.MaxCertNames {
		i.MoreNames = len(names) - modsettings.MaxCertNames
		names = names[:modsettings.MaxCertNames]
	}
	for _, n := range names {
		i.Names = append(i.Names, clip(n, maxNameShown))
	}
	return i
}

// verifyChain checks the served chain (leaf first) against roots. Only the
// validity period of the leaf is ignored: an expired or not yet valid leaf is
// checked at a time inside its period, so that it is reported for what it is.
func verifyChain(chain []*x509.Certificate, roots *x509.CertPool, now time.Time) error {
	leaf := chain[0]
	switch {
	case now.After(leaf.NotAfter):
		now = leaf.NotAfter.Add(-time.Second)
	case now.Before(leaf.NotBefore):
		now = leaf.NotBefore.Add(time.Second)
	}
	between := x509.NewCertPool()
	for _, c := range chain[1:] {
		between.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between, CurrentTime: now})
	return err
}
