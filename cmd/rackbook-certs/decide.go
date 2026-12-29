package main

import (
	"crypto/x509"
	"math/big"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kazuhahub/rackbook/modsettings"
	"github.com/kazuhahub/rackbook/modules/rbclient"
)

const dateLayout = "2006-01-02"

// The record fields the module compares, in the order it reports them.
var certFields = []string{"expires", "not_before", "serial", "fingerprint", "issuer"}

// reading is what one file or address gave.
type reading struct {
	kind       string // modsettings.SourceFile or SourceOnline
	target     string
	address    string // the IP that answered
	code       string // error code; "" when read
	skipped    bool   // IPv6 without a route
	serverName string
	chain      []*x509.Certificate // the leaf first
}

func (r reading) leaf() *x509.Certificate {
	if r.code != "" || r.skipped || len(r.chain) == 0 {
		return nil
	}
	return r.chain[0]
}

// env is what decide judges a record against.
type env struct {
	all    []rbclient.Record // the whole collection
	fields []string          // the fields the module may write
	module string            // the module's name, the source of its records
	roots  *x509.CertPool
	now    time.Time
}

type outcome struct {
	state   string
	notes   []string
	values  map[string]string // what the certificate says
	changed []string          // fields the module may write that differ from the record
	cert    *x509.Certificate // the certificate chosen
	other   string            // the other record, for state duplicate
	write   bool              // the record is to be updated with changed
	problem bool
	trusted []*bool // one for each reading
}

func str(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return strings.TrimSpace(s)
}

func revoked(r rbclient.Record) bool {
	v := r.Data["revoked"]
	return v != nil && v != "" && v != false
}

// caNamed is the CA record an issuer field refers to, or nil.
func (e env) caNamed(name string) *rbclient.Record {
	if name == "" || name == "tbd" {
		return nil
	}
	for i, r := range e.all {
		if str(r.Data, "kind") == "ca" && (r.ID == name || str(r.Data, "name") == name) {
			return &e.all[i]
		}
	}
	return nil
}

// decide judges one monitored record against what was read. rec is nil when the
// ledger has no such record. The first rule that applies wins, and nothing is
// written unless a rule says so.
func decide(rec *rbclient.Record, readings []reading, e env) outcome {
	o := outcome{trusted: make([]*bool, len(readings))}
	o.judge(rec, readings, e)
	switch o.state {
	case modsettings.CertOK, modsettings.CertUpdated, modsettings.CertRevoked:
	case modsettings.CertManual:
		o.problem = len(o.changed) > 0
	default:
		o.problem = true
	}
	return o
}

func (o *outcome) judge(rec *rbclient.Record, readings []reading, e env) {
	// whether each served chain is trusted is reported in every case
	var issuerCA *rbclient.Record
	if rec != nil {
		issuerCA = e.caNamed(str(rec.Data, "issuer"))
	}
	for i, r := range readings {
		leaf := r.leaf()
		if r.kind != modsettings.SourceOnline || leaf == nil || selfSigned(leaf) {
			continue
		}
		ok := verifyChain(r.chain, e.roots, e.now) == nil
		// a private CA the server sends along counts when the ledger records it as this record's issuer
		if !ok && issuerCA != nil {
			want := str(issuerCA.Data, "fingerprint")
			for _, c := range r.chain[1:] {
				if strings.EqualFold(fingerprint(c), want) {
					pool := x509.NewCertPool()
					pool.AddCert(c)
					ok = ok || verifyChain(r.chain, pool, e.now) == nil
				}
			}
		}
		o.trusted[i] = &ok
	}

	// 1. the record
	switch {
	case rec == nil:
		o.state = modsettings.CertRecordMissing
		return
	case revoked(*rec):
		o.state = modsettings.CertRevoked
		return
	}
	source := str(rec.Data, "source")
	manual := source == "" || source == "manual"
	if !manual && source != e.module {
		o.state = modsettings.CertOtherSource
		return
	}

	// 2. every source was read
	var files, served []*x509.Certificate
	untrusted := false
	for i, r := range readings {
		if r.skipped {
			continue
		}
		leaf := r.leaf()
		if leaf == nil {
			o.state = modsettings.CertReadFailed
			return
		}
		if r.kind == modsettings.SourceFile {
			files = append(files, leaf)
		} else {
			served = append(served, leaf)
			untrusted = untrusted || (o.trusted[i] != nil && !*o.trusted[i])
		}
	}
	all := append(slices.Clone(files), served...)
	if len(all) == 0 {
		o.state = modsettings.CertReadFailed
		return
	}

	// 3. every certificate belongs to the record
	names := recordNames(rec.Data)
	if len(names) == 0 {
		o.state = modsettings.CertNoNames
		return
	}
	for _, c := range all {
		if !slices.Equal(names, certNames(c)) {
			o.state = modsettings.CertNamesDiffer
			return
		}
	}
	wantSelf, _ := rec.Data["self_signed"].(bool)
	for _, c := range all {
		if selfSigned(c) != wantSelf {
			o.state = modsettings.CertSelfSignedDiffers
			return
		}
	}
	if issuerCA != nil && !wantSelf {
		if org := parseDN(str(issuerCA.Data, "subject"))["O"]; org != "" {
			for _, c := range all {
				if !slices.Contains(c.Issuer.Organization, org) {
					o.state = modsettings.CertIssuerDiffers
					return
				}
			}
		}
	}
	if untrusted {
		o.state = modsettings.CertUntrusted
		return
	}

	// 4. which certificate the record should show
	known := str(rec.Data, "fingerprint")
	earliest := func(certs []*x509.Certificate) *x509.Certificate {
		return slices.MinFunc(certs, func(a, b *x509.Certificate) int {
			if c := a.NotAfter.Compare(b.NotAfter); c != 0 {
				return c
			}
			// of two that end together, the one the record already has
			switch fa, fb := fingerprint(a), fingerprint(b); {
			case strings.EqualFold(fa, known):
				return -1
			case strings.EqualFold(fb, known):
				return 1
			default:
				return strings.Compare(fa, fb)
			}
		})
	}
	differ := func(certs []*x509.Certificate) bool {
		return slices.ContainsFunc(certs, func(c *x509.Certificate) bool { return !c.Equal(certs[0]) })
	}
	var unfiled []*x509.Certificate // served but in no file
	for _, s := range served {
		if len(files) > 0 && !slices.ContainsFunc(files, s.Equal) {
			unfiled = append(unfiled, s)
		}
	}
	switch {
	case len(served) == 0:
		o.cert = earliest(files)
		o.notes = append(o.notes, modsettings.NoteFileOnly)
		if differ(files) {
			o.notes = append(o.notes, modsettings.NoteFilesDiffer)
		}
	case len(files) == 0:
		o.cert = earliest(served)
		if differ(served) {
			o.notes = append(o.notes, modsettings.NoteAddressesDiffer)
		}
		if selfSigned(o.cert) && !strings.EqualFold(fingerprint(o.cert), known) {
			o.describe(rec, e)
			o.state = modsettings.CertNewSelfSigned
			return
		}
	default:
		if differ(served) {
			o.notes = append(o.notes, modsettings.NoteAddressesDiffer)
		}
		if differ(all) {
			o.notes = append(o.notes, modsettings.NoteFilesDiffer)
		}
		if len(unfiled) == 0 {
			o.cert = earliest(served)
			break
		}
		o.cert = earliest(unfiled)
		if !o.cert.NotAfter.Before(earliest(files).NotAfter) {
			o.describe(rec, e)
			o.state = modsettings.CertOtherCertificate
			return
		}
		// the files were renewed, the server still uses an older certificate
		o.describe(rec, e)
		o.state = modsettings.CertNotServed
		shown, err := time.Parse(dateLayout, str(rec.Data, "expires"))
		later := err == nil && shown.Format(dateLayout) > o.values["expires"]
		if !later || manual || (selfSigned(o.cert) && !strings.EqualFold(fingerprint(o.cert), known)) {
			return
		}
	}
	if o.values == nil {
		o.describe(rec, e)
	}
	renewedNotServed := o.state == modsettings.CertNotServed

	// 5. and 6.
	if e.now.Before(o.cert.NotBefore) {
		o.state = modsettings.CertNotYetValid
		return
	}
	for _, r := range e.all {
		if r.ID != rec.ID && !revoked(r) && strings.EqualFold(str(r.Data, "fingerprint"), o.values["fingerprint"]) {
			o.state, o.other = modsettings.CertDuplicate, r.ID
			return
		}
	}

	// 7. to 9. (the fields were compared by describe)
	switch {
	case renewedNotServed:
		o.write = len(o.changed) > 0
	case manual:
		o.state = modsettings.CertManual
	case len(o.changed) == 0:
		o.state = modsettings.CertOK
	default:
		o.state, o.write = modsettings.CertUpdated, true
	}
}

// describe fills in what the chosen certificate says and which fields of the
// record differ from it.
func (o *outcome) describe(rec *rbclient.Record, e env) {
	c := o.cert
	o.values = map[string]string{
		"expires":     c.NotAfter.UTC().Format(dateLayout),
		"not_before":  c.NotBefore.UTC().Format(dateLayout),
		"serial":      serialHex(c.SerialNumber),
		"fingerprint": fingerprint(c),
	}
	// a CA record and a self-signed certificate have no issuer field
	if slices.Contains(e.fields, "issuer") && str(rec.Data, "kind") != "ca" && !selfSigned(c) {
		if ca := e.issuerOf(c); ca != nil {
			name := str(ca.Data, "name")
			if name == "" {
				name = ca.ID
			}
			o.values["issuer"] = name
		} else {
			o.notes = append(o.notes, modsettings.NoteIssuerRecordMissing)
		}
	}
	for _, f := range certFields {
		want, ok := o.values[f]
		if !ok || !slices.Contains(e.fields, f) {
			continue
		}
		have := str(rec.Data, f)
		same := have == want
		switch f {
		case "serial": // as a number: a leading zero or lower case is the same serial
			a, okA := new(big.Int).SetString(have, 16)
			same = okA && a.Cmp(c.SerialNumber) == 0
		case "fingerprint":
			same = strings.EqualFold(have, want)
		}
		if !same {
			o.changed = append(o.changed, f)
		}
	}
}

// issuerOf is the one CA record with the issuer's C, O and CN, or nil.
func (e env) issuerOf(c *x509.Certificate) *rbclient.Record {
	first := func(s []string) string {
		if len(s) == 0 {
			return ""
		}
		return s[0]
	}
	country, org, cn := first(c.Issuer.Country), first(c.Issuer.Organization), c.Issuer.CommonName
	if org == "" && cn == "" {
		return nil
	}
	var found *rbclient.Record
	for i, r := range e.all {
		if str(r.Data, "kind") != "ca" || revoked(r) {
			continue
		}
		dn := parseDN(str(r.Data, "subject"))
		if dn["C"] != country || dn["O"] != org || dn["CN"] != cn {
			continue
		}
		if found != nil {
			return nil
		}
		found = &e.all[i]
	}
	return found
}

var dnKeyRe = regexp.MustCompile(`^\s*([A-Za-z]+|[0-9.]+)\s*=(.*)$`)

// parseDN reads a subject written like "C=US, O=Example, Inc., CN=Example R1".
// A part without "key=" belongs to the value before it. The first of a repeated
// key wins.
func parseDN(s string) map[string]string {
	type pair struct{ k, v string }
	var pairs []pair
	for _, part := range strings.Split(strings.ReplaceAll(s, `\,`, "\x00"), ",") {
		if m := dnKeyRe.FindStringSubmatch(part); m != nil {
			pairs = append(pairs, pair{strings.ToUpper(m[1]), m[2]})
		} else if len(pairs) > 0 {
			pairs[len(pairs)-1].v += "," + part
		}
	}
	out := map[string]string{}
	for _, p := range pairs {
		if _, ok := out[p.k]; !ok {
			out[p.k] = strings.Trim(strings.TrimSpace(strings.ReplaceAll(p.v, "\x00", ",")), `"`)
		}
	}
	return out
}

var subjectHostRe = regexp.MustCompile(`^(\*\.)?([A-Za-z0-9_-]+\.)+[A-Za-z0-9_-]+\.?$`)

// recordNames are the names a record lists: its san; without one, the CN of its
// subject, or a subject that is itself a host name with a dot or an IP address.
func recordNames(data map[string]any) []string {
	if san, ok := data["san"].([]any); ok && len(san) > 0 {
		var names []string
		for _, v := range san {
			s, _ := v.(string)
			names = append(names, s)
		}
		return sortedNames(names)
	}
	s := str(data, "subject")
	if strings.Contains(s, "=") {
		return sortedNames([]string{parseDN(s)["CN"]})
	}
	if _, err := netip.ParseAddr(s); err == nil || subjectHostRe.MatchString(s) {
		return sortedNames([]string{s})
	}
	return nil
}
