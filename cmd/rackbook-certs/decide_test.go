package main

import (
	"crypto/x509"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/modsettings"
	"github.com/kazuhahub/rackbook/modules/rbclient"
)

var allFields = []string{"expires", "not_before", "serial", "fingerprint", "issuer"}

type world struct {
	ca, other        *testCert
	old, renewed     *testCert // the same names; renewed ends later
	caRecord, record rbclient.Record
}

var names = []string{"example.org", "www.example.org"}

func newWorld(t *testing.T) *world {
	w := &world{ca: newCA(t, "Example R1", "Example Trust"), other: newCA(t, "Other R1", "Other Trust")}
	w.old = issue(t, w.ca, certSpec{cn: "example.org", names: names, notAfter: testNow.AddDate(0, 1, 0)})
	w.renewed = issue(t, w.ca, certSpec{cn: "example.org", names: names, notAfter: testNow.AddDate(0, 3, 0)})
	w.caRecord = rec("ca-example", map[string]any{"name": "ca-example", "kind": "ca", "subject": "C=US, O=Example Trust, CN=Example R1"})
	w.record = w.recordOf(w.old, "certs")
	return w
}

func rec(id string, data map[string]any) rbclient.Record {
	return rbclient.Record{ID: id, Hash: "h-" + id, Data: data}
}

// recordOf is a record that shows exactly c.
func (w *world) recordOf(c *testCert, source string) rbclient.Record {
	return rec("tls-www", map[string]any{"name": "tls-www", "kind": "tls_cert", "subject": "example.org",
		"san": []any{"WWW.example.org", "example.org"}, "issuer": "ca-example", "source": source,
		"expires": c.cert.NotAfter.Format(dateLayout), "not_before": c.cert.NotBefore.Format(dateLayout),
		"serial": serialHex(c.cert.SerialNumber), "fingerprint": fingerprint(c.cert), "notes": "kept"})
}

func file(c *testCert) reading {
	return reading{kind: modsettings.SourceFile, target: "/srv/certs/www/fullchain.pem", chain: chainOf(c)}
}

func online(c *testCert, more ...*testCert) reading {
	r := reading{kind: modsettings.SourceOnline, target: "www.example.org:443", serverName: "www.example.org", chain: chainOf(c)}
	for _, m := range more {
		r.chain = append(r.chain, m.cert)
	}
	return r
}

func chainOf(c *testCert) []*x509.Certificate { return []*x509.Certificate{c.cert} }

func (w *world) decide(record *rbclient.Record, others []rbclient.Record, readings ...reading) outcome {
	all := append([]rbclient.Record{w.caRecord}, others...)
	if record != nil {
		all = append(all, *record)
	}
	return decide(record, readings, env{all: all, fields: allFields, module: "certs", roots: pool(w.ca, w.other), now: testNow})
}

func with(r rbclient.Record, kv ...any) *rbclient.Record {
	d := map[string]any{}
	for k, v := range r.Data {
		d[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(d, kv[i].(string))
		} else {
			d[kv[i].(string)] = kv[i+1]
		}
	}
	r.Data = d
	return &r
}

func want(t *testing.T, name string, o outcome, state string, write, problem bool, notes ...string) {
	t.Helper()
	if o.state != state || o.write != write || o.problem != problem || !slices.Equal(o.notes, notes) {
		t.Errorf("%s: state=%s write=%v problem=%v notes=%v changed=%v; want %s %v %v %v", name, o.state, o.write, o.problem, o.notes, o.changed, state, write, problem, notes)
	}
}

func TestDecideStates(t *testing.T) {
	w := newWorld(t)
	r := w.record
	fileOnly := modsettings.NoteFileOnly

	want(t, "ok", w.decide(&r, nil, file(w.old), online(w.old)), modsettings.CertOK, false, false)

	o := w.decide(&r, nil, file(w.renewed), online(w.renewed))
	want(t, "updated", o, modsettings.CertUpdated, true, false)
	if !slices.Equal(o.changed, []string{"expires", "serial", "fingerprint"}) {
		t.Errorf("changed %v", o.changed)
	}
	d := updatedRecord(r.Data, o)
	if d["notes"] != "kept" || d["expires"] != "2027-02-18" || d["fingerprint"] != fingerprint(w.renewed.cert) || r.Data["expires"] != "2026-12-18" {
		t.Errorf("updatedRecord: %v", d)
	}
	want(t, "a second run writes nothing", w.decide(with(r, "expires", d["expires"], "serial", d["serial"], "fingerprint", d["fingerprint"]), nil, file(w.renewed), online(w.renewed)), modsettings.CertOK, false, false)

	want(t, "missing record", w.decide(nil, nil, file(w.old)), modsettings.CertRecordMissing, false, true)
	want(t, "revoked", w.decide(with(r, "revoked", "2026-01-01"), nil, file(w.renewed)), modsettings.CertRevoked, false, false)
	want(t, "other source", w.decide(with(r, "source", "entra"), nil, file(w.renewed)), modsettings.CertOtherSource, false, true)

	failed := reading{kind: modsettings.SourceOnline, code: modsettings.ErrTimeout}
	want(t, "read failed", w.decide(&r, nil, file(w.renewed), failed), modsettings.CertReadFailed, false, true)
	skipped := reading{kind: modsettings.SourceOnline, skipped: true}
	want(t, "skipped is not failed", w.decide(&r, nil, file(w.old), online(w.old), skipped), modsettings.CertOK, false, false)

	want(t, "no names", w.decide(with(r, "san", nil, "subject", "tbd"), nil, file(w.old)), modsettings.CertNoNames, false, true)
	want(t, "no names, odd subject", w.decide(with(r, "san", nil, "subject", "10.0.0.1 (relay)"), nil, file(w.old)), modsettings.CertNoNames, false, true)
	want(t, "names differ", w.decide(with(r, "san", []any{"example.org"}), nil, file(w.old)), modsettings.CertNamesDiffer, false, true)
	want(t, "self signed differs", w.decide(with(r, "self_signed", true), nil, file(w.old)), modsettings.CertSelfSignedDiffers, false, true)

	foreign := issue(t, w.other, certSpec{cn: "example.org", names: names, notAfter: testNow.AddDate(0, 3, 0)})
	want(t, "issuer differs", w.decide(&r, nil, file(foreign)), modsettings.CertIssuerDiffers, false, true)

	want(t, "duplicate", w.decide(&r, []rbclient.Record{rec("tls-copy", map[string]any{"fingerprint": strings.ToLower(fingerprint(w.renewed.cert))})}, file(w.renewed)),
		modsettings.CertDuplicate, false, true, fileOnly)
	o = w.decide(&r, []rbclient.Record{rec("tls-gone", map[string]any{"fingerprint": fingerprint(w.renewed.cert), "revoked": "2026-01-01"})}, file(w.renewed))
	want(t, "a revoked copy does not count", o, modsettings.CertUpdated, true, false, fileOnly)

	future := issue(t, w.ca, certSpec{cn: "example.org", names: names, notBefore: testNow.AddDate(0, 0, 2), notAfter: testNow.AddDate(0, 4, 0)})
	want(t, "not yet valid", w.decide(&r, nil, online(future)), modsettings.CertNotYetValid, false, true)

	want(t, "manual and equal", w.decide(with(r, "source", "manual"), nil, file(w.old), online(w.old)), modsettings.CertManual, false, false)
	want(t, "manual and different", w.decide(with(r, "source", nil), nil, file(w.renewed), online(w.renewed)), modsettings.CertManual, false, true)

	// a private CA the ledger does not record as the issuer is not trusted
	private := newCA(t, "Private R1", "Example Trust")
	leaf := issue(t, private, certSpec{cn: "example.org", names: names})
	o = w.decide(&r, nil, online(leaf, private))
	want(t, "untrusted", o, modsettings.CertUntrusted, false, true)
	if o.trusted[0] == nil || *o.trusted[0] {
		t.Errorf("trusted %v", o.trusted)
	}
}

// A forged chain with the right names and a CA with the right organisation is not trusted, whatever the CA record says.
func TestDecideForgedChain(t *testing.T) {
	w := newWorld(t)
	forgedCA := newCA(t, "Example R1", "Example Trust")
	forged := issue(t, forgedCA, certSpec{cn: "example.org", names: names, notAfter: testNow.AddDate(1, 0, 0)})
	r := w.record
	w.caRecord = *with(w.caRecord, "fingerprint", fingerprint(w.ca.cert))
	want(t, "forged", w.decide(&r, nil, online(forged, forgedCA)), modsettings.CertUntrusted, false, true)
	want(t, "forged, next to the real file", w.decide(&r, nil, file(w.old), online(forged, forgedCA)), modsettings.CertUntrusted, false, true)

	// the same CA is trusted once the ledger records it as the issuer
	w.caRecord = *with(w.caRecord, "fingerprint", fingerprint(forgedCA.cert))
	o := w.decide(&r, nil, online(forged, forgedCA))
	want(t, "recorded private CA", o, modsettings.CertUpdated, true, false)
}

func TestDecideChoosesTheCertificate(t *testing.T) {
	w := newWorld(t)
	r := w.record
	fileOnly, filesDiffer, addrDiffer := modsettings.NoteFileOnly, modsettings.NoteFilesDiffer, modsettings.NoteAddressesDiffer

	// the file was renewed, the server still uses the old one: nothing to write, the record already shows the old date
	o := w.decide(&r, nil, file(w.renewed), online(w.old))
	want(t, "old one served after a file update", o, modsettings.CertNotServed, false, true, filesDiffer)

	// a record that shows a later date than what is served is brought back (a rollback)
	later := with(w.recordOf(w.renewed, "certs"))
	o = w.decide(later, nil, file(w.renewed), online(w.old))
	want(t, "rollback", o, modsettings.CertNotServed, true, true, filesDiffer)
	if o.values["expires"] != "2026-12-18" || updatedRecord(later.Data, o)["fingerprint"] != fingerprint(w.old.cert) {
		t.Errorf("rollback writes the served certificate: %v", o.values)
	}
	want(t, "rollback of a manual record", w.decide(with(*later, "source", "manual"), nil, file(w.renewed), online(w.old)), modsettings.CertNotServed, false, true, filesDiffer)

	// the server has one that ends later than the record shows, in no file and before the file: nothing is written
	between := issue(t, w.ca, certSpec{cn: "example.org", names: names, notAfter: testNow.AddDate(0, 2, 0)})
	for _, record := range []*rbclient.Record{&r, with(r, "expires", "tbd")} {
		o = w.decide(record, nil, file(w.renewed), online(between))
		want(t, "not served, the record shows no later date", o, modsettings.CertNotServed, false, true, filesDiffer)
		if len(o.changed) == 0 {
			t.Error("the differences are still reported")
		}
	}

	// a directory nobody serves only gives a note
	o = w.decide(&r, nil, file(w.old), file(w.renewed), online(w.renewed))
	want(t, "leftover directory", o, modsettings.CertUpdated, true, false, filesDiffer)
	if o.values["fingerprint"] != fingerprint(w.renewed.cert) {
		t.Error("the served certificate wins over a leftover file")
	}

	// a CDN in front, same CA and names, ending later than the file
	cdn := issue(t, w.ca, certSpec{cn: "example.org", names: names, notAfter: testNow.AddDate(0, 6, 0)})
	want(t, "CDN with the same names", w.decide(&r, nil, file(w.old), online(cdn)), modsettings.CertOtherCertificate, false, true, filesDiffer)

	o = w.decide(&r, nil, file(w.renewed), file(w.old))
	want(t, "files only: the earliest", o, modsettings.CertOK, false, false, fileOnly, filesDiffer)
	o = w.decide(&r, nil, online(w.renewed), online(w.old))
	want(t, "addresses only: the earliest", o, modsettings.CertOK, false, false, addrDiffer)

	// expired, but genuine: reported as what it is, not as untrusted
	gone := issue(t, w.ca, certSpec{cn: "example.org", names: names, notBefore: testNow.AddDate(0, -4, 0), notAfter: testNow.AddDate(0, -1, 0)})
	o = w.decide(&r, nil, online(gone))
	want(t, "expired but genuine", o, modsettings.CertUpdated, true, false)
	if o.trusted[0] == nil || !*o.trusted[0] {
		t.Error("an expired certificate of a trusted CA is trusted apart from its period")
	}
}

func TestDecideSelfSigned(t *testing.T) {
	w := newWorld(t)
	spec := certSpec{cn: "relay.example.org"}
	old := issue(t, nil, spec)
	next := issue(t, nil, certSpec{cn: "relay.example.org", notAfter: testNow.AddDate(1, 0, 0)})
	r := rec("tls-relay", map[string]any{"name": "tls-relay", "kind": "tls_cert", "subject": "CN=relay.example.org", "self_signed": true, "source": "certs",
		"expires": old.cert.NotAfter.Format(dateLayout), "not_before": old.cert.NotBefore.Format(dateLayout),
		"serial": serialHex(old.cert.SerialNumber), "fingerprint": fingerprint(old.cert)})

	o := w.decide(&r, nil, online(old))
	want(t, "known", o, modsettings.CertOK, false, false)
	if o.trusted[0] != nil {
		t.Error("trust does not apply to a self-signed certificate")
	}
	o = w.decide(&r, nil, online(next))
	want(t, "replaced", o, modsettings.CertNewSelfSigned, false, true)
	if o.values["fingerprint"] != fingerprint(next.cert) || o.values["issuer"] != "" {
		t.Errorf("values %v", o.values)
	}
	// a file the administrator named vouches for it
	want(t, "replaced, in the file too", w.decide(&r, nil, file(next), online(next)), modsettings.CertUpdated, true, false)
	// an unknown one served instead of the file is not written even if it ends first
	want(t, "unknown served", w.decide(with(r, "expires", "2030-01-01"), nil, file(next), online(old)), modsettings.CertNotServed, true, true, modsettings.NoteFilesDiffer)
	want(t, "unknown served, not the known one", w.decide(with(r, "expires", "2030-01-01", "fingerprint", "tbd"), nil, file(next), online(old)),
		modsettings.CertNotServed, false, true, modsettings.NoteFilesDiffer)
}

func TestDecideIssuerAndSerial(t *testing.T) {
	w := newWorld(t)
	r := w.record
	// a serial is a number: leading zeros and case do not differ
	leading := issue(t, w.ca, certSpec{cn: "example.org", names: names, serial: big.NewInt(0x0abc)})
	o := w.decide(with(w.recordOf(leading, "certs"), "serial", "000abc"), nil, file(leading))
	want(t, "leading zero", o, modsettings.CertOK, false, false, modsettings.NoteFileOnly)
	if o.values["serial"] != "0ABC" {
		t.Errorf("serial %q", o.values["serial"])
	}
	o = w.decide(with(w.recordOf(leading, "certs"), "issuer", "tbd"), nil, file(leading))
	want(t, "issuer found", o, modsettings.CertUpdated, true, false, modsettings.NoteFileOnly)
	if !slices.Equal(o.changed, []string{"issuer"}) || o.values["issuer"] != "ca-example" {
		t.Errorf("issuer: %v %v", o.changed, o.values)
	}
	two := rec("ca-twin", map[string]any{"name": "ca-twin", "kind": "ca", "subject": "CN=Example R1,O=Example Trust,C=US"})
	o = w.decide(with(r, "issuer", "tbd"), []rbclient.Record{two}, file(w.old))
	want(t, "two CA records", o, modsettings.CertOK, false, false, modsettings.NoteFileOnly, modsettings.NoteIssuerRecordMissing)

	// a CA record is never given an issuer
	sub := issue(t, w.ca, certSpec{cn: "Example Sub", org: "Example Trust", ca: true})
	caRec := rec("ca-sub", map[string]any{"name": "ca-sub", "kind": "ca", "subject": "C=US, O=Example Trust, CN=Example Sub", "source": "certs"})
	o = w.decide(&caRec, nil, file(sub))
	want(t, "CA record", o, modsettings.CertUpdated, true, false, modsettings.NoteFileOnly)
	if slices.Contains(o.changed, "issuer") {
		t.Errorf("changed %v", o.changed)
	}

	// only the fields the module may write are compared
	e := env{all: []rbclient.Record{r}, fields: []string{"expires"}, module: "certs", roots: pool(w.ca), now: testNow}
	o = decide(&r, []reading{file(w.renewed)}, e)
	if !slices.Equal(o.changed, []string{"expires"}) || len(updatedRecord(r.Data, o)) != len(r.Data) || updatedRecord(r.Data, o)["serial"] != r.Data["serial"] {
		t.Errorf("changed %v", o.changed)
	}
}

func TestParseDNAndRecordNames(t *testing.T) {
	dn := parseDN(`C=US, O=Example, Inc., CN="Example R1"`)
	if dn["C"] != "US" || dn["O"] != "Example, Inc." || dn["CN"] != "Example R1" {
		t.Errorf("%v", dn)
	}
	if dn = parseDN(`CN=a,O=Example\, Inc.`); dn["O"] != "Example, Inc." {
		t.Errorf("%v", dn)
	}
	for subject, names := range map[string][]string{
		"Example.ORG": {"example.org"}, "*.example.org": {"*.example.org"}, "192.0.2.1": {"192.0.2.1"},
		"CN=Host.example.org, O=x": {"host.example.org"}, "O=x": nil, "host": nil, "tbd": nil, "": nil,
	} {
		if got := recordNames(map[string]any{"subject": subject}); !slices.Equal(got, names) {
			t.Errorf("%q: %v, want %v", subject, got, names)
		}
	}
}
