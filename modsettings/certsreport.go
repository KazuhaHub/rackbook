package modsettings

import (
	"errors"
	"fmt"
	"regexp"
	"time"
)

// What the certificate sync reports with a run, and what the server keeps and serves at GET /api/modules/{name}/checks.

// RunReport is the body of POST /api/modules/{name}/runs: a run, and for a certs module what the run found.
type RunReport struct {
	Run
	Certs *CertsDetail `json:"certs,omitempty"`
}

// CertsDetail is the result of one check of every monitored certificate.
type CertsDetail struct {
	Version  string      `json:"version"` // settings version this check used
	Finished time.Time   `json:"finished"`
	Certs    []CertInfo  `json:"certs"` // each certificate once
	Checks   []CertCheck `json:"checks"`
	Found    []CertFound `json:"found,omitempty"` // collected files, at most MaxCertFound
	Allow    []string    `json:"allow,omitempty"` // the host's file patterns
	Seen     time.Time   `json:"seen"`            // when the server received this detail; set by the server
}

// CertCheck is the outcome for one monitored record.
type CertCheck struct {
	Record  string            `json:"record"`
	State   string            `json:"state"`
	Notes   []string          `json:"notes,omitempty"`
	Problem bool              `json:"problem,omitempty"`
	Since   time.Time         `json:"since"`             // set by the server
	Values  map[string]string `json:"values,omitempty"`  // what the certificate says
	Changed []string          `json:"changed,omitempty"` // fields that differ from the record
	Cert    *int              `json:"cert,omitempty"`    // index in Certs
	Other   string            `json:"other,omitempty"`   // another record, for state duplicate
	Sources []CertSource      `json:"sources"`
}

// CertSource is what one file or address gave.
type CertSource struct {
	Kind    string `json:"kind"` // file | online
	Target  string `json:"target"`
	Address string `json:"address,omitempty"` // the IP that answered
	Error   string `json:"error,omitempty"`
	Skipped bool   `json:"skipped,omitempty"` // IPv6 without a route
	Cert    *int   `json:"cert,omitempty"`    // index in Certs
	Trusted *bool  `json:"trusted,omitempty"`
	NameOK  *bool  `json:"name_ok,omitempty"`
}

// CertInfo describes one certificate.
type CertInfo struct {
	Names       []string  `json:"names"` // at most MaxCertNames
	MoreNames   int       `json:"more_names,omitempty"`
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Serial      string    `json:"serial"`
	Fingerprint string    `json:"fingerprint"`
	SelfSigned  bool      `json:"self_signed,omitempty"`
}

// CertFound is a certificate file the module may read, whether or not a record monitors it.
type CertFound struct {
	Path    string   `json:"path"`
	Error   string   `json:"error,omitempty"`
	Cert    *int     `json:"cert,omitempty"`    // index in Certs
	Suggest []string `json:"suggest,omitempty"` // record ids
}

// Values of CertSource.Kind.
const (
	SourceFile   = "file"
	SourceOnline = "online"
)

// States of a check (CertCheck.State).
const (
	CertOK                = "ok"
	CertUpdated           = "updated"
	CertManual            = "manual" // the record is still kept by hand; Problem says whether it differs
	CertReadFailed        = "read_failed"
	CertNotServed         = "not_served"
	CertOtherCertificate  = "other_certificate"
	CertUntrusted         = "untrusted"
	CertNewSelfSigned     = "new_self_signed"
	CertNamesDiffer       = "names_differ"
	CertNoNames           = "no_names"
	CertSelfSignedDiffers = "self_signed_differs"
	CertIssuerDiffers     = "issuer_differs"
	CertDuplicate         = "duplicate"
	CertNotYetValid       = "not_yet_valid"
	CertRecordMissing     = "record_missing"
	CertRevoked           = "revoked"
	CertOtherSource       = "other_source"
	CertWriteRefused      = "write_refused"
)

// Notes of a check (CertCheck.Notes).
const (
	NoteFileOnly            = "file_only"
	NoteFilesDiffer         = "files_differ"
	NoteAddressesDiffer     = "addresses_differ"
	NoteIssuerRecordMissing = "issuer_record_missing"
)

// Error codes of a source (CertSource.Error, CertFound.Error).
const (
	ErrFileNotAllowed    = "not_allowed"
	ErrFileMissing       = "file_missing"
	ErrNotCollected      = "not_collected"
	ErrNotRegular        = "not_regular"
	ErrTooLarge          = "too_large"
	ErrHasOtherContent   = "has_other_content"
	ErrNoCertificate     = "no_certificate"
	ErrParseFailed       = "parse_failed"
	ErrDNS               = "dns"
	ErrRefused           = "refused"
	ErrTimeout           = "timeout"
	ErrNotTLS            = "not_tls"
	ErrAddressNotAllowed = "address_not_allowed"
	ErrNotFinished       = "not_finished"
	ErrOther             = "other"
)

// Limits of a report.
const (
	MaxCertFound = 500
	MaxCertNames = 20
)

var stateRe = regexp.MustCompile(`^[a-z_]{1,40}$`)

// Validate checks what the server relies on: the lists it counts and shows stay within their limits, every index points at a
// certificate, and the words that end up in a mail (record ids and states) are single lines. A state this version does not know is
// accepted, so a newer module can report to an older server.
func (d *CertsDetail) Validate() error {
	if len(d.Version) > 64 {
		return errors.New("certs.version is too long")
	}
	if len(d.Checks) > MaxCertMonitors {
		return fmt.Errorf("certs.checks: at most %d", MaxCertMonitors)
	}
	if len(d.Found) > MaxCertFound {
		return fmt.Errorf("certs.found: at most %d", MaxCertFound)
	}
	for _, c := range d.Certs {
		if len(c.Names) > MaxCertNames {
			return fmt.Errorf("certs.certs: at most %d names each", MaxCertNames)
		}
	}
	index := func(i *int) bool { return i == nil || (*i >= 0 && *i < len(d.Certs)) }
	seen := map[string]bool{}
	for _, c := range d.Checks {
		if validRecordID(c.Record) != nil || seen[c.Record] {
			return errors.New("certs.checks: every check names one record, once")
		}
		seen[c.Record] = true
		if !stateRe.MatchString(c.State) {
			return errors.New("certs.checks: state must be a lower-case word")
		}
		if c.Other != "" && validRecordID(c.Other) != nil {
			return errors.New("certs.checks: other is not a record id")
		}
		if !index(c.Cert) {
			return errors.New("certs.checks: cert is out of range")
		}
		for _, s := range c.Sources {
			if !index(s.Cert) {
				return errors.New("certs.checks.sources: cert is out of range")
			}
		}
	}
	for _, f := range d.Found {
		if !index(f.Cert) {
			return errors.New("certs.found: cert is out of range")
		}
	}
	return nil
}
