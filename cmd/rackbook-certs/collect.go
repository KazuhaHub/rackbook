package main

import (
	"bytes"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/kazuhahub/rackbook/modsettings"
)

// The collect step runs as root before the check, to read certificate files the
// module's own user may not. It hands over only certificates, from files on the
// allow list, in files.json; the program that uses the network has no
// privileges.

const (
	collectedName = "files.json"
	maxFiles      = modsettings.MaxCertFound
	maxFileSize   = 256 << 10
	maxPerFile    = 5

	// Limits on the certificates handed over, so that files.json stays well
	// below what loadCollected reads.
	maxFileCerts  = 64 << 10 // of one file
	maxTotalCerts = 16 << 20 // of all files
	maxCollected  = 32 << 20 // the size of files.json that is read

	// maxCollectedAge is how old files.json may be: collect runs before each
	// check, and older output would not show a renewed file.
	maxCollectedAge = time.Hour
)

// collected is the content of files.json.
type collected struct {
	Collected time.Time       `json:"collected"`
	Files     []collectedFile `json:"files"`
	// Truncated says more files matched than were read.
	Truncated bool `json:"truncated,omitempty"`
}

type collectedFile struct {
	Path  string   `json:"path"`
	Error string   `json:"error,omitempty"` // an error code; never anything of the file
	Certs [][]byte `json:"certs,omitempty"` // DER, the leaf first
}

// limit refuses the certificates of a file that are too large, alone or
// together with those of the files before it, whose size is in *total.
func (f *collectedFile) limit(total *int) {
	n := 0
	for _, c := range f.Certs {
		n += len(c)
	}
	if n > maxFileCerts || *total+n > maxTotalCerts {
		f.Certs, f.Error = nil, modsettings.ErrTooLarge
		return
	}
	*total += n
}

// runtimeDir is the directory systemd gave the unit (RuntimeDirectory=), or "".
func runtimeDir() string { return firstDir(os.Getenv("RUNTIME_DIRECTORY")) }

// firstDir takes the first of the directories systemd lists.
func firstDir(env string) string {
	if l := filepath.SplitList(env); len(l) > 0 {
		return l[0]
	}
	return ""
}

// certificatesIn returns the certificates of a PEM file, or an error code. A
// file that holds any other kind of block, such as a key, gives nothing.
func certificatesIn(data []byte) (certs [][]byte, code string) {
	rest := data
	for {
		block, after := pem.Decode(rest)
		if block == nil {
			break
		}
		// pem.Decode skips what it cannot read: a second BEGIN means a block was passed over
		if bytes.Count(rest[:len(rest)-len(after)], []byte("-----BEGIN")) != 1 {
			return nil, modsettings.ErrHasOtherContent
		}
		rest = after
		if block.Type != "CERTIFICATE" || !looksLikeCertificate(block.Bytes) {
			return nil, modsettings.ErrHasOtherContent
		}
		certs = append(certs, block.Bytes)
	}
	if bytes.Contains(rest, []byte("-----BEGIN")) {
		return nil, modsettings.ErrHasOtherContent
	}
	if len(certs) == 0 {
		return nil, modsettings.ErrNoCertificate
	}
	if len(certs) > maxPerFile {
		certs = certs[:maxPerFile]
	}
	return certs, ""
}

// looksLikeCertificate checks the outer shape of a certificate (two sequences
// and a bit string), which no kind of private key has, so that a key labelled
// as a certificate is not handed over. The certificate itself is parsed by the
// unprivileged program.
func looksLikeCertificate(der []byte) bool {
	var c struct {
		TBS, Algorithm asn1.RawValue
		Signature      asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &c)
	seq := func(v asn1.RawValue) bool { return v.Class == asn1.ClassUniversal && v.Tag == asn1.TagSequence }
	return err == nil && len(rest) == 0 && seq(c.TBS) && seq(c.Algorithm)
}

// loadCollected reads what collect left in dir. nil with no error means there
// is nothing: collect did not run.
func loadCollected(dir string) (*collected, error) {
	if dir == "" {
		return nil, nil
	}
	f, err := os.Open(filepath.Join(dir, collectedName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var c collected
	if err := json.NewDecoder(io.LimitReader(f, maxCollected)).Decode(&c); err != nil {
		return nil, err
	}
	return &c, nil
}
