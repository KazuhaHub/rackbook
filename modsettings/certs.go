package modsettings

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Certs is the console settings of the certificate sync (type certs).
type Certs struct {
	Paused       bool          `json:"paused,omitempty"`
	SyncAt       []string      `json:"sync_at,omitempty"`
	Timezone     string        `json:"timezone,omitempty"`
	Certificates []CertMonitor `json:"certificates,omitempty"`
}

// CertMonitor says where to read the certificate of one record.
type CertMonitor struct {
	Record string       `json:"record"`
	Files  []string     `json:"files,omitempty"`
	Online []CertOnline `json:"online,omitempty"`
}

// CertOnline is one TLS address to read a certificate from.
type CertOnline struct {
	Host       string `json:"host"`
	Port       int    `json:"port,omitempty"`        // 0 = 443
	ServerName string `json:"server_name,omitempty"` // empty = host
	Connect    string `json:"connect,omitempty"`     // empty = host
}

// Limits of the certs settings.
const (
	MaxCertMonitors    = 200
	MaxSourcesPerKind  = 50  // files, and addresses, of one monitor
	MaxSourcesInTotal  = 500 // files, and addresses, of all monitors
	maxCertPathLen     = 500
	maxCertRecordIDLen = 500
)

// Type implements Settings.
func (*Certs) Type() string { return TypeCerts }

// IsPaused implements Settings.
func (c *Certs) IsPaused() bool { return c.Paused }

// Schedule implements Settings.
func (c *Certs) Schedule() ([]string, string) { return c.SyncAt, c.Timezone }

// Normalize implements Settings. The order of the monitors, files and addresses is the editor's and is kept.
func (c *Certs) Normalize() {
	c.SyncAt = normTimes(c.SyncAt)
	c.Timezone = strings.TrimSpace(c.Timezone)
	if len(c.Certificates) == 0 {
		c.Certificates = nil
	}
	for i := range c.Certificates {
		m := &c.Certificates[i]
		m.Record = strings.TrimSpace(m.Record)
		if len(m.Files) == 0 {
			m.Files = nil
		}
		for j := range m.Files {
			m.Files[j] = strings.TrimSpace(m.Files[j])
		}
		if len(m.Online) == 0 {
			m.Online = nil
		}
		for j := range m.Online {
			o := &m.Online[j]
			o.Host = strings.TrimSpace(o.Host)
			o.ServerName = strings.TrimSpace(o.ServerName)
			o.Connect = strings.TrimSpace(o.Connect)
			if o.Port == 443 {
				o.Port = 0
			}
		}
	}
}

// Validate implements Settings. A record that does not exist is not refused here: the module reports it, so that renaming a record
// cannot make rackbook.yml invalid.
func (c *Certs) Validate(func(string) bool) error {
	if err := ValidTimes("sync_at", c.SyncAt); err != nil {
		return err
	}
	if err := ValidTimezone(c.Timezone); err != nil {
		return err
	}
	if len(c.Certificates) > MaxCertMonitors {
		return fmt.Errorf("certificates: at most %d entries", MaxCertMonitors)
	}
	records, files, addresses := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i, m := range c.Certificates {
		at := fmt.Sprintf("certificates[%d]", i)
		if err := validRecordID(m.Record); err != nil {
			return fmt.Errorf("%s.record: %v", at, err)
		}
		if records[m.Record] {
			return fmt.Errorf("%s.record: %q is listed twice", at, m.Record)
		}
		records[m.Record] = true
		if len(m.Files) == 0 && len(m.Online) == 0 {
			return fmt.Errorf("%s (%s): give at least one file or online address", at, m.Record)
		}
		if len(m.Files) > MaxSourcesPerKind {
			return fmt.Errorf("%s.files: at most %d", at, MaxSourcesPerKind)
		}
		if len(m.Online) > MaxSourcesPerKind {
			return fmt.Errorf("%s.online: at most %d", at, MaxSourcesPerKind)
		}
		for _, f := range m.Files {
			if err := validCertPath(f); err != nil {
				return fmt.Errorf("%s.files: %v", at, err)
			}
			if files[f] {
				return fmt.Errorf("%s.files: %q is listed twice", at, f)
			}
			files[f] = true
		}
		for _, o := range m.Online {
			if err := o.validate(); err != nil {
				return fmt.Errorf("%s.online: %v", at, err)
			}
			if k := o.key(); addresses[k] {
				return fmt.Errorf("%s.online: the address of %q (same connect address, port and server name) is listed twice", at, o.Host)
			} else {
				addresses[k] = true
			}
		}
		if len(files) > MaxSourcesInTotal {
			return fmt.Errorf("certificates: at most %d files in total", MaxSourcesInTotal)
		}
		if len(addresses) > MaxSourcesInTotal {
			return fmt.Errorf("certificates: at most %d addresses in total", MaxSourcesInTotal)
		}
	}
	return nil
}

// key identifies what is checked: where to connect, the port and the name asked for.
func (o CertOnline) key() string {
	connect, name := o.Connect, o.ServerName
	if connect == "" {
		connect = o.Host
	}
	if name == "" {
		name = o.Host
	}
	return fmt.Sprintf("%s|%d|%s", canonHost(connect), o.Port, canonHost(name))
}

// canonHost is one spelling of a host name or IP, for comparisons only.
func canonHost(h string) string {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

func (o CertOnline) validate() error {
	if o.Host == "" {
		return errors.New("host is required")
	}
	for _, f := range []struct{ name, value string }{{"host", o.Host}, {"server_name", o.ServerName}, {"connect", o.Connect}} {
		if f.value != "" && !isHost(f.value) {
			return fmt.Errorf("%s: %q is not a host name or an IP address (no scheme, port, path or *)", f.name, f.value)
		}
	}
	if o.Port < 0 || o.Port > 65535 {
		return fmt.Errorf("port: %d must be between 0 and 65535", o.Port)
	}
	return nil
}

var hostLabelRe = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$`)

func isHost(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if !hostLabelRe.MatchString(l) {
			return false
		}
	}
	// a name that ends in digits only is a mistyped IP address
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

func validCertPath(f string) error {
	if len(f) > maxCertPathLen {
		return fmt.Errorf("a path has at most %d characters", maxCertPathLen)
	}
	if !path.IsAbs(f) || path.Clean(f) != f || f == "/" || !printable(f) {
		return fmt.Errorf("%q is not an absolute, clean path of a file on the module's host", f)
	}
	return nil
}

func validRecordID(id string) error {
	if id == "" {
		return errors.New("a record id is required")
	}
	if len(id) > maxCertRecordIDLen || !printable(id) {
		return fmt.Errorf("%q is not a record id", id)
	}
	return nil
}

// printable says s is valid UTF-8 without control characters or line separators.
func printable(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || r == 0x2028 || r == 0x2029
	}) < 0
}
