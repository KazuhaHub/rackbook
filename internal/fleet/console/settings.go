//go:build linux

package console

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
	"time"

	"github.com/kazuhahub/rackbook/internal/fleet/hubtrust"
)

// Default places of the console's files.
const (
	DefaultSettingsPath = "/etc/infra/console.json"
	// DefaultOffPath is the off switch: if this exists, as any kind of file, the console is off.
	DefaultOffPath = "/etc/infra/console.off"
)

const (
	maxSettingsSize       = 16 << 10
	defaultSessionSeconds = 1800
	defaultIdleSeconds    = 600
)

// ErrMissing is the reason of a host that has no console.json: the console is simply not set up there.
var ErrMissing = errors.New("console.json is missing")

// ErrSwitchedOff is the reason of a host with console.off.
var ErrSwitchedOff = errors.New("switched off by console.off")

// settingsOwner is the user id that must own console.json (a variable so that tests need not run as root).
var settingsOwner uint32 = 0

// Settings is a valid console.json.
type Settings struct {
	Host         string
	Hub          string
	RackbookKeys []string
	Capabilities []string
	// SessionSeconds and IdleSeconds are the limits of a session (the defaults, or lower).
	SessionSeconds, IdleSeconds int

	raw []byte
}

// SessionLimit is the absolute length of a session.
func (s Settings) SessionLimit() time.Duration { return time.Duration(s.SessionSeconds) * time.Second }

// IdleLimit is how long a session may wait for the next action.
func (s Settings) IdleLimit() time.Duration { return time.Duration(s.IdleSeconds) * time.Second }

// Same reports whether o was read from the same bytes.
func (s Settings) Same(o Settings) bool { return bytes.Equal(s.raw, o.raw) }

type settingsFile struct {
	APIVersion     string   `json:"apiVersion"`
	Host           string   `json:"host"`
	Hub            string   `json:"hub"`
	RackbookKeys   []string `json:"rackbookKeys"`
	Capabilities   []string `json:"capabilities"`
	SessionSeconds *int     `json:"sessionSeconds"`
	IdleSeconds    *int     `json:"idleSeconds"`
}

// Load reads the console's settings. err is nil exactly when the console is on; otherwise it says why it is off
// (ErrMissing for a host that has no console.json, ErrSwitchedOff for console.off) and reason is its text. offPath is
// checked first. host is this host's name and hubs are the hubs of its join token.
func Load(path, offPath, host string, hubs []string) (s Settings, reason string, err error) {
	defer func() {
		if err != nil {
			reason = err.Error()
		}
	}()
	if offPath != "" {
		if _, serr := os.Lstat(offPath); serr == nil || !errors.Is(serr, fs.ErrNotExist) {
			// A host that has the switch but no console.json is a host without a console: say so.
			if _, jerr := os.Lstat(path); errors.Is(jerr, fs.ErrNotExist) {
				return Settings{}, "", ErrMissing
			}
			return Settings{}, "", ErrSwitchedOff
		}
	}
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Settings{}, "", ErrMissing
	}
	if err != nil {
		return Settings{}, "", fmt.Errorf("console.json: %v", err)
	}
	if !fi.Mode().IsRegular() {
		return Settings{}, "", errors.New("console.json is not a regular file (a symlink is refused)")
	}
	if sys, ok := fi.Sys().(*syscall.Stat_t); !ok || sys.Uid != settingsOwner {
		return Settings{}, "", fmt.Errorf("console.json is not owned by uid %d", settingsOwner)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return Settings{}, "", fmt.Errorf("console.json has mode %04o: it must not be writable by group or others", fi.Mode().Perm())
	}
	if fi.Size() > maxSettingsSize {
		return Settings{}, "", fmt.Errorf("console.json is larger than %d bytes", maxSettingsSize)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return Settings{}, "", fmt.Errorf("console.json: %v", err)
	}
	defer f.Close()
	if fi2, err := f.Stat(); err != nil || !os.SameFile(fi, fi2) {
		return Settings{}, "", errors.New("console.json changed while it was read")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSettingsSize+1))
	if err != nil {
		return Settings{}, "", fmt.Errorf("console.json: %v", err)
	}
	if len(data) > maxSettingsSize {
		return Settings{}, "", fmt.Errorf("console.json is larger than %d bytes", maxSettingsSize)
	}
	var doc settingsFile
	if err := decodeStrict(data, &doc); err != nil {
		return Settings{}, "", fmt.Errorf("console.json: %v", err)
	}
	out := Settings{Host: doc.Host, Hub: doc.Hub, RackbookKeys: doc.RackbookKeys, Capabilities: doc.Capabilities,
		SessionSeconds: defaultSessionSeconds, IdleSeconds: defaultIdleSeconds, raw: data}
	if doc.APIVersion != "v1" {
		return Settings{}, "", errors.New(`console.json: apiVersion must be "v1"`)
	}
	if doc.Host != host {
		return Settings{}, "", errors.New("console.json: host is not this host")
	}
	known := false
	for _, h := range hubs {
		if h == doc.Hub {
			known = true
		}
	}
	if !known {
		return Settings{}, "", errors.New("console.json: hub is not one of this host's hubs")
	}
	if n := len(doc.RackbookKeys); n < 1 || n > 4 {
		return Settings{}, "", errors.New("console.json: rackbookKeys must have 1 to 4 entries")
	}
	seen := map[string]bool{}
	for _, k := range doc.RackbookKeys {
		if _, err := hubtrust.ParsePin(k); err != nil {
			return Settings{}, "", fmt.Errorf("console.json: rackbookKeys: %v", err)
		}
		if seen[k] {
			return Settings{}, "", errors.New("console.json: rackbookKeys has a key twice")
		}
		seen[k] = true
	}
	// Phase 1 has one capability. Anything else (read, for instance) is a setting that this agent cannot honour, so the
	// console stays off.
	if len(doc.Capabilities) != 1 || doc.Capabilities[0] != "actions" {
		return Settings{}, "", errors.New(`console.json: capabilities must be exactly ["actions"]`)
	}
	if v := doc.SessionSeconds; v != nil {
		if *v < 60 || *v > defaultSessionSeconds {
			return Settings{}, "", fmt.Errorf("console.json: sessionSeconds must be 60 to %d", defaultSessionSeconds)
		}
		out.SessionSeconds = *v
	}
	if v := doc.IdleSeconds; v != nil {
		if *v < 60 || *v > defaultIdleSeconds {
			return Settings{}, "", fmt.Errorf("console.json: idleSeconds must be 60 to %d", defaultIdleSeconds)
		}
		out.IdleSeconds = *v
	}
	return out, "", nil
}
