package infraconsole

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Action is one action of the machine's console (docs/fleet/console.md, "The actions"). The names, the argument rules, the
// timeouts and which actions cannot be cancelled are the agent's; they are repeated here so that a bad request is refused before
// anything is dialled, and so that a run knows how long to wait.
type Action struct {
	Name string `json:"name"`
	// Confirm: the action needs the administrator's explicit confirmation (confirm:true in the request).
	Confirm bool `json:"confirm"`
	// Cancellable: a cancel message stops the action. An action that is not (an upgrade, a repair, a reboot) runs to its end.
	Cancellable bool `json:"cancellable"`
	// TimeoutSeconds is the longest the agent lets the program run.
	TimeoutSeconds int `json:"timeoutSeconds"`
}

// Timeout is the action's own timeout.
func (a Action) Timeout() time.Duration { return time.Duration(a.TimeoutSeconds) * time.Second }

// The names of the actions.
const (
	ActionReboot      = "system.reboot"
	ActionUnitStatus  = "unit.status"
	ActionUnitRestart = "unit.restart"
	ActionJournalTail = "journal.tail"
	ActionAptUpdate   = "apt.update"
	ActionAptList     = "apt.upgradable"
	ActionAptUpgrade  = "apt.upgrade"
	ActionRepair      = "packages.repair"
)

// catalog is in the order the agent lists the actions in ready.
var catalog = []Action{
	{Name: ActionUnitStatus, Cancellable: true, TimeoutSeconds: 30},
	{Name: ActionJournalTail, Cancellable: true, TimeoutSeconds: 30},
	{Name: ActionAptList, Cancellable: true, TimeoutSeconds: 2 * 60},
	{Name: ActionUnitRestart, Cancellable: true, TimeoutSeconds: 120},
	{Name: ActionAptUpdate, Cancellable: true, TimeoutSeconds: 10 * 60},
	{Name: ActionAptUpgrade, Confirm: true, TimeoutSeconds: 20 * 60},
	{Name: ActionRepair, Confirm: true, TimeoutSeconds: 20 * 60},
	{Name: ActionReboot, Confirm: true, TimeoutSeconds: 30},
}

// Catalog lists the actions, in the order of the agent's ready message.
func Catalog() []Action { return append([]Action(nil), catalog...) }

// Lookup finds an action by name.
func Lookup(name string) (Action, bool) {
	for _, a := range catalog {
		if a.Name == name {
			return a, true
		}
	}
	return Action{}, false
}

// ArgError says the arguments of an action are not what the agent would accept.
type ArgError struct{ Msg string }

func (e *ArgError) Error() string { return e.Msg }

var (
	unitAnyRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,199}\.(service|socket|timer|mount|target|path)$`)
	unitServiceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,199}\.service$`)
	priorityRe    = regexp.MustCompile(`^(emerg|alert|crit|err|warning|notice|info|debug|[0-7])$`)
)

type unitArgs struct {
	Unit string `json:"unit"`
}

type journalArgs struct {
	Lines    *int   `json:"lines,omitempty"`
	Unit     string `json:"unit,omitempty"`
	Priority string `json:"priority,omitempty"`
}

type noArgs struct{}

// ValidateArgs checks the arguments of the named action the way the agent does and returns them in compact form, the form
// that is sent and written to the audit log. An absent or null object is an empty one; an unknown field is refused.
func ValidateArgs(action string, raw json.RawMessage) (json.RawMessage, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	var v any
	switch action {
	case ActionUnitStatus, ActionUnitRestart:
		var a unitArgs
		if err := decodeStrict(raw, &a); err != nil {
			return nil, &ArgError{"arguments: " + err.Error()}
		}
		re, what := unitAnyRe, "a unit name"
		if action == ActionUnitRestart {
			re, what = unitServiceRe, "a service name"
		}
		if !re.MatchString(a.Unit) {
			return nil, &ArgError{"unit is not " + what}
		}
		v = a
	case ActionJournalTail:
		var a journalArgs
		if err := decodeStrict(raw, &a); err != nil {
			return nil, &ArgError{"arguments: " + err.Error()}
		}
		if a.Lines != nil && (*a.Lines < 1 || *a.Lines > 1000) {
			return nil, &ArgError{"lines must be 1 to 1000"}
		}
		if a.Unit != "" && !unitAnyRe.MatchString(a.Unit) {
			return nil, &ArgError{"unit is not a unit name"}
		}
		if a.Priority != "" && !priorityRe.MatchString(a.Priority) {
			return nil, &ArgError{"priority is not a journal priority"}
		}
		v = a
	case ActionAptUpdate, ActionAptList, ActionAptUpgrade, ActionRepair, ActionReboot:
		var a noArgs
		if err := decodeStrict(raw, &a); err != nil {
			return nil, &ArgError{"arguments: " + err.Error()}
		}
		v = a
	default:
		return nil, &ArgError{"no such action"}
	}
	out, err := json.Marshal(v)
	if err != nil {
		return nil, &ArgError{err.Error()}
	}
	return out, nil
}

// decodeStrict decodes one JSON value into v, refusing unknown fields and anything after the value.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

var refRe = regexp.MustCompile(`^[A-Za-z0-9._-]{0,64}$`)

// ValidWho is the rule of the administrator's name in hello: 1 to 256 bytes of valid UTF-8, no control characters, no space at
// either end.
func ValidWho(s string) bool {
	if s == "" || len(s) > 256 || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	return !strings.ContainsFunc(s, unicode.IsControl)
}

// ValidRef is the rule of Rackbook's audit id in hello.
func ValidRef(s string) bool { return refRe.MatchString(s) }

func checkHello(who, ref string) error {
	if !ValidWho(who) {
		return fmt.Errorf("%w: the administrator's name is not one the machine accepts", ErrInvalid)
	}
	if !ValidRef(ref) {
		return fmt.Errorf("%w: the audit id is not one the machine accepts", ErrInvalid)
	}
	return nil
}
