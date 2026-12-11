//go:build linux

// Package console is the agent's remote console, phase 1: a fixed set of actions that an administrator can run on this
// host through Rackbook. The agent connects outward only. It holds a request open to one hub; when Rackbook asks that
// hub for this host, the hub pairs the two and the agent runs a TLS 1.3 session inside the paired byte stream. Rackbook
// is the TLS server and the agent pins its key. The agent is authenticated with an age challenge that is bound to the
// TLS session. Nothing here changes the apply cycle: the only contact with it is the infra lock.
package console

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The inner channel.
const (
	// ALPN is the protocol the TLS session inside the stream must negotiate.
	ALPN = "infra-console/1"
	// ExporterLabel is the TLS exporter label of the authentication binding.
	ExporterLabel = "EXPORTER-infra-console-auth-v1"
	// AuthPrefix starts the plaintext of the authentication challenge: AuthPrefix, the 32 byte exporter value and the
	// 32 byte nonce (86 bytes in all).
	AuthPrefix = "infra-console auth v1\n"
	// TLSServerName is the server name the agent sends; it is only a label, trust comes from the pin.
	TLSServerName = "rackbook-console"

	authPlainLen = len(AuthPrefix) + 32 + 32
	// authPlainMax is how much plaintext the agent reads: one byte more than expected, so that a longer one is seen.
	authPlainMax = authPlainLen + 1
)

// Limits.
const (
	// MaxLine is the longest line of the inner channel, in either direction.
	MaxLine = 64 << 10
	// outputChunk is the most output bytes in one output message (before escaping).
	outputChunk = 16 << 10
	// maxOutputLine is how long a marshaled output message may be; a larger one is split.
	maxOutputLine = 48 << 10
	maxIDValue    = 1<<31 - 1
	maxWho        = 256
	maxReason     = 200
)

// Message types of the inner channel.
const (
	typeAuth    = "auth"
	typeHello   = "hello"
	typeReady   = "ready"
	typeRun     = "run"
	typeStarted = "started"
	typeOutput  = "output"
	typeDone    = "done"
	typeCancel  = "cancel"
	typeEnd     = "end"
	// typeError answers a message that cannot be answered by a done (a cancel that is refused).
	typeError = "error"
)

// Error codes of an answer.
const (
	codeBadRequest     = "bad_request"
	codeRefused        = "refused"
	codeDenied         = "denied"
	codeBusy           = "busy"
	codeTimeout        = "timeout"
	codeFailed         = "failed"
	codeNotCancellable = "not_cancellable"
	codeNotFound       = "not_found"
	codeInternal       = "internal"
)

// Why a session was refused before it was ready (the audit and witness reason).
const (
	refusedPin      = "pin"
	refusedAuth     = "auth"
	refusedProtocol = "protocol"
	refusedTimeout  = "timeout"
)

var (
	// actionNameRe is the form of an action name, which the hubs also check in a witness event.
	actionNameRe = regexp.MustCompile(`^[a-z][a-z0-9]*\.[a-z][a-z0-9]*$`)
	// refRe is the form of Rackbook's audit id.
	refRe = regexp.MustCompile(`^[A-Za-z0-9._-]{0,64}$`)
	hexRe = regexp.MustCompile(`^[0-9a-f]+$`)
)

// wireError is an error answer: a code and a short message.
type wireError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *wireError) Error() string { return e.Code + ": " + e.Message }

func werr(code, msg string) *wireError { return &wireError{Code: code, Message: msg} }

// Messages from Rackbook.
type authIn struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
}

type helloMsg struct {
	Type string `json:"type"`
	Who  string `json:"who"`
	Ref  string `json:"ref"`
}

type runMsg struct {
	Type   string          `json:"type"`
	ID     int64           `json:"id"`
	Action string          `json:"action"`
	Args   json.RawMessage `json:"args"`
}

type cancelMsg struct {
	Type string `json:"type"`
	ID   int64  `json:"id"`
}

type endMsg struct {
	Type   string `json:"type"`
	Reason string `json:"reason"`
}

// Messages from the agent.
type authOut struct {
	Type  string `json:"type"`
	Host  string `json:"host"`
	Nonce string `json:"nonce"`
}

type limitsDoc struct {
	SessionSeconds int `json:"sessionSeconds"`
	IdleSeconds    int `json:"idleSeconds"`
}

type readyMsg struct {
	Type         string    `json:"type"`
	Host         string    `json:"host"`
	Session      string    `json:"session"`
	Capabilities []string  `json:"capabilities"`
	Actions      []string  `json:"actions"`
	Limits       limitsDoc `json:"limits"`
	ExpiresAt    string    `json:"expiresAt"`
}

type startedMsg struct {
	Type string `json:"type"`
	ID   int64  `json:"id"`
}

type outputMsg struct {
	Type string `json:"type"`
	ID   int64  `json:"id"`
	Data string `json:"data"`
}

type doneMsg struct {
	Type      string     `json:"type"`
	ID        int64      `json:"id"`
	OK        bool       `json:"ok"`
	Exit      int        `json:"exit"`
	TookMs    int64      `json:"tookMs"`
	Truncated bool       `json:"truncated"`
	Result    any        `json:"result,omitempty"`
	Error     *wireError `json:"error,omitempty"`
}

type errorMsg struct {
	Type    string `json:"type"`
	ID      int64  `json:"id"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// errLineTooLong ends a session: a line of the inner channel is longer than MaxLine.
var errLineTooLong = errors.New("a line is longer than the limit")

// readLine reads one line (without its newline) of at most max bytes.
func readLine(r interface {
	ReadSlice(byte) ([]byte, error)
}, max int) ([]byte, error) {
	var out []byte
	for {
		chunk, err := r.ReadSlice('\n')
		out = append(out, chunk...)
		switch {
		case err == nil:
			line := out[:len(out)-1]
			if len(line) > max {
				return nil, errLineTooLong
			}
			return line, nil
		case errors.Is(err, bufio.ErrBufferFull):
			if len(out) > max {
				return nil, errLineTooLong
			}
		default:
			return nil, err
		}
	}
}

// peekType returns the "type" of a line.
func peekType(line []byte) (string, error) {
	var h struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(line, &h); err != nil {
		return "", errors.New("not a JSON object")
	}
	if h.Type == "" {
		return "", errors.New("no type")
	}
	return h.Type, nil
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

// validWho is the rule for the administrator's name in hello.
func validWho(s string) bool {
	if s == "" || len(s) > maxWho || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	return !strings.ContainsFunc(s, unicode.IsControl)
}

// plainText reports whether s is valid UTF-8 without control characters.
func plainText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// shortText cuts s to at most n bytes at a rune boundary and replaces what is not plain text.
func shortText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "�"))
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
