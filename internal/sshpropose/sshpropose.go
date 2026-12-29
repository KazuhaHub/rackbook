// Package sshpropose keeps the SSH public keys that an AI client has proposed
// over MCP and that wait for a person to check them in the console. They live in
// memory only and grant nothing: a key reaches the fleet's list only when the
// person adds it on the SSH keys page and saves, through the same edit as any
// other key. The package never reads or writes a repository.
package sshpropose

import (
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kazuhahub/rackbook/internal/ansiblerepo"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/roles"
)

const (
	// TTL is how long a proposal waits.
	TTL = time.Hour
	// MaxPerOwner is how many proposals of one person may wait at once. A further one is refused: an old one is never
	// pushed out. There is no overall cap, because only administrators may propose.
	MaxPerOwner = 5

	maxKeyBytes = 1024
)

// Proposal is one waiting key.
type Proposal struct {
	ID          string
	Name        string
	Key         string // "<type> <base64>", without the comment
	Type        string
	Fingerprint string
	Client      string // the name the client gave itself
	Expires     time.Time

	owner, grant string // owner = roles.FoldASCII(identity ID)
}

// InputError says why a key or a name is not accepted. Neither field ever holds the input.
type InputError struct {
	Code string // ssh.key_format, ssh.key_rsa, ssh.key_decode or ssh.name
	Msg  string
}

func (e *InputError) Error() string { return e.Msg }

var (
	// ErrFull says the person already has MaxPerOwner proposals waiting.
	ErrFull = errors.New("5 keys are already waiting: dismiss one on the page or wait up to one hour")
	// ErrNoGrant says the caller has no built-in OAuth grant to tie the proposal to.
	ErrNoGrant = errors.New("only a client signed in through this server's own authorization page can propose keys")
)

// Store holds the proposals. The zero value works.
type Store struct {
	// Now is the clock; nil = time.Now.
	Now func() time.Time
	// Live says whether the grant a proposal came from still exists; nil = always. It must not call back into the store.
	Live func(owner, grant string) bool
	// OnNew is called once for each new proposal, not for a renewed one, outside the lock (the audit record).
	OnNew func(*auth.Identity, Proposal)

	mu    sync.Mutex
	items []Proposal // oldest first
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// prune drops what has expired or whose grant is gone. The caller holds the lock.
func (s *Store) prune(now time.Time) {
	s.items = slices.DeleteFunc(s.items, func(p Proposal) bool {
		return !now.Before(p.Expires) || s.Live != nil && !s.Live(p.owner, p.grant)
	})
}

// parse checks the input and gives the key without its comment.
func parse(key, name string) (Proposal, error) {
	key = strings.TrimSpace(key)
	// InspectSSHKey reads words and would join lines, so a second line is refused here
	if len(key) > maxKeyBytes || strings.ContainsAny(key, "\n\r\v\f\u0085\u2028\u2029") {
		return Proposal{}, &InputError{"ssh.key_format", "send one public key line of at most 1024 bytes"}
	}
	info, issue := ansiblerepo.InspectSSHKey(key)
	if issue != nil {
		return Proposal{}, &InputError{issue.Code, issue.Message}
	}
	if !ansiblerepo.ValidSSHKeyName(name) {
		return Proposal{}, &InputError{"ssh.name", "the name must be a-z, 0-9 and dashes, start with a letter or digit and have at most 64 characters"}
	}
	f := strings.Fields(info.Key)
	return Proposal{Name: name, Key: f[0] + " " + f[1], Type: info.Type, Fingerprint: info.Fingerprint}, nil
}

// Add keeps a proposal of who's. The same person, grant and key again renews the name, client and expiry of the one
// that waits.
func (s *Store) Add(who *auth.Identity, key, name string) (Proposal, error) {
	if who == nil || who.Grant == "" || who.ID == "" {
		return Proposal{}, ErrNoGrant
	}
	p, err := parse(key, name)
	if err != nil {
		return Proposal{}, err
	}
	p.owner, p.grant, p.Client = roles.FoldASCII(who.ID), who.Grant, who.Client

	s.mu.Lock()
	now := s.now()
	s.prune(now)
	p.Expires = now.Add(TTL)
	waiting := 0
	for i := range s.items {
		x := &s.items[i]
		if x.owner != p.owner {
			continue
		}
		if x.grant == p.grant && x.Key == p.Key {
			x.Name, x.Client, x.Expires = p.Name, p.Client, p.Expires
			out := *x
			s.mu.Unlock()
			return out, nil
		}
		waiting++
	}
	if waiting >= MaxPerOwner {
		s.mu.Unlock()
		return Proposal{}, ErrFull
	}
	p.ID = rand.Text()
	s.items = append(s.items, p)
	s.mu.Unlock()
	if s.OnNew != nil {
		s.OnNew(who, p)
	}
	return p, nil
}

// List is what waits for owner (roles.FoldASCII of the identity), oldest first. A nil store has nothing.
func (s *Store) List(owner string) []Proposal {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(s.now())
	var out []Proposal
	for _, p := range s.items {
		if p.owner == owner {
			out = append(out, p)
		}
	}
	return out
}

// Remove dismisses one of owner's proposals. It is false for one that is unknown, expired or somebody else's.
func (s *Store) Remove(owner, id string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(s.now())
	i := slices.IndexFunc(s.items, func(p Proposal) bool { return p.ID == id && p.owner == owner })
	if i < 0 {
		return false
	}
	s.items = slices.Delete(s.items, i, i+1)
	return true
}
