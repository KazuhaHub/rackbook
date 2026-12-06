package accounts

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The changes an account makes to itself on My account (docs/design-local-accounts.md, 5.12): the password, the
// second factors, the sessions and the notices. Each is one Store.Change, audited before it is made, like every change
// of the store: the same single writer the administrators' changes and the command line go through.
//
// What ends sessions: a new password, a replaced or removed factor and "sign out everywhere" renew the account's session
// id and secret, so every session of the account ends, the caller's own included (the console then issues the caller a
// fresh one). Adding a factor changes nothing for the sessions that exist.

var (
	// ErrLastFactor refuses removing the last second factor: it is mandatory (2.2).
	ErrLastFactor = errors.New("the last second factor cannot be removed: add another first")
	// ErrNoSuchFactor says the account has no such passkey or no authenticator.
	ErrNoSuchFactor = errors.New("there is no such second factor")
	// ErrTooManyPasskeys is the limit of MaxPasskeys.
	ErrTooManyPasskeys = errors.New("an account holds at most 10 passkeys")
	// ErrCredentialUsed says the passkey's credential id is already registered (here or on another account).
	ErrCredentialUsed = errors.New("this passkey is already registered")
	// ErrSessionEnded says the session that asked for the change is no longer the account's current one: the sessions were ended
	// (sign out everywhere, an administrator, a password change) after the request began.
	ErrSessionEnded = errors.New("this session has ended")
	// ErrUnknownNetwork refuses a change that would end the sessions of a restricted (or passkey_only) account that has no passkey, from a network
	// the account does not know: it would forget every known network, and the holder could not sign in again once the session expires.
	ErrUnknownNetwork = errors.New("use a network you have signed in from, or add a passkey first")
	// ErrNotLive says the account is not one that can use My account (active, restricted or passkey_only).
	ErrNotLive = errors.New("the account cannot do this in its present state")
)

// CredentialID is the form of a passkey's credential id the console and the audit log use: base64url, no padding.
func CredentialID(id []byte) string { return base64.RawURLEncoding.EncodeToString(id) }

// SessionRef names the session that asks for a change: its id (renewed with the session secret whenever the sessions end) and when it was
// issued. A change checks it inside the writer, so a session that was ended while the request was being prepared (the hash of a new
// password, the check of a code) cannot make the change, and nothing is issued to it afterwards. An empty SID skips the check (the tests).
type SessionRef struct {
	SID    string
	Issued time.Time
	// NISTCap is the cap in force (8.4), so that the rules below read the state the failures in memory lead to, as sign-in does, and
	// not only the stored one that the next tick writes. 0 = the stored state.
	NISTCap int
	// Bucket is the network of the request (8.1). A change that ends the sessions keeps this network among the account's known ones, only if it is
	// already known, and forgets every other.
	Bucket string
}

// derived is the state of the account as sign-in sees it: the stored one moved forward by the failures in its cell.
func (s *Store) derived(a *Account, cap int) string {
	if cap <= 0 {
		return a.State
	}
	s.cells.mu.Lock()
	defer s.cells.mu.Unlock()
	if c := s.cells.m[a.Username]; c != nil {
		return StateForCount(a.State, c.Fails, cap)
	}
	return StateForCount(a.State, a.ConsecutiveFailures, cap)
}

// current says the session is still the account's: the same id, and not issued before the account's credentials_valid_after.
func (r SessionRef) current(a *Account) bool {
	if r.SID == "" {
		return true
	}
	if a.SID == "" || r.SID != a.SID {
		return false
	}
	return r.Issued.IsZero() || a.CredentialsValidAfter.IsZero() || !r.Issued.Before(a.CredentialsValidAfter.Truncate(time.Second))
}

// selfChange runs fn on the live account username as the account itself, from the session ref. It returns the account's session id after
// the change, which a caller that keeps its session issues it again under.
func (s *Store) selfChange(ref SessionRef, username, addr, event, code string, detail []string, fn func(a *Account, st *State) error) (string, error) {
	snap := s.Snapshot()
	a := snap.Accounts[username]
	if a == nil {
		return "", ErrNoSuchUser
	}
	by := Self(username, a.Name, addr)
	var sid string
	_, err := s.Change(by.ev(event, "", code, detail...), func(st *State) error {
		cur := st.Accounts[username]
		if cur == nil {
			return ErrNoSuchUser
		}
		if !cur.Live() {
			return ErrNotLive
		}
		if !ref.current(cur) {
			return ErrSessionEnded
		}
		if err := fn(cur, st); err != nil {
			return err
		}
		sid = cur.SID
		return nil
	})
	return sid, err
}

// keepOnly keeps, among the account's known networks, only bucket, and only if it is already known and fresh. It never adds one.
func keepOnly(a *Account, bucket string, now time.Time) {
	var keep []GoodBucket
	for _, g := range a.GoodBuckets {
		if bucket != "" && g.Bucket == bucket && now.Sub(g.Last) < goodNetworkAge {
			keep = append(keep, g)
		}
	}
	a.GoodBuckets = keep
}

// locksOut says ending the sessions from this request would leave the account unable to sign in: it is restricted or passkey_only (the state
// the failures in memory lead to), has no passkey, and the request's network is not already known (every known network would be forgotten).
func (s *Store) locksOut(a *Account, ref SessionRef) bool {
	st := s.derived(a, ref.NISTCap)
	return (st == StateRestricted || st == StatePasskeyOnly) && len(a.Passkeys) == 0 && !a.knows(ref.Bucket, s.eng.c.Now())
}

// SignOutLocksOut says that signing out everywhere from this request would leave the account with no way in but a passkey or an administrator's
// Unlock: the console warns before it is confirmed. Sign out everywhere itself is never refused.
func (s *Store) SignOutLocksOut(username string, ref SessionRef) bool {
	a := s.Snapshot().Accounts[username]
	return a != nil && s.locksOut(a, ref)
}

// knows says the account knows bucket now.
func (a *Account) knows(bucket string, now time.Time) bool {
	for _, g := range a.GoodBuckets {
		if bucket != "" && g.Bucket == bucket && now.Sub(g.Last) < goodNetworkAge {
			return true
		}
	}
	return false
}

// endSessions renews the session id and secret, as EndSessions does, and forgets the known networks except the one the holder is on, when
// that one is already known (4.2). A restricted account signs in only from a known network (8.4), so the network the holder is working from
// is kept and they can sign in again; every other is forgotten, because a network that stays known for thirty days would let whoever
// last signed in from it push the account to passkey_only again after the holder changed their password (and the holder with only an
// authenticator would be locked out). Nothing is ever added here.
func endSessions(a *Account, bucket string, now time.Time) error {
	keepOnly(a, bucket, now)
	a.ReauthFailures = 0 // the sessions that failed re-authentications are gone: the count starts again (5.7)
	a.ReauthEpoch++
	return a.RenewSessions()
}

// ChangePassword sets a new password (the PHC string, already checked against the rules and hashed) and ends every
// session of the account. The caller has re-authenticated.
func (s *Store) ChangePassword(ref SessionRef, username, addr, phc string) (string, error) {
	if phc == "" {
		return "", errors.New("a password is required")
	}
	return s.selfChange(ref, username, addr, "password_changed", "", nil, func(a *Account, _ *State) error {
		if s.locksOut(a, ref) {
			return ErrUnknownNetwork
		}
		a.Password = phc
		return endSessions(a, ref.Bucket, s.eng.c.Now())
	})
}

// SetTOTP enrols the authenticator, replacing the one the account has (one TOTP per account, 5.4). A replacement ends
// the sessions of the account; a first authenticator does not.
func (s *Store) SetTOTP(ref SessionRef, username, addr string, t *TOTP) (string, error) {
	if t == nil || len(t.Secret) == 0 {
		return "", errors.New("an authenticator is required")
	}
	return s.selfChange(ref, username, addr, "factor_added", "totp", nil, func(a *Account, _ *State) error {
		if s.locksOut(a, ref) {
			return ErrUnknownNetwork
		}
		replace := a.TOTP != nil
		a.TOTP = t
		if replace {
			return endSessions(a, ref.Bucket, s.eng.c.Now())
		}
		return nil
	})
}

// RemoveTOTP removes the authenticator. It is refused (ErrLastFactor) when the account has no passkey, and ends the
// sessions of the account.
func (s *Store) RemoveTOTP(ref SessionRef, username, addr string) (string, error) {
	return s.selfChange(ref, username, addr, "factor_removed", "totp", nil, func(a *Account, _ *State) error {
		if a.TOTP == nil {
			return ErrNoSuchFactor
		}
		if len(a.Passkeys) == 0 {
			return ErrLastFactor
		}
		a.TOTP = nil
		return endSessions(a, ref.Bucket, s.eng.c.Now())
	})
}

// AddPasskey adds a passkey (at most MaxPasskeys). A credential id that is registered anywhere in the store is refused.
func (s *Store) AddPasskey(ref SessionRef, username, addr string, p Passkey) error {
	if len(p.ID) == 0 {
		return errors.New("a passkey is required")
	}
	want := CredentialID(p.ID)
	_, err := s.selfChange(ref, username, addr, "factor_added", "passkey", []string{"name:" + p.Name, "credential:" + want}, func(a *Account, st *State) error {
		if len(a.Passkeys) >= MaxPasskeys {
			return ErrTooManyPasskeys
		}
		for _, n := range st.Names() {
			for _, k := range st.Accounts[n].Passkeys {
				if CredentialID(k.ID) == want {
					return ErrCredentialUsed
				}
			}
		}
		a.Passkeys = append(a.Passkeys, p)
		return nil
	})
	return err
}

func findPasskey(a *Account, id string) int {
	return slices.IndexFunc(a.Passkeys, func(k Passkey) bool { return CredentialID(k.ID) == id })
}

// RenamePasskey gives the passkey with this id (base64url) a new name.
func (s *Store) RenamePasskey(ref SessionRef, username, addr, id, name string) error {
	_, err := s.selfChange(ref, username, addr, "factor_renamed", "passkey", []string{"credential:" + id}, func(a *Account, _ *State) error {
		i := findPasskey(a, id)
		if i < 0 {
			return ErrNoSuchFactor
		}
		a.Passkeys[i].Name = name
		return nil
	})
	return err
}

// RemovePasskey removes the passkey with this id (base64url). It is refused (ErrLastFactor) when it is the account's last
// second factor, and ends the sessions of the account.
func (s *Store) RemovePasskey(ref SessionRef, username, addr, id string) (string, error) {
	var name string
	snap := s.Snapshot()
	if a := snap.Accounts[username]; a != nil {
		if i := findPasskey(a, id); i >= 0 {
			name = a.Passkeys[i].Name
		}
	}
	return s.selfChange(ref, username, addr, "factor_removed", "passkey", []string{"name:" + name, "credential:" + id}, func(a *Account, _ *State) error {
		i := findPasskey(a, id)
		if i < 0 {
			return ErrNoSuchFactor
		}
		if a.TOTP == nil && len(a.Passkeys) == 1 {
			return ErrLastFactor
		}
		// a factor that exists is not a factor that works: in passkey_only (8.4) only a passkey signs the account in, so its last
		// passkey stays whatever else the account holds
		eff := s.derived(a, ref.NISTCap)
		if eff == StatePasskeyOnly && len(a.Passkeys) == 1 {
			return ErrLastFactor
		}
		// a restricted account signs in with its password only from a known network: without this network known, its last passkey is the way in
		if eff == StateRestricted && len(a.Passkeys) == 1 && !a.knows(ref.Bucket, s.eng.c.Now()) {
			return ErrLastFactor
		}
		a.Passkeys = slices.Delete(a.Passkeys, i, i+1)
		return endSessions(a, ref.Bucket, s.eng.c.Now())
	})
}

// NoticesSeen clears the notices the holder has now been shown (an administrator's reset, disable, enable or unlock of
// the account, 4.2). It is a change of its own, so that the log says when the holder saw them. Nothing is written when
// there is nothing to clear.
func (s *Store) NoticesSeen(ref SessionRef, username, addr string, upTo time.Time) error {
	if a := s.Snapshot().Accounts[username]; a == nil || len(a.Notices) == 0 {
		return nil
	}
	_, err := s.selfChange(ref, username, addr, "account_notices_seen", "", nil, func(a *Account, _ *State) error {
		a.Notices = slices.DeleteFunc(a.Notices, func(n Notice) bool { return !n.Time.After(upTo) })
		return nil
	})
	return err
}

// EndSessionsRevoking is EndSessions that also records the account's API tokens and OAuth grants as revoked (5.11,
// "Also revoke my API tokens and app connections"): they are pending in the same change and the account's
// credentials_valid_after is set, so every one made before now is refused.
func (s *Store) EndSessionsRevoking(by Actor, username, reason string, rev Revocations, now time.Time) error {
	if rev.Empty() {
		return s.EndSessions(by, username, reason, now)
	}
	ev := by.ev("sessions_ended", username, "", revDetail(rev)...)
	ev.Reason = reason
	if !by.IsCLI() && by.Identity == "local:"+username {
		ev.Target = "" // the account acting on itself
	}
	_, err := s.Change(ev, func(st *State) error {
		a := st.Accounts[username]
		if a == nil {
			return ErrNoSuchUser
		}
		if a.State == StateRemoved {
			return fmt.Errorf("%w: the account is removed", ErrBadState)
		}
		a.CredentialsValidAfter = now.UTC()
		mergeRevocations(&a.PendingRevocations, rev)
		if by.Identity == "local:"+username && by.Method == "local" && reason == "self" { // the holder's own: the network they are on stays
			return endSessions(a, by.Bucket, now)
		}
		a.GoodBuckets = nil
		return endSessions(a, "", now)
	})
	return err
}
