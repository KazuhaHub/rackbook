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
	// ErrNotLive says the account is not one that can use My account (active, restricted or passkey_only).
	ErrNotLive = errors.New("the account cannot do this in its present state")
)

// CredentialID is the form of a passkey's credential id the console and the audit log use: base64url, no padding.
func CredentialID(id []byte) string { return base64.RawURLEncoding.EncodeToString(id) }

// selfChange runs fn on the live account username as the account itself.
func (s *Store) selfChange(username, addr, event, code string, detail []string, fn func(a *Account, st *State) error) error {
	snap := s.Snapshot()
	a := snap.Accounts[username]
	if a == nil {
		return ErrNoSuchUser
	}
	by := Self(username, a.Name, addr)
	_, err := s.Change(by.ev(event, "", code, detail...), func(st *State) error {
		cur := st.Accounts[username]
		if cur == nil {
			return ErrNoSuchUser
		}
		if !cur.Live() {
			return ErrNotLive
		}
		return fn(cur, st)
	})
	return err
}

// endSessions renews the session id and secret and forgets the known networks, as EndSessions does.
func endSessions(a *Account) error {
	a.GoodBuckets = nil
	a.ReauthFailures = 0 // the sessions that failed re-authentications are gone: the count starts again (5.7)
	a.ReauthEpoch++
	return a.RenewSessions()
}

// ChangePassword sets a new password (the PHC string, already checked against the rules and hashed) and ends every
// session of the account. The caller has re-authenticated.
func (s *Store) ChangePassword(username, addr, phc string) error {
	if phc == "" {
		return errors.New("a password is required")
	}
	return s.selfChange(username, addr, "password_changed", "", nil, func(a *Account, _ *State) error {
		a.Password = phc
		return endSessions(a)
	})
}

// SetTOTP enrols the authenticator, replacing the one the account has (one TOTP per account, 5.4). A replacement ends
// the sessions of the account; a first authenticator does not.
func (s *Store) SetTOTP(username, addr string, t *TOTP) error {
	if t == nil || len(t.Secret) == 0 {
		return errors.New("an authenticator is required")
	}
	return s.selfChange(username, addr, "factor_added", "totp", nil, func(a *Account, _ *State) error {
		replace := a.TOTP != nil
		a.TOTP = t
		if replace {
			return endSessions(a)
		}
		return nil
	})
}

// RemoveTOTP removes the authenticator. It is refused (ErrLastFactor) when the account has no passkey, and ends the
// sessions of the account.
func (s *Store) RemoveTOTP(username, addr string) error {
	return s.selfChange(username, addr, "factor_removed", "totp", nil, func(a *Account, _ *State) error {
		if a.TOTP == nil {
			return ErrNoSuchFactor
		}
		if len(a.Passkeys) == 0 {
			return ErrLastFactor
		}
		a.TOTP = nil
		return endSessions(a)
	})
}

// AddPasskey adds a passkey (at most MaxPasskeys). A credential id that is registered anywhere in the store is refused.
func (s *Store) AddPasskey(username, addr string, p Passkey) error {
	if len(p.ID) == 0 {
		return errors.New("a passkey is required")
	}
	want := CredentialID(p.ID)
	return s.selfChange(username, addr, "factor_added", "passkey", []string{"name:" + p.Name, "credential:" + want}, func(a *Account, st *State) error {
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
}

func findPasskey(a *Account, id string) int {
	return slices.IndexFunc(a.Passkeys, func(k Passkey) bool { return CredentialID(k.ID) == id })
}

// RenamePasskey gives the passkey with this id (base64url) a new name.
func (s *Store) RenamePasskey(username, addr, id, name string) error {
	return s.selfChange(username, addr, "factor_renamed", "passkey", []string{"credential:" + id}, func(a *Account, _ *State) error {
		i := findPasskey(a, id)
		if i < 0 {
			return ErrNoSuchFactor
		}
		a.Passkeys[i].Name = name
		return nil
	})
}

// RemovePasskey removes the passkey with this id (base64url). It is refused (ErrLastFactor) when it is the account's last
// second factor, and ends the sessions of the account.
func (s *Store) RemovePasskey(username, addr, id string) error {
	var name string
	snap := s.Snapshot()
	if a := snap.Accounts[username]; a != nil {
		if i := findPasskey(a, id); i >= 0 {
			name = a.Passkeys[i].Name
		}
	}
	return s.selfChange(username, addr, "factor_removed", "passkey", []string{"name:" + name, "credential:" + id}, func(a *Account, _ *State) error {
		i := findPasskey(a, id)
		if i < 0 {
			return ErrNoSuchFactor
		}
		if a.TOTP == nil && len(a.Passkeys) == 1 {
			return ErrLastFactor
		}
		a.Passkeys = slices.Delete(a.Passkeys, i, i+1)
		return endSessions(a)
	})
}

// NoticesSeen clears the notices the holder has now been shown (an administrator's reset, disable, enable or unlock of
// the account, 4.2). It is a change of its own, so that the log says when the holder saw them. Nothing is written when
// there is nothing to clear.
func (s *Store) NoticesSeen(username, addr string, upTo time.Time) error {
	if a := s.Snapshot().Accounts[username]; a == nil || len(a.Notices) == 0 {
		return nil
	}
	return s.selfChange(username, addr, "account_notices_seen", "", nil, func(a *Account, _ *State) error {
		a.Notices = slices.DeleteFunc(a.Notices, func(n Notice) bool { return !n.Time.After(upTo) })
		return nil
	})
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
		return endSessions(a)
	})
	return err
}
