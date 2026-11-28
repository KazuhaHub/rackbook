package localauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/kazuhahub/rackbook/internal/statekey"
)

// Sealed tokens (docs/design-local-accounts.md, 8.7): the state an unauthenticated caller can mint at no cost is not
// kept by the server. It is sealed into a token that the client carries back: an attempt carries the passkey
// challenge, a TOTP enrolment the new secret. The tokens are sealed with the attempts subkey. (Built with
// XChaCha20-Poly1305 and a random 192-bit nonce instead of AES-256-GCM, for the reason given in piece 2.)
type sealer struct {
	key [32]byte
}

func newSealer(k *statekey.Key) *sealer {
	s := &sealer{}
	copy(s.key[:], k.Sub(statekey.PurposeAttempts))
	return s
}

var errBadToken = errors.New("the token is not valid")

// seal returns base64url(nonce || ciphertext) of v, bound to purpose (which is authenticated, not carried).
func (s *sealer) seal(purpose string, v any) (string, error) {
	pt, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	aead, err := chacha20poly1305.NewX(s.key[:])
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(pt)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, pt, []byte(purpose))), nil
}

// open decrypts a token into v. A token of another purpose, a changed one and garbage all give errBadToken.
func (s *sealer) open(purpose, token string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(token) > 16<<10 {
		return errBadToken
	}
	aead, err := chacha20poly1305.NewX(s.key[:])
	if err != nil || len(raw) < aead.NonceSize()+aead.Overhead() {
		return errBadToken
	}
	pt, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(purpose))
	if err != nil {
		return errBadToken
	}
	if json.Unmarshal(pt, v) != nil {
		return errBadToken
	}
	return nil
}

// ---- the replay set (8.7): each sealed ceremony is used once. Entries are kept until their token expires.

const (
	replayCapacity  = 20_000
	replayPerBucket = 20
)

type replaySet struct {
	mu     sync.Mutex
	now    func() time.Time
	used   map[string]time.Time // nonce -> expiry
	perBkt map[string]int
	owner  map[string]string
}

func newReplaySet(now func() time.Time) *replaySet {
	return &replaySet{now: now, used: map[string]time.Time{}, perBkt: map[string]int{}, owner: map[string]string{}}
}

// Use records the nonce. It returns false when the nonce was used before, or when the set has no room for this
// bucket (nothing is evicted: a full bucket must not push out another's entries).
func (r *replaySet) Use(nonce, bucket string, expires time.Time) bool {
	return r.Record(nonce, bucket, expires) == useOK
}

// Record is Use with the reason: a nonce that was used before (a replay) or no room.
func (r *replaySet) Record(nonce, bucket string, expires time.Time) useResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if len(r.used) >= replayCapacity || r.perBkt[bucket] >= replayPerBucket {
		r.purge(now)
	}
	if _, dup := r.used[nonce]; dup {
		return useDup
	}
	if len(r.used) >= replayCapacity || r.perBkt[bucket] >= replayPerBucket {
		return useFull
	}
	r.used[nonce], r.owner[nonce] = expires, bucket
	r.perBkt[bucket]++
	return useOK
}

// Room says a use for the bucket would be recorded now. While the set has no room the CAPTCHA is required (8.5).
func (r *replaySet) Room(bucket string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.used) >= replayCapacity || r.perBkt[bucket] >= replayPerBucket {
		r.purge(r.now())
	}
	return len(r.used) < replayCapacity && r.perBkt[bucket] < replayPerBucket
}

func (r *replaySet) purge(now time.Time) {
	for n, exp := range r.used {
		if !exp.After(now) {
			b := r.owner[n]
			delete(r.used, n)
			delete(r.owner, n)
			if r.perBkt[b]--; r.perBkt[b] <= 0 {
				delete(r.perBkt, b)
			}
		}
	}
}

// ---- a passkey.SessionStore that keeps nothing: the ceremony's session data is the token

type ctxKey int

const ctxBucket ctxKey = 1

func withBucket(ctx context.Context, bucket string) context.Context {
	return context.WithValue(ctx, ctxBucket, bucket)
}

func bucketOf(ctx context.Context) string { s, _ := ctx.Value(ctxBucket).(string); return s }

const ceremonyTTL = 5 * time.Minute

type ceremonyToken struct {
	Nonce   string                `json:"n"`
	Bucket  string                `json:"b"`
	Expires int64                 `json:"e"`
	Data    *webauthn.SessionData `json:"d"`
	// Extra carries what the caller needs back when the ceremony is finished (the hold of a setup).
	Extra string `json:"x,omitempty"`
	// The attempt of the CAPTCHA (8.7) is this same token: what it was minted for ("login" or "link", empty without a CAPTCHA) and, for
	// the image provider, the answer of the image drawn for it. Nothing about it is kept by the server.
	Kind string `json:"k,omitempty"`
	Img  string `json:"a,omitempty"`
}

type sealedSessions struct {
	s       *sealer
	purpose string
	now     func() time.Time
	replay  *replaySet
}

func (ss *sealedSessions) Put(ctx context.Context, data *webauthn.SessionData) (string, error) {
	n := make([]byte, 16)
	if _, err := rand.Read(n); err != nil {
		return "", err
	}
	t := ceremonyToken{Nonce: base64.RawURLEncoding.EncodeToString(n), Bucket: bucketOf(ctx), Expires: ss.now().Add(ceremonyTTL).Unix(), Data: data, Extra: extraOf(ctx)}
	if m := metaOf(ctx); m != nil {
		t.Kind, t.Img = m.Kind, m.Img
		m.Nonce = nonceHex(t.Nonce)
	}
	return ss.s.seal(ss.purpose, t)
}

// Take opens the token and uses its nonce. It is single use whatever the outcome of the ceremony.
func (ss *sealedSessions) Take(ctx context.Context, id string) (*webauthn.SessionData, bool) {
	var t ceremonyToken
	if ss.s.open(ss.purpose, id, &t) != nil || t.Data == nil {
		return nil, false
	}
	now := ss.now()
	if t.Bucket != bucketOf(ctx) || !now.Before(time.Unix(t.Expires, 0)) || t.Extra != extraOf(ctx) {
		return nil, false
	}
	// an attempt whose nonce the CAPTCHA has already recorded in this request (in the free set, the image set or the solved set) is
	// not recorded a second time: it is single use all the same, and a verified solve must not lose its passkey to a full set
	if spentOf(ctx) != t.Nonce && !ss.replay.Use(t.Nonce, t.Bucket, time.Unix(t.Expires, 0)) {
		return nil, false
	}
	return t.Data, true
}

// attemptMeta is what an attempt is minted with, and what minting it reports back.
type attemptMeta struct {
	Kind  string // "login" or "link"; empty = a ceremony without a CAPTCHA
	Img   string // the image answer, sealed into the token
	Nonce string // out: the nonce of the minted token, hex (the cdata of Turnstile)
}

const ctxMeta ctxKey = 3
const ctxSpent ctxKey = 4
const ctxSolved ctxKey = 5

// withSolved says the attempt carried a CAPTCHA that verified (as opposed to one for which none was needed).
func withSolved(ctx context.Context) context.Context { return context.WithValue(ctx, ctxSolved, true) }
func solvedOf(ctx context.Context) bool              { b, _ := ctx.Value(ctxSolved).(bool); return b }

func withMeta(ctx context.Context, m *attemptMeta) context.Context {
	return context.WithValue(ctx, ctxMeta, m)
}
func metaOf(ctx context.Context) *attemptMeta { m, _ := ctx.Value(ctxMeta).(*attemptMeta); return m }

// withSpent says the CAPTCHA has recorded this nonce (as the token carries it) in this request.
func withSpent(ctx context.Context, nonce string) context.Context {
	return context.WithValue(ctx, ctxSpent, nonce)
}
func spentOf(ctx context.Context) string { s, _ := ctx.Value(ctxSpent).(string); return s }

// nonceHex is the nonce as hex, which is what the page puts into the Turnstile widget as cdata.
func nonceHex(nonce string) string {
	raw, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(raw)
}

const ctxExtra ctxKey = 2

func withExtra(ctx context.Context, extra string) context.Context {
	return context.WithValue(ctx, ctxExtra, extra)
}

func extraOf(ctx context.Context) string { s, _ := ctx.Value(ctxExtra).(string); return s }
