package localauth

import (
	"sync"
	"time"
)

// The sets and budgets of the CAPTCHA (docs/design-local-accounts.md, 8.7). An attempt is a sealed token, not server state:
// nothing it costs the server is held before a CAPTCHA has verified. Single use is enforced by sets of nonces, each entry
// kept until its token expires, and nothing is ever evicted to make room: a full partition refuses, so that nobody can
// push another's entries out.

// Sizes (constants, 8.7).
const (
	replayCapacity    = 20_000 // free uses
	replayPerBucket   = 20
	imageSetCapacity  = 20_000 // the reservations made just before an image answer is checked
	imageSetPerBucket = 10

	// the solved set holds the attempts whose CAPTCHA verified, so every entry costs a solve: 300 000 in all, in three partitions
	solvedPerBucket       = 30
	solvedGoodCapacity    = 50_000  // buckets in the named account's good_buckets
	solvedHeadroomCap     = 30_000  // buckets holding fewer than solvedHeadroomBelow entries
	solvedGeneralCapacity = 220_000 // everyone else
	solvedHeadroomBelow   = 3

	imageRenderPerSecond   = 50 // the image rendering budget
	imageRenderPerBucket   = 10 // per bucket per minute
	maxSiteverifyInFlight  = 32 // at most this many siteverify calls run at once
	maxRenderBucketRows    = 100_000
	probeEvery             = 30 * time.Second
	probeFailuresForOutage = 5
	probeOutageAfter       = 2 * time.Minute
)

// useResult is what recording a nonce said.
type useResult int

const (
	useOK   useResult = iota
	useDup            // the nonce was recorded before: a replay
	useFull           // there is no room for this bucket (nothing was evicted)
)

// The partitions of the spent set. Single use of an attempt is one fact, kept in one place: a nonce is in the set or it is not, whatever
// took it (a sign-in without a CAPTCHA, an image reservation, a verified solve, a passkey ceremony of a re-authentication or of a reset
// proof). The partitions are only the accounting of 8.7: how many entries a network and the server may hold of each kind.
const (
	partFree     = iota // uses with no CAPTCHA, and the passkey ceremonies on their own (20 000, 20 a network)
	partImage           // the reservation made just before an image answer is checked (20 000, 10 a network)
	partGood            // verified solves from a network in the named account's good_buckets (50 000)
	partHeadroom        // verified solves from networks holding fewer than three (30 000)
	partGeneral         // every other verified solve (220 000); the three solved partitions share 30 a network
	numParts
)

var (
	partCapacity = [numParts]int{replayCapacity, imageSetCapacity, solvedGoodCapacity, solvedHeadroomCap, solvedGeneralCapacity}
	partGroup    = [numParts]int{0, 1, 2, 2, 2}
	groupQuota   = [3]int{replayPerBucket, imageSetPerBucket, solvedPerBucket}
)

// spentEntry is one recorded nonce. owner is the request that recorded it: the same request may claim the passkey challenge of its
// own attempt once (pk), and nobody else may claim anything.
type spentEntry struct {
	bucket string
	part   int
	minute int64 // the minute its token expires in; the entry goes when that minute is over
	owner  *byte
	pk     bool
}

// spentSet is the one registry of used attempts. Entries are dropped by the minute their token expires in (never before), so making room
// never scans the whole set, and nothing is ever evicted to make room.
type spentSet struct {
	mu       sync.Mutex
	now      func() time.Time
	used     map[string]*spentEntry
	count    [numParts]int
	perBkt   map[string]*[3]int // entries of a bucket per group
	byMinute map[int64][]string
}

func newSpentSet(now func() time.Time) *spentSet {
	return &spentSet{now: now, used: map[string]*spentEntry{}, perBkt: map[string]*[3]int{}, byMinute: map[int64][]string{}}
}

// purge drops the entries whose token has expired. The caller holds the lock.
func (n *spentSet) purge(now time.Time) {
	cur := now.Unix() / 60
	for m, names := range n.byMinute {
		if m >= cur {
			continue
		}
		for _, name := range names {
			if e, ok := n.used[name]; ok && e.minute == m {
				n.drop(name, e)
			}
		}
		delete(n.byMinute, m)
	}
}

func (n *spentSet) drop(name string, e *spentEntry) {
	delete(n.used, name)
	n.count[e.part]--
	if b := n.perBkt[e.bucket]; b != nil {
		if b[partGroup[e.part]]--; *b == [3]int{} {
			delete(n.perBkt, e.bucket)
		}
	}
}

func (n *spentSet) bucket(bucket string) *[3]int {
	b := n.perBkt[bucket]
	if b == nil {
		b = &[3]int{}
	}
	return b
}

func (n *spentSet) minuteOf(exp time.Time, now time.Time) int64 {
	m := exp.Unix() / 60
	if cur := now.Unix() / 60; m < cur {
		m = cur
	}
	return m
}

// insert records the nonce in the first of the parts that has room. The caller holds the lock and has checked the nonce is new.
func (n *spentSet) insert(nonce, bucket string, exp time.Time, owner *byte, pk bool, parts ...int) useResult {
	now := n.now()
	for _, p := range parts {
		g := partGroup[p]
		if n.bucket(bucket)[g] >= groupQuota[g] {
			return useFull // the bucket's quota of this kind is spent, whatever the partition
		}
		if n.count[p] < partCapacity[p] {
			b := n.perBkt[bucket]
			if b == nil {
				b = &[3]int{}
				n.perBkt[bucket] = b
			}
			m := n.minuteOf(exp, now)
			n.used[nonce] = &spentEntry{bucket: bucket, part: p, minute: m, owner: owner, pk: pk}
			n.count[p]++
			b[g]++
			n.byMinute[m] = append(n.byMinute[m], nonce)
			return useOK
		}
	}
	return useFull
}

// Add records an attempt's nonce for owner in the first of parts with room; a nonce that is already in the set (recorded by anything,
// including the same request earlier) is a replay.
func (n *spentSet) Add(nonce, bucket string, exp time.Time, owner *byte, parts ...int) useResult {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.purge(n.now())
	if _, dup := n.used[nonce]; dup {
		return useDup
	}
	return n.insert(nonce, bucket, exp, owner, false, parts...)
}

// Claim is how a passkey ceremony consumes its challenge: exactly once. A nonce no one has used is recorded as a free use (with the
// ceremony claimed). A nonce that the same request's CAPTCHA recorded may have its ceremony claimed once; anything else is a replay.
func (n *spentSet) Claim(nonce, bucket string, exp time.Time, owner *byte) useResult {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.purge(n.now())
	if e, ok := n.used[nonce]; ok {
		if owner == nil || e.owner != owner || e.pk {
			return useDup
		}
		e.pk = true
		return useOK
	}
	return n.insert(nonce, bucket, exp, owner, true, partFree)
}

// Has says the nonce is recorded and not yet expired, by anything.
func (n *spentSet) Has(nonce string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.purge(n.now())
	_, ok := n.used[nonce]
	return ok
}

// Promote moves a reserved image attempt into the solved partitions once its answer was right. A good bucket may use the good
// partition, a bucket holding fewer than three solves the headroom, and every bucket the general one. With no room the entry stays
// where it is (the nonce is spent either way) and the solve is refused.
func (n *spentSet) Promote(nonce string, good bool) useResult {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.purge(n.now())
	e, ok := n.used[nonce]
	if !ok {
		return useDup
	}
	b := n.bucket(e.bucket)
	if b[2] >= groupQuota[2] {
		return useFull
	}
	for _, p := range solvedParts(good, b[2]) {
		if n.count[p] < partCapacity[p] {
			n.count[e.part]--
			n.perBkt[e.bucket][partGroup[e.part]]--
			e.part = p
			n.count[p]++
			n.perBkt[e.bucket][2]++
			return useOK
		}
	}
	return useFull
}

func solvedParts(good bool, held int) []int {
	var parts []int
	if good {
		parts = append(parts, partGood)
	}
	if held < solvedHeadroomBelow {
		parts = append(parts, partHeadroom)
	}
	return append(parts, partGeneral)
}

// Spend records the nonce of an attempt whose token-provider CAPTCHA verified in the solved partitions.
func (n *spentSet) Spend(nonce, bucket string, good bool, exp time.Time, owner *byte) useResult {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.purge(n.now())
	if _, dup := n.used[nonce]; dup {
		return useDup
	}
	return n.insert(nonce, bucket, exp, owner, false, solvedParts(good, n.bucket(bucket)[2])...)
}

// Room says a free use for the bucket would be recorded now. While it would not the CAPTCHA is required (8.5).
func (n *spentSet) Room(bucket string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.purge(n.now())
	return n.count[partFree] < partCapacity[partFree] && n.bucket(bucket)[0] < groupQuota[0]
}

// Len is the number of entries; Count is the entries in a partition.
func (n *spentSet) Len() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.purge(n.now())
	return len(n.used)
}

func (n *spentSet) Count(part int) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.count[part]
}

// BucketEntries is how many entries the bucket holds of the group of part.
func (n *spentSet) BucketEntries(bucket string, part int) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.purge(n.now())
	return n.bucket(bucket)[partGroup[part]]
}

// imageBudget is the rendering budget of 8.7: 50 a second for the server (a token bucket) and 10 a minute per bucket.
type imageBudget struct {
	mu     sync.Mutex
	now    func() time.Time
	tokens float64
	last   time.Time
	perMin map[string]*minuteCount
}

func newImageBudget(now func() time.Time) *imageBudget {
	return &imageBudget{now: now, tokens: imageRenderPerSecond, last: now(), perMin: map[string]*minuteCount{}}
}

// Take spends one rendering for the bucket, or says the budget is out.
func (b *imageBudget) Take(bucket string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.tokens += now.Sub(b.last).Seconds() * imageRenderPerSecond
	if b.tokens > imageRenderPerSecond {
		b.tokens = imageRenderPerSecond
	}
	b.last = now
	min := now.Unix() / 60
	c := b.perMin[bucket]
	if c == nil {
		if len(b.perMin) >= maxRenderBucketRows {
			for k, v := range b.perMin {
				if v.minute != min {
					delete(b.perMin, k)
				}
			}
			if len(b.perMin) >= maxRenderBucketRows {
				return false
			}
		}
		c = &minuteCount{minute: min}
		b.perMin[bucket] = c
	}
	if c.minute != min {
		c.minute, c.n = min, 0
	}
	if c.n >= imageRenderPerBucket || b.tokens < 1 {
		return false
	}
	c.n++
	b.tokens--
	return true
}
