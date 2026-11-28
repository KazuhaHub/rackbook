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

// nonceEntry is one recorded nonce.
type nonceEntry struct {
	bucket string
	part   int
	minute int64 // the minute its token expires in; the entry goes when that minute is over
}

// nonceSet is a set of nonces that live until their tokens expire, with a capacity per partition and a quota per bucket. The
// entries are dropped by the minute they expire in, so that making room never scans the whole set.
type nonceSet struct {
	mu        sync.Mutex
	now       func() time.Time
	capacity  []int // per partition
	perBucket int
	used      map[string]nonceEntry
	count     []int          // per partition
	perBkt    map[string]int // entries of a bucket over all partitions
	byMinute  map[int64][]string
}

func newNonceSet(now func() time.Time, perBucket int, capacity ...int) *nonceSet {
	return &nonceSet{now: now, capacity: capacity, perBucket: perBucket, used: map[string]nonceEntry{},
		count: make([]int, len(capacity)), perBkt: map[string]int{}, byMinute: map[int64][]string{}}
}

// purge drops the entries whose token has expired. The caller holds the lock.
func (n *nonceSet) purge(now time.Time) {
	cur := now.Unix() / 60
	for m, names := range n.byMinute {
		if m >= cur {
			continue
		}
		for _, name := range names {
			e, ok := n.used[name]
			if !ok || e.minute != m {
				continue
			}
			delete(n.used, name)
			n.count[e.part]--
			if n.perBkt[e.bucket]--; n.perBkt[e.bucket] <= 0 {
				delete(n.perBkt, e.bucket)
			}
		}
		delete(n.byMinute, m)
	}
}

// Has says the nonce is recorded and not yet expired.
func (n *nonceSet) Has(nonce string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.purge(n.now())
	_, ok := n.used[nonce]
	return ok
}

// Add records nonce in the first of the partitions in order that has room; it is refused when the nonce is known, when the
// bucket is at its quota, or when none of them has room.
func (n *nonceSet) Add(nonce, bucket string, expires time.Time, parts ...int) useResult {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	n.purge(now)
	if _, dup := n.used[nonce]; dup {
		return useDup
	}
	if n.perBkt[bucket] >= n.perBucket {
		return useFull
	}
	for _, p := range parts {
		if n.count[p] < n.capacity[p] {
			m := expires.Unix() / 60
			if m < now.Unix()/60 {
				m = now.Unix() / 60
			}
			n.used[nonce] = nonceEntry{bucket: bucket, part: p, minute: m}
			n.count[p]++
			n.perBkt[bucket]++
			n.byMinute[m] = append(n.byMinute[m], nonce)
			return useOK
		}
	}
	return useFull
}

// BucketEntries is how many entries the bucket holds.
func (n *nonceSet) BucketEntries(bucket string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.purge(n.now())
	return n.perBkt[bucket]
}

// Len is the number of entries.
func (n *nonceSet) Len() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.purge(n.now())
	return len(n.used)
}

// The partitions of the solved set.
const (
	partGood = iota
	partHeadroom
	partGeneral
)

// solvedSet is the solved set of 8.7.
type solvedSet struct{ *nonceSet }

func newSolvedSet(now func() time.Time) *solvedSet {
	return &solvedSet{newNonceSet(now, solvedPerBucket, solvedGoodCapacity, solvedHeadroomCap, solvedGeneralCapacity)}
}

// Spend records the nonce of an attempt whose CAPTCHA verified. A good bucket (one in the named account's good_buckets) may
// use the good partition, a bucket holding fewer than three entries the headroom, and every bucket the general one; when none
// that applies has room the spend is refused and nothing is evicted.
func (s *solvedSet) Spend(nonce, bucket string, good bool, expires time.Time) useResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.purge(now)
	if _, dup := s.used[nonce]; dup {
		return useDup
	}
	if s.perBkt[bucket] >= s.perBucket {
		return useFull
	}
	var parts []int
	if good {
		parts = append(parts, partGood)
	}
	if s.perBkt[bucket] < solvedHeadroomBelow {
		parts = append(parts, partHeadroom)
	}
	parts = append(parts, partGeneral)
	for _, p := range parts {
		if s.count[p] < s.capacity[p] {
			m := expires.Unix() / 60
			if m < now.Unix()/60 {
				m = now.Unix() / 60
			}
			s.used[nonce] = nonceEntry{bucket: bucket, part: p, minute: m}
			s.count[p]++
			s.perBkt[bucket]++
			s.byMinute[m] = append(s.byMinute[m], nonce)
			return useOK
		}
	}
	return useFull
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
