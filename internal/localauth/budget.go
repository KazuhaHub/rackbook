package localauth

import (
	"math/rand/v2"
	"sort"
	"sync"
	"time"
)

// The dummy-hash budget (docs/design-local-accounts.md, 8.6): at most 60 dummy argon2id runs a minute for the
// server and 2 a minute per bucket. Past either limit an unknown or non-active name is answered after sleeping a
// duration drawn from the hash-only sample, after the queue wait of this moment, instead of hashing.
const (
	dummyPerMinute       = 60
	dummyPerBucketMinute = 2
	sampleSize           = 256
	samplePerSource      = 16
	sampleReady          = 16
	calibrationRuns      = 16
	ringPerBucket        = 4 // entries of the service-time ring one network may hold
	maxBudgetBuckets     = 50_000
)

type budget struct {
	mu      sync.Mutex
	now     func() time.Time
	minute  int64
	global  int
	buckets map[string]int
}

func newBudget(now func() time.Time) *budget {
	return &budget{now: now, buckets: map[string]int{}}
}

// Take reserves one dummy hash for the bucket. False means the budget is spent, for the server or for this bucket.
func (b *budget) Take(bucket string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	m := b.now().Unix() / 60
	if m != b.minute {
		b.minute, b.global = m, 0
		clear(b.buckets)
	}
	if b.global >= dummyPerMinute || b.buckets[bucket] >= dummyPerBucketMinute {
		return false
	}
	if len(b.buckets) >= maxBudgetBuckets && b.buckets[bucket] == 0 {
		return false // a table full of this minute's buckets: the unknown one gets no dummy hash
	}
	b.global++
	b.buckets[bucket]++
	return true
}

// sample is the ring of the durations real argon2id runs took inside their slot. One bucket, and one account,
// hold at most 16 entries each: a further duration from them replaces their own oldest entry, so no bucket or
// account can steer the distribution. Calibration entries have no source and are replaced as real ones arrive.
type sample struct {
	mu      sync.Mutex
	entries []entry // oldest first
	seq0    uint64
	// perBucket and perAccount override the share of one source (0 = samplePerSource)
	perBucket, perAccount int
}

type entry struct {
	d       time.Duration
	q       time.Duration // the wait for a slot that went with d (the service-time ring keeps both, see DrawNear)
	bucket  string
	account string
	seq     uint64
}

func (s *sample) Add(d time.Duration, bucket, account string) { s.AddPair(d, 0, bucket, account) }

// AddPair adds a duration with the queue wait that went with it.
func (s *sample) AddPair(d, q time.Duration, bucket, account string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq0++
	e := entry{d: d, q: q, bucket: bucket, account: account, seq: s.seq0}
	share := func(n int) int {
		if n > 0 {
			return n
		}
		return samplePerSource
	}
	// the oldest entry of the same source goes first, once the source holds its share
	for i, by := range []func(entry) bool{
		func(o entry) bool { return bucket != "" && o.bucket == bucket },
		func(o entry) bool { return account != "" && o.account == account },
	} {
		limit := share(s.perBucket)
		if i == 1 {
			limit = share(s.perAccount)
		}
		n, oldest := 0, -1
		for i, o := range s.entries {
			if by(o) {
				n++
				if oldest < 0 {
					oldest = i
				}
			}
		}
		if n >= limit {
			s.entries = append(s.entries[:oldest], s.entries[oldest+1:]...)
			s.entries = append(s.entries, e)
			return
		}
	}
	if len(s.entries) >= sampleSize {
		// calibration entries (no source) are replaced first, else the oldest
		drop := 0
		for i, o := range s.entries {
			if o.bucket == "" && o.account == "" {
				drop = i
				break
			}
		}
		s.entries = append(s.entries[:drop], s.entries[drop+1:]...)
	}
	s.entries = append(s.entries, e)
}

// Ready says the sample holds enough durations for the budget to switch to sleeping.
func (s *sample) Ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries) >= sampleReady
}

// Draw returns a random entry, which carries the median and the jitter of real runs.
func (s *sample) Draw() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) == 0 {
		return 0
	}
	return s.entries[rand.IntN(len(s.entries))].d
}

// Median is the median duration, or 0 for an empty sample.
func (s *sample) Median() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) == 0 {
		return 0
	}
	d := make([]time.Duration, len(s.entries))
	for i, e := range s.entries {
		d[i] = e.d
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	return d[len(d)/2]
}

// DrawNear returns the duration of a random one of the sixteen entries whose queue wait is closest to q: a sleeper's own queue wait
// says how loaded the machine is at this moment, and the service time of a real check that waited as long is a better draw than any
// (waiting and service time grow together under load, and drawing them independently would make the sleepers' times less spread than
// the real checks').
func (s *sample) DrawNear(q time.Duration) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) == 0 {
		return 0
	}
	idx := make([]int, len(s.entries))
	for i := range idx {
		idx[i] = i
	}
	dist := func(i int) time.Duration {
		if d := s.entries[i].q - q; d < 0 {
			return -d
		} else {
			return d
		}
	}
	sort.Slice(idx, func(a, b int) bool { return dist(idx[a]) < dist(idx[b]) })
	k := min(16, len(idx))
	return s.entries[idx[rand.IntN(k)]].d
}

// Len is for the tests.
func (s *sample) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

// seq is how many durations were ever added: the tests count argon2id runs with it.
func (s *sample) seq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seq0
}
