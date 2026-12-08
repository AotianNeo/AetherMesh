package mesh

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	relayFlowIdleTTL            = 30 * time.Second
	defaultMaxTrackedRelayFlows = 16384
)

type tokenBucket struct {
	rate  float64 // bytes/sec
	burst float64
	tok   float64
	last  time.Time
}

func newTokenBucket(kbps int) *tokenBucket {
	return newTokenBucketAt(kbps, time.Now())
}

func newTokenBucketAt(kbps int, now time.Time) *tokenBucket {
	if kbps <= 0 {
		return nil
	}
	rate := float64(kbps) * 1024.0
	burst := rate * 0.25
	if burst < 32*1024 {
		burst = 32 * 1024
	}
	return &tokenBucket{
		rate:  rate,
		burst: burst,
		tok:   burst,
		last:  now,
	}
}

func (tb *tokenBucket) Reserve(n int) time.Duration {
	return tb.ReserveAt(n, time.Now())
}

func (tb *tokenBucket) ReserveAt(n int, now time.Time) time.Duration {
	if tb == nil || n <= 0 {
		return 0
	}
	elapsed := now.Sub(tb.last).Seconds()
	if elapsed > 0 {
		tb.last = now
		tb.tok += elapsed * tb.rate
		if tb.tok > tb.burst {
			tb.tok = tb.burst
		}
	}
	tb.tok -= float64(n)
	if tb.tok >= 0 {
		return 0
	}
	minDebt := -2.0 * tb.rate
	if tb.tok < minDebt {
		tb.tok = minDebt
	}
	waitSec := (-tb.tok) / tb.rate
	if waitSec > 2.0 {
		waitSec = 2.0
	}
	return time.Duration(waitSec * float64(time.Second))
}

type relayFlowState struct {
	key      string
	bucket   *tokenBucket
	lastSeen time.Time
	prev     *relayFlowState
	next     *relayFlowState
}

type relayQuotaManager struct {
	mu           sync.Mutex
	maxStreams   int
	maxKBps      int
	totalBucket  *tokenBucket
	flows        map[string]*relayFlowState
	head         *relayFlowState // oldest lastSeen
	tail         *relayFlowState // newest lastSeen
	nowFn        func() time.Time
	relayedCount atomic.Int64
}

func newRelayQuotaManager(maxStreams, maxKBps, totalKBps int) *relayQuotaManager {
	return newRelayQuotaManagerWithClock(maxStreams, maxKBps, totalKBps, time.Now)
}

func newRelayQuotaManagerWithClock(maxStreams, maxKBps, totalKBps int, nowFn func() time.Time) *relayQuotaManager {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &relayQuotaManager{
		maxStreams:  maxStreams,
		maxKBps:     maxKBps,
		totalBucket: newTokenBucketAt(totalKBps, nowFn()),
		flows:       make(map[string]*relayFlowState),
		nowFn:       nowFn,
	}
}

func (rq *relayQuotaManager) pushTailLocked(st *relayFlowState) {
	st.prev = rq.tail
	st.next = nil
	if rq.tail != nil {
		rq.tail.next = st
	} else {
		rq.head = st
	}
	rq.tail = st
}

func (rq *relayQuotaManager) removeLocked(st *relayFlowState) {
	if st.prev != nil {
		st.prev.next = st.next
	} else {
		rq.head = st.next
	}
	if st.next != nil {
		st.next.prev = st.prev
	} else {
		rq.tail = st.prev
	}
	st.prev = nil
	st.next = nil
}

func (rq *relayQuotaManager) moveToTailLocked(st *relayFlowState) {
	if rq.tail == st {
		return
	}
	rq.removeLocked(st)
	rq.pushTailLocked(st)
}

func (rq *relayQuotaManager) evictExpiredLocked(now time.Time) {
	for rq.head != nil && now.Sub(rq.head.lastSeen) > relayFlowIdleTTL {
		victim := rq.head
		rq.removeLocked(victim)
		delete(rq.flows, victim.key)
	}
}

// AllowAndReserve checks whether a foreign relayed flow is within RelayMaxStreams
// and returns any token-bucket pacing delay needed to respect RelayMaxKBps / RelayTotalKBps.
// Own-UserKey peers (exempt == true) bypass foreign donor limits.
// Flow lookup, LRU touch, idle expiry, and global/per-stream token buckets all run in O(1) amortized time.
func (rq *relayQuotaManager) AllowAndReserve(flowKey string, packetBytes int, exempt bool) (bool, time.Duration) {
	if exempt || rq == nil {
		return true, 0
	}
	now := rq.nowFn()
	rq.mu.Lock()
	defer rq.mu.Unlock()

	if rq.tail != nil && now.Before(rq.tail.lastSeen) {
		now = rq.tail.lastSeen
	}
	rq.evictExpiredLocked(now)

	st, exists := rq.flows[flowKey]
	if !exists {
		if rq.maxStreams > 0 && len(rq.flows) >= rq.maxStreams {
			return false, 0
		}
		if rq.maxStreams <= 0 && len(rq.flows) >= defaultMaxTrackedRelayFlows && rq.head != nil {
			victim := rq.head
			rq.removeLocked(victim)
			delete(rq.flows, victim.key)
		}
		st = &relayFlowState{
			key:      flowKey,
			bucket:   newTokenBucketAt(rq.maxKBps, now),
			lastSeen: now,
		}
		rq.flows[flowKey] = st
		rq.pushTailLocked(st)
	} else {
		st.lastSeen = now
		rq.moveToTailLocked(st)
	}

	var wait time.Duration
	if st.bucket != nil {
		if w := st.bucket.ReserveAt(packetBytes, now); w > wait {
			wait = w
		}
	}
	if rq.totalBucket != nil {
		if w := rq.totalBucket.ReserveAt(packetBytes, now); w > wait {
			wait = w
		}
	}
	return true, wait
}

func (rq *relayQuotaManager) RecordRelayed() {
	if rq != nil {
		rq.relayedCount.Add(1)
	}
}

func (rq *relayQuotaManager) RelayedPackets() int64 {
	if rq == nil {
		return 0
	}
	return rq.relayedCount.Load()
}
