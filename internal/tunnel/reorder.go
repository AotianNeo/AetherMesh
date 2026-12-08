package tunnel

import (
	"fmt"
	"time"
)

const (
	// DefaultGapTimeout bounds how long a missing sequence gap may stall before failing and releasing buffered chunks.
	DefaultGapTimeout = 15 * time.Second
)

// ReorderBuffer reassembles out-of-order TCP stream chunks arriving across
// multiple concurrent Mesh relay paths using monotonically increasing Seq (1..N).
// Seq == 0 is treated as legacy unsequenced traffic and delivered immediately.
type ReorderBuffer struct {
	nextExpected uint64
	pending      map[uint64][]byte
	pendingBytes int
	hasFinal     bool
	finalSeq     uint64
	gapStart     time.Time
	gapTimeout   time.Duration
	nowFn        func() time.Time
}

func NewReorderBuffer() *ReorderBuffer {
	return newReorderBufferWithClock(DefaultGapTimeout, time.Now)
}

func newReorderBufferWithClock(gapTimeout time.Duration, nowFn func() time.Time) *ReorderBuffer {
	if gapTimeout <= 0 {
		gapTimeout = DefaultGapTimeout
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &ReorderBuffer{
		nextExpected: 1,
		pending:      make(map[uint64][]byte),
		gapTimeout:   gapTimeout,
		nowFn:        nowFn,
	}
}

func (r *ReorderBuffer) now() time.Time {
	if r.nowFn != nil {
		return r.nowFn()
	}
	return time.Now()
}

// CheckGapTimeout verifies whether the current missing sequence gap has exceeded
// the per-gap timeout. On expiration it releases buffered chunks and returns an error.
func (r *ReorderBuffer) CheckGapTimeout() error {
	if r.gapStart.IsZero() || len(r.pending) == 0 {
		return nil
	}
	elapsed := r.now().Sub(r.gapStart)
	if elapsed < r.gapTimeout {
		return nil
	}
	clear(r.pending)
	r.pendingBytes = 0
	r.gapStart = time.Time{}
	return fmt.Errorf("tcp reorder gap timeout waiting for seq %d after %s", r.nextExpected, elapsed.Round(time.Millisecond))
}

// Push inserts a chunk and returns all newly contiguous in-order chunks.
// Returns an error if the reorder buffer exceeds safe chunk/byte/span limits
// or if the active missing sequence gap exceeds the per-gap timeout (15s).
func (r *ReorderBuffer) Push(seq uint64, data []byte) ([][]byte, error) {
	if seq == 0 {
		if len(data) == 0 {
			return nil, nil
		}
		cp := make([]byte, len(data))
		copy(cp, data)
		return [][]byte{cp}, nil
	}
	if r.hasFinal && r.finalSeq > 0 && seq > r.finalSeq {
		return nil, fmt.Errorf("tcp reorder seq %d exceeds final seq %d", seq, r.finalSeq)
	}
	// Silently ignore replayed duplicates that were already delivered in-order.
	if seq < r.nextExpected {
		return nil, nil
	}
	// Fast path for the 99% in-order case: bypass map insert/lookup/delete entirely.
	if seq == r.nextExpected && len(r.pending) == 0 {
		r.nextExpected++
		if len(data) == 0 {
			return nil, nil
		}
		cp := make([]byte, len(data))
		copy(cp, data)
		return [][]byte{cp}, nil
	}
	if err := r.CheckGapTimeout(); err != nil {
		return nil, err
	}
	if seq-r.nextExpected > maxReorderChunks {
		return nil, fmt.Errorf("tcp reorder span exceeded (%d > %d)", seq-r.nextExpected, maxReorderChunks)
	}
	if _, dup := r.pending[seq]; !dup {
		if len(r.pending) >= maxReorderChunks {
			return nil, fmt.Errorf("tcp reorder chunk limit exceeded (%d)", maxReorderChunks)
		}
		if r.pendingBytes+len(data) > maxReorderBytes {
			return nil, fmt.Errorf("tcp reorder byte limit exceeded (%d)", maxReorderBytes)
		}
		cp := make([]byte, len(data))
		copy(cp, data)
		r.pending[seq] = cp
		r.pendingBytes += len(cp)
	}
	var out [][]byte
	advanced := false
	for {
		chunk, ok := r.pending[r.nextExpected]
		if !ok {
			break
		}
		delete(r.pending, r.nextExpected)
		r.pendingBytes -= len(chunk)
		r.nextExpected++
		advanced = true
		if len(chunk) > 0 {
			out = append(out, chunk)
		}
	}
	if len(r.pending) == 0 {
		r.gapStart = time.Time{}
	} else if r.gapStart.IsZero() || advanced {
		r.gapStart = r.now()
	}
	return out, nil
}

// SetFinalSeq records the sender's final sequence number when closing.
func (r *ReorderBuffer) SetFinalSeq(finalSeq uint64) {
	r.hasFinal = true
	r.finalSeq = finalSeq
}

// IsComplete returns true once the close marker has arrived and all chunks up to finalSeq have been drained.
func (r *ReorderBuffer) IsComplete() bool {
	if !r.hasFinal {
		return false
	}
	return r.finalSeq == 0 || r.nextExpected > r.finalSeq
}

// NextExpected returns the next contiguous sequence number expected by the buffer.
func (r *ReorderBuffer) NextExpected() uint64 {
	return r.nextExpected
}

// AckedSeq returns the highest contiguous sequence number delivered in-order so far (0 if none).
func (r *ReorderBuffer) AckedSeq() uint64 {
	if r.nextExpected <= 1 {
		return 0
	}
	return r.nextExpected - 1
}

// HasPending reports whether out-of-order chunks are currently buffered waiting for a gap to close.
func (r *ReorderBuffer) HasPending() bool {
	return len(r.pending) > 0
}
