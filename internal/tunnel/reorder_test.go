package tunnel

import (
	"testing"
	"time"
)

func TestReorderBufferCapsSpanAndBytes(t *testing.T) {
	rb := NewReorderBuffer()

	// Normal out-of-order within window works
	if out, err := rb.Push(2, []byte("world")); err != nil || len(out) != 0 {
		t.Fatalf("unexpected push(2): out=%v err=%v", out, err)
	}
	out, err := rb.Push(1, []byte("hello "))
	if err != nil || len(out) != 2 || string(out[0])+string(out[1]) != "hello world" {
		t.Fatalf("unexpected push(1): out=%v err=%v", out, err)
	}

	// Huge sequence gap must fail cleanly without OOM
	if _, err := rb.Push(100000, []byte("gap")); err == nil {
		t.Fatal("expected error on huge sequence gap")
	}

	// Byte limit must fail cleanly (scales with router vs desktop maxReorderBytes)
	rb2 := NewReorderBuffer()
	halfPlus := (maxReorderBytes * 5) / 8
	big := make([]byte, halfPlus)
	if _, err := rb2.Push(2, big); err != nil {
		t.Fatalf("push %dB failed unexpectedly: %v", halfPlus, err)
	}
	if _, err := rb2.Push(3, big); err == nil {
		t.Fatalf("expected byte limit error on second %dB out-of-order chunk", halfPlus)
	}
}

func TestReorderBufferPerGapTimeout(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rb := newReorderBufferWithClock(DefaultGapTimeout, func() time.Time { return now })

	if rb.gapTimeout != 15*time.Second {
		t.Fatalf("expected 15s default gap timeout, got %v", rb.gapTimeout)
	}

	// Gap 1: seq=2 arrives before seq=1 at t=0.
	if out, err := rb.Push(2, []byte("B")); err != nil || len(out) != 0 {
		t.Fatalf("unexpected push(2): out=%v err=%v", out, err)
	}

	// Advancing 10s and pushing seq=3 must NOT reset Gap 1's timer.
	now = now.Add(10 * time.Second)
	if out, err := rb.Push(3, []byte("C")); err != nil || len(out) != 0 {
		t.Fatalf("unexpected push(3): out=%v err=%v", out, err)
	}

	// Resolving Gap 1 at t=14s (< 15s) drains 1..3 and clears the gap timer.
	now = now.Add(4 * time.Second)
	out, err := rb.Push(1, []byte("A"))
	if err != nil || len(out) != 3 || string(out[0])+string(out[1])+string(out[2]) != "ABC" {
		t.Fatalf("unexpected drain for Gap 1: out=%v err=%v", out, err)
	}
	if !rb.gapStart.IsZero() {
		t.Fatalf("expected gap timer cleared after draining all pending chunks")
	}

	// Gap 2 starts at t=20s (seq=5 while seq=4 is missing), and seq=7 arrives too.
	now = now.Add(6 * time.Second)
	if _, err := rb.Push(5, []byte("E")); err != nil {
		t.Fatalf("unexpected push(5): %v", err)
	}
	if _, err := rb.Push(7, []byte("G")); err != nil {
		t.Fatalf("unexpected push(7): %v", err)
	}

	// Advancing 10s (t=30s, <15s for Gap 2) and filling seq=4 advances nextExpected to 6,
	// leaving seq=7 pending -> Gap 3 starts fresh at t=30s!
	now = now.Add(10 * time.Second)
	out, err = rb.Push(4, []byte("D"))
	if err != nil || len(out) != 2 || string(out[0])+string(out[1]) != "DE" {
		t.Fatalf("unexpected drain for Gap 2: out=%v err=%v", out, err)
	}

	// At t=40s (10s into Gap 3), Gap 3 is still valid.
	now = now.Add(10 * time.Second)
	if err := rb.CheckGapTimeout(); err != nil {
		t.Fatalf("Gap 3 should not expire at 10s: %v", err)
	}

	// At t=45s (15s into Gap 3), Gap 3 expires and frees pending bytes.
	now = now.Add(5 * time.Second)
	if _, err := rb.Push(8, []byte("H")); err == nil {
		t.Fatal("expected gap timeout error after 15s waiting for seq=6")
	}
	if len(rb.pending) != 0 || rb.pendingBytes != 0 {
		t.Fatalf("expected pending buffer cleared on gap timeout, got len=%d bytes=%d", len(rb.pending), rb.pendingBytes)
	}
}

func TestReorderBufferDuplicateReplaySilentlyIgnored(t *testing.T) {
	rb := NewReorderBuffer()

	out, err := rb.Push(1, []byte("part1-"))
	if err != nil || len(out) != 1 || string(out[0]) != "part1-" {
		t.Fatalf("push(1): out=%v err=%v", out, err)
	}
	out, err = rb.Push(2, []byte("part2-"))
	if err != nil || len(out) != 1 || string(out[0]) != "part2-" {
		t.Fatalf("push(2): out=%v err=%v", out, err)
	}
	if rb.AckedSeq() != 2 || rb.NextExpected() != 3 {
		t.Fatalf("unexpected ack=%d next=%d", rb.AckedSeq(), rb.NextExpected())
	}

	// Replayed already-delivered chunks (seq < nextExpected) must silently return nil, nil.
	if out, err := rb.Push(1, []byte("part1-")); err != nil || out != nil {
		t.Fatalf("expected duplicate replay seq=1 to return nil,nil, got out=%v err=%v", out, err)
	}
	if out, err := rb.Push(2, []byte("part2-")); err != nil || out != nil {
		t.Fatalf("expected duplicate replay seq=2 to return nil,nil, got out=%v err=%v", out, err)
	}

	// Next chunk continues seamlessly.
	out, err = rb.Push(3, []byte("part3"))
	if err != nil || len(out) != 1 || string(out[0]) != "part3" {
		t.Fatalf("push(3): out=%v err=%v", out, err)
	}
	if rb.AckedSeq() != 3 {
		t.Fatalf("expected ack=3, got %d", rb.AckedSeq())
	}
}
