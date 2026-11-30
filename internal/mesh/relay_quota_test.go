package mesh

import (
	"fmt"
	"testing"
	"time"
)

func TestRelayQuotaO1LRUAndTokenBuckets(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	// maxStreams=2, per-stream=100 KB/s (burst=32KB), total=150 KB/s (burst=37.5KB)
	rq := newRelayQuotaManagerWithClock(2, 100, 150, func() time.Time { return now })

	// 1. Exempt own-peer traffic bypasses stream caps and token buckets.
	if ok, wait := rq.AllowAndReserve("own->dst", 1<<20, true); !ok || wait != 0 {
		t.Fatalf("expected exempt peer bypass, got ok=%v wait=%v", ok, wait)
	}

	// 2. Per-stream and global token bucket pacing.
	// Flow A consumes 32 KiB (hits per-stream burst exactly -> wait=0), then another 16 KiB -> per-stream wait > 0.
	if ok, wait := rq.AllowAndReserve("flow-a", 32*1024, false); !ok || wait != 0 {
		t.Fatalf("flow-a initial burst failed: ok=%v wait=%v", ok, wait)
	}
	if ok, wait := rq.AllowAndReserve("flow-a", 16*1024, false); !ok || wait <= 0 {
		t.Fatalf("expected per-stream pacing wait > 0 after burst, got ok=%v wait=%v", ok, wait)
	}

	// 3. Flow B enters at t=10s; maxStreams=2 blocks Flow C.
	now = now.Add(10 * time.Second)
	if ok, _ := rq.AllowAndReserve("flow-b", 1024, false); !ok {
		t.Fatalf("expected flow-b allowed")
	}
	if ok, _ := rq.AllowAndReserve("flow-c", 1024, false); ok {
		t.Fatalf("expected flow-c rejected when maxStreams=2")
	}

	// Touch flow-a at t=20s so flow-b (lastSeen=t+10s) becomes LRU head.
	now = now.Add(10 * time.Second)
	if ok, _ := rq.AllowAndReserve("flow-a", 1024, false); !ok {
		t.Fatalf("expected flow-a touch allowed")
	}
	if rq.head == nil || rq.head.key != "flow-b" || rq.tail == nil || rq.tail.key != "flow-a" {
		t.Fatalf("expected LRU order head=flow-b, tail=flow-a; got head=%v tail=%v", rq.head, rq.tail)
	}

	// At t=41s (flow-b idle 31s > 30s, flow-a idle 21s <= 30s), flow-b is evicted in O(1) and flow-c is admitted.
	now = now.Add(21 * time.Second)
	if ok, _ := rq.AllowAndReserve("flow-c", 1024, false); !ok {
		t.Fatalf("expected flow-c admitted after flow-b expired")
	}
	if _, hasB := rq.flows["flow-b"]; hasB {
		t.Fatalf("expected flow-b evicted")
	}
	if _, hasA := rq.flows["flow-a"]; !hasA {
		t.Fatalf("expected flow-a retained")
	}

	// 4. Global bucket enforcement across independent streams:
	// At t=42s both flow-a and flow-c are well within per-stream 100 KB/s burst,
	// but sending 40 KiB on flow-a and 40 KiB on flow-c exceeds global 150 KB/s (37.5 KiB burst).
	now = now.Add(1 * time.Second)
	if ok, wait := rq.AllowAndReserve("flow-a", 40*1024, false); !ok || wait <= 0 {
		t.Fatalf("expected global/stream bucket wait > 0 for 40KB, got ok=%v wait=%v", ok, wait)
	}
	if ok, wait := rq.AllowAndReserve("flow-c", 40*1024, false); !ok || wait <= 0 {
		t.Fatalf("expected global bucket wait > 0 for flow-c after global burst depleted, got ok=%v wait=%v", ok, wait)
	}
}

func TestRelayQuotaO1LargeScale(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	rq := newRelayQuotaManagerWithClock(20000, 0, 0, func() time.Time { return now })
	for i := 0; i < 10000; i++ {
		if ok, _ := rq.AllowAndReserve(fmt.Sprintf("f-%d", i), 64, false); !ok {
			t.Fatalf("unexpected rejection at %d", i)
		}
	}
	if len(rq.flows) != 10000 {
		t.Fatalf("expected 10000 active flows, got %d", len(rq.flows))
	}
	// Advance 31s: single call evicts expired flows and leaves only the new flow.
	now = now.Add(31 * time.Second)
	if ok, _ := rq.AllowAndReserve("fresh", 64, false); !ok {
		t.Fatalf("expected fresh flow admitted")
	}
	if len(rq.flows) != 1 {
		t.Fatalf("expected 1 active flow after TTL expiry, got %d", len(rq.flows))
	}
}
