package signal

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

type stubSignalChannel struct {
	recv   chan Message
	closed atomic.Bool
}

func newStubSignalChannel() *stubSignalChannel {
	return &stubSignalChannel{recv: make(chan Message)}
}

func (s *stubSignalChannel) Send(_ context.Context, _ Message) error { return nil }
func (s *stubSignalChannel) Receive() <-chan Message                 { return s.recv }
func (s *stubSignalChannel) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		close(s.recv)
	}
	return nil
}

func TestStandbyURLClassification(t *testing.T) {
	if !isStandbyTrackerURL("wt://tracker.openwebtorrent.com") {
		t.Fatal("expected wt:// to be standby tracker")
	}
	if isStandbyTrackerURL("dht://mainline") || isStandbyTrackerURL("ws://1.2.3.4:9527/signal") {
		t.Fatal("expected dht:// and ws:// not to be standby tracker")
	}
	for _, u := range []string{"ws://1.2.3.4:9527/signal", "wss://example.com/signal", "dht://mainline"} {
		if !isPrimaryWANURL(u) {
			t.Fatalf("expected %s to be primary WAN URL", u)
		}
	}
	if isPrimaryWANURL("lan://multicast") || isPrimaryWANURL("wt://tracker.webtorrent.dev") {
		t.Fatal("expected lan:// and wt:// not to be primary WAN URL")
	}
}

func TestNotifyStandbyDisconnectsTrackersAndWakesOnPrimaryLoss(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	wtCh := newStubSignalChannel()
	dhtCh := newStubSignalChannel()
	m := &multiChannel{
		opts: MultiOptions{
			URLs:          []string{"dht://mainline", "wt://tracker.webtorrent.dev"},
			AutoReconnect: true,
		},
		ctx:           ctx,
		cancel:        cancel,
		conns:         map[string]Channel{"wt://tracker.webtorrent.dev": wtCh},
		errs:          make(map[string]string),
		seen:          make(map[string]time.Time),
		hasPrimaryWAN: true,
		standbyCh:     make(chan struct{}),
	}

	// Primary DHT comes online -> standby tracker must be evicted and closed.
	m.mu.Lock()
	m.conns["dht://mainline"] = dhtCh
	m.notifyStandbyLocked()
	waitCh := m.standbyCh
	_, stillActive := m.conns["wt://tracker.webtorrent.dev"]
	errState := m.errs["wt://tracker.webtorrent.dev"]
	m.mu.Unlock()

	if stillActive {
		t.Fatal("expected wt:// tracker to be evicted when dht:// is online")
	}
	if errState != "standby" {
		t.Fatalf("expected wt:// status 'standby', got %q", errState)
	}

	// Wait briefly for async Close on wtCh.
	<-wtCh.Receive()
	if !wtCh.closed.Load() {
		t.Fatal("expected evicted wt:// channel to be closed")
	}

	// Primary DHT goes offline -> standbyCh must close to wake sleeping tracker workers.
	m.mu.Lock()
	delete(m.conns, "dht://mainline")
	m.notifyStandbyLocked()
	m.mu.Unlock()

	select {
	case <-waitCh:
	default:
		t.Fatal("expected standbyCh to close and wake trackers when primary WAN drops")
	}
}
