//go:build !cloudflare

package signal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

// MultiStatus summarizes the live health of all configured signaling channels.
type MultiStatus struct {
	Connected int
	Total     int
	Online    []string
	Errors    map[string]string
}

// MultiOptions configures a multi-channel active-active signaling pool.
type MultiOptions struct {
	URLs          []string
	Room          string
	Token         string
	AutoReconnect bool // true for long-lived Host; false for short-lived Client dial
	OnStatus      func(MultiStatus)
}

type subConn struct {
	url string
	ch  Channel
}

type multiChannel struct {
	opts MultiOptions

	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.RWMutex
	conns  map[string]Channel
	errs   map[string]string
	closed bool

	dedupMu sync.Mutex
	seen    map[string]time.Time

	recvCh  chan Message
	readyCh chan struct{}
	ready   sync.Once
	wg      sync.WaitGroup

	hasPrimaryWAN bool
	standbyCh     chan struct{}
}

func isStandbyTrackerURL(raw string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(raw)), "wt://")
}

func isPrimaryWANURL(raw string) bool {
	u := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(u, "ws://") ||
		strings.HasPrefix(u, "wss://") ||
		strings.HasPrefix(u, "http://") ||
		strings.HasPrefix(u, "https://") ||
		strings.HasPrefix(u, "dht://")
}

// ConnectMulti dials all signaling URLs concurrently (Happy Eyeballs).
// It returns as soon as the FIRST channel connects, while continuing to connect
// and maintain all remaining channels in the background. It only fails if ALL
// channels fail their initial connection attempt or ctx expires.
func ConnectMulti(ctx context.Context, opts MultiOptions) (Channel, error) {
	if len(opts.URLs) == 0 {
		return nil, errors.New("no signaling URLs configured")
	}
	if opts.Room == "" || opts.Token == "" {
		return nil, errors.New("room and token are required")
	}

	hasPrimaryWAN := false
	if opts.AutoReconnect {
		for _, u := range opts.URLs {
			if isPrimaryWANURL(u) {
				hasPrimaryWAN = true
				break
			}
		}
	}

	mctx, cancel := context.WithCancel(context.Background())
	m := &multiChannel{
		opts:          opts,
		ctx:           mctx,
		cancel:        cancel,
		conns:         make(map[string]Channel),
		errs:          make(map[string]string),
		seen:          make(map[string]time.Time),
		recvCh:        make(chan Message, 256),
		readyCh:       make(chan struct{}),
		hasPrimaryWAN: hasPrimaryWAN,
		standbyCh:     make(chan struct{}),
	}

	// Track whether all initial attempts failed before any succeeded.
	var initWg sync.WaitGroup
	allFailedCh := make(chan struct{})

	for _, u := range opts.URLs {
		initWg.Add(1)
		m.wg.Add(1)
		go m.runWorker(u, &initWg)
	}

	go func() {
		initWg.Wait()
		close(allFailedCh)
	}()

	// For long-lived Host (AutoReconnect=true), return immediately after launching workers
	// or as soon as first channel comes up (max 4s wait) so Host never blocks if offline at boot.
	if opts.AutoReconnect {
		select {
		case <-m.readyCh:
			return m, nil
		case <-ctx.Done():
			_ = m.Close()
			return nil, ctx.Err()
		case <-time.After(4 * time.Second):
			return m, nil
		}
	}

	// For Client dial (AutoReconnect=false), wait until FIRST channel connects or ALL fail.
	select {
	case <-m.readyCh:
		return m, nil
	case <-allFailedCh:
		m.mu.RLock()
		hasAny := len(m.conns) > 0
		var parts []string
		for _, u := range opts.URLs {
			if e := m.errs[u]; e != "" {
				parts = append(parts, fmt.Sprintf("%s: %s", u, e))
			}
		}
		m.mu.RUnlock()
		if hasAny {
			return m, nil
		}
		_ = m.Close()
		return nil, fmt.Errorf("all %d signaling channels failed (%s)", len(opts.URLs), strings.Join(parts, "; "))
	case <-ctx.Done():
		_ = m.Close()
		return nil, fmt.Errorf("canceled waiting for signaling channels: %w", ctx.Err())
	}
}

func (m *multiChannel) primaryWANOnlineLocked() bool {
	for u := range m.conns {
		if isPrimaryWANURL(u) {
			return true
		}
	}
	return false
}

func (m *multiChannel) notifyStandbyLocked() {
	if m.standbyCh != nil {
		close(m.standbyCh)
	}
	m.standbyCh = make(chan struct{})
	if !m.hasPrimaryWAN || !m.primaryWANOnlineLocked() {
		return
	}
	for u, c := range m.conns {
		if isStandbyTrackerURL(u) {
			delete(m.conns, u)
			m.errs[u] = "standby"
			log.Printf("[signal:%s] standing by (primary/DHT channel online)", u)
			go func(ch Channel) { _ = ch.Close() }(c)
		}
	}
}

func (m *multiChannel) waitUntilStandbyNeeded(url string) bool {
	for {
		m.mu.Lock()
		if m.closed || !m.hasPrimaryWAN || !isStandbyTrackerURL(url) || !m.primaryWANOnlineLocked() {
			m.mu.Unlock()
			return m.ctx.Err() == nil
		}
		m.errs[url] = "standby"
		ch := m.standbyCh
		m.mu.Unlock()
		m.emitStatus()

		select {
		case <-m.ctx.Done():
			return false
		case <-ch:
		}
	}
}

func (m *multiChannel) runWorker(url string, initWg *sync.WaitGroup) {
	defer m.wg.Done()
	initDone := false
	markInit := func() {
		if !initDone {
			initDone = true
			initWg.Done()
		}
	}
	defer markInit()

	backoff := 3 * time.Second
	const maxBackoff = 20 * time.Second

	for {
		if m.ctx.Err() != nil {
			return
		}

		if m.hasPrimaryWAN && isStandbyTrackerURL(url) {
			markInit()
			if !m.waitUntilStandbyNeeded(url) {
				return
			}
		}

		dialCtx, dialCancel := context.WithTimeout(m.ctx, 10*time.Second)
		ch, err := Connect(dialCtx, Options{
			URL:   url,
			Room:  m.opts.Room,
			Token: m.opts.Token,
		})
		dialCancel()

		if err != nil {
			m.mu.Lock()
			m.errs[url] = err.Error()
			m.mu.Unlock()
			m.emitStatus()
			markInit()

			if !m.opts.AutoReconnect {
				return
			}
			log.Printf("[signal:%s] connect failed: %v (retrying in %s)", url, err, backoff)
			select {
			case <-m.ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		// Connected!
		backoff = 3 * time.Second
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			_ = ch.Close()
			return
		}
		if m.hasPrimaryWAN && isStandbyTrackerURL(url) && m.primaryWANOnlineLocked() {
			m.errs[url] = "standby"
			m.mu.Unlock()
			_ = ch.Close()
			m.emitStatus()
			continue
		}
		m.conns[url] = ch
		delete(m.errs, url)
		if isPrimaryWANURL(url) {
			m.notifyStandbyLocked()
		}
		m.mu.Unlock()

		m.ready.Do(func() { close(m.readyCh) })
		markInit()
		m.emitStatus()
		log.Printf("[signal:%s] online", url)

		// Pump incoming messages until channel closes or multiChannel shuts down.
		m.pump(url, ch)
		_ = ch.Close()

		m.mu.Lock()
		if cur, ok := m.conns[url]; ok && cur == ch {
			delete(m.conns, url)
			m.errs[url] = "disconnected"
		}
		primaryDown := isPrimaryWANURL(url) && !m.primaryWANOnlineLocked()
		if primaryDown {
			m.notifyStandbyLocked()
		}
		standbyPause := m.hasPrimaryWAN && isStandbyTrackerURL(url) && m.primaryWANOnlineLocked()
		if standbyPause {
			m.errs[url] = "standby"
		}
		m.mu.Unlock()
		m.emitStatus()

		if !m.opts.AutoReconnect || m.ctx.Err() != nil {
			return
		}
		if standbyPause {
			continue
		}
		log.Printf("[signal:%s] disconnected, reconnecting in %s...", url, backoff)
		select {
		case <-m.ctx.Done():
			return
		case <-time.After(backoff):
		}
	}
}

func (m *multiChannel) pump(_ string, ch Channel) {
	for {
		select {
		case <-m.ctx.Done():
			return
		case msg, ok := <-ch.Receive():
			if !ok {
				return
			}
			if m.isDuplicate(msg) {
				continue
			}
			select {
			case m.recvCh <- msg:
			case <-m.ctx.Done():
				return
			}
		}
	}
}

func (m *multiChannel) isDuplicate(msg Message) bool {
	h := sha256.New()
	h.Write([]byte(msg.SessionID))
	h.Write([]byte{0})
	h.Write([]byte(msg.Role))
	h.Write([]byte{0})
	h.Write([]byte(msg.Type))
	h.Write([]byte{0})
	h.Write([]byte(msg.FromNode))
	h.Write([]byte{0})
	h.Write([]byte(msg.ToNode))
	h.Write([]byte{0})
	h.Write([]byte(msg.SDP))
	for _, nb := range msg.Neighbors {
		h.Write([]byte{0})
		h.Write([]byte(nb))
	}
	for _, c := range msg.Candidates {
		h.Write([]byte{0})
		h.Write([]byte(c))
	}
	key := hex.EncodeToString(h.Sum(nil)[:16])

	now := time.Now()
	m.dedupMu.Lock()
	defer m.dedupMu.Unlock()
	if len(m.seen) > 512 {
		for k, ts := range m.seen {
			if now.Sub(ts) > 3*time.Minute {
				delete(m.seen, k)
			}
		}
	}
	if _, dup := m.seen[key]; dup {
		return true
	}
	m.seen[key] = now
	return false
}

func (m *multiChannel) emitStatus() {
	if m.opts.OnStatus == nil {
		return
	}
	m.mu.RLock()
	st := MultiStatus{
		Connected: len(m.conns),
		Total:     len(m.opts.URLs),
		Online:    make([]string, 0, len(m.conns)),
		Errors:    make(map[string]string, len(m.errs)),
	}
	for _, u := range m.opts.URLs {
		if _, ok := m.conns[u]; ok {
			st.Online = append(st.Online, u)
		}
		if e, ok := m.errs[u]; ok {
			st.Errors[u] = e
		}
	}
	m.mu.RUnlock()
	m.opts.OnStatus(st)
}

// Send broadcasts msg concurrently across all currently online signaling channels.
// Succeeds as soon as at least one channel delivers the message.
func (m *multiChannel) Send(ctx context.Context, msg Message) error {
	m.mu.RLock()
	targets := make([]subConn, 0, len(m.conns))
	for u, ch := range m.conns {
		targets = append(targets, subConn{url: u, ch: ch})
	}
	m.mu.RUnlock()

	if len(targets) == 0 {
		return errors.New("no signaling channels currently online")
	}

	type res struct {
		url string
		err error
	}
	resCh := make(chan res, len(targets))
	for _, t := range targets {
		go func(sc subConn) {
			resCh <- res{url: sc.url, err: sc.ch.Send(ctx, msg)}
		}(t)
	}

	var errs []string
	succeeded := false
	for i := 0; i < len(targets); i++ {
		r := <-resCh
		if r.err == nil {
			succeeded = true
		} else {
			errs = append(errs, fmt.Sprintf("%s: %v", r.url, r.err))
		}
	}
	if succeeded {
		return nil
	}
	return fmt.Errorf("failed to send on all %d online channels (%s)", len(targets), strings.Join(errs, "; "))
}

func (m *multiChannel) Receive() <-chan Message {
	return m.recvCh
}

func (m *multiChannel) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.cancel()
	conns := make([]Channel, 0, len(m.conns))
	for _, ch := range m.conns {
		conns = append(conns, ch)
	}
	m.conns = make(map[string]Channel)
	m.mu.Unlock()

	for _, ch := range conns {
		_ = ch.Close()
	}
	m.wg.Wait()
	close(m.recvCh)
	return nil
}
