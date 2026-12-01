package signal

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/google/uuid"
)

type memPeer struct {
	ch     chan []byte
	closed bool
}

type memBus struct {
	mu     sync.RWMutex
	closed bool
	rooms  map[string]map[*memPeer]struct{}
}

var (
	memRegistryMu sync.RWMutex
	memBuses      = make(map[string]*memBus)
)

// NewMemoryBus creates an in-process encrypted signaling bus identified by a mem://<id> URL.
// Useful for deterministic, zero-socket unit and integration testing.
func NewMemoryBus() (string, func()) {
	id := uuid.NewString()
	bus := &memBus{
		rooms: make(map[string]map[*memPeer]struct{}),
	}
	memRegistryMu.Lock()
	memBuses[id] = bus
	memRegistryMu.Unlock()

	var once sync.Once
	closeFn := func() {
		once.Do(func() {
			memRegistryMu.Lock()
			delete(memBuses, id)
			memRegistryMu.Unlock()

			bus.mu.Lock()
			bus.closed = true
			for topic, peers := range bus.rooms {
				for p := range peers {
					if !p.closed {
						p.closed = true
						close(p.ch)
					}
				}
				delete(bus.rooms, topic)
			}
			bus.mu.Unlock()
		})
	}
	return "mem://" + id, closeFn
}

type memChannel struct {
	bus       *memBus
	peer      *memPeer
	codec     *codec
	recv      chan Message
	closeOnce sync.Once
	done      chan struct{}
}

func connectMem(ctx context.Context, opts Options) (Channel, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	busID := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(opts.URL)), "mem://")
	busID = strings.Trim(busID, "/")

	// Preserve original casing for UUID lookups if caller mixed case.
	if rawIdx := strings.Index(strings.ToLower(opts.URL), "mem://"); rawIdx >= 0 {
		busID = strings.Trim(opts.URL[rawIdx+len("mem://"):], "/ ")
	}

	memRegistryMu.RLock()
	bus := memBuses[busID]
	memRegistryMu.RUnlock()
	if bus == nil {
		return nil, fmt.Errorf("memory signaling bus not found: %s", opts.URL)
	}

	c, err := newCodec(opts.Room, opts.Token)
	if err != nil {
		return nil, err
	}

	p := &memPeer{
		ch: make(chan []byte, 128),
	}

	bus.mu.Lock()
	if bus.closed {
		bus.mu.Unlock()
		return nil, fmt.Errorf("memory signaling bus closed: %s", opts.URL)
	}
	if bus.rooms[c.topic] == nil {
		bus.rooms[c.topic] = make(map[*memPeer]struct{})
	}
	bus.rooms[c.topic][p] = struct{}{}
	bus.mu.Unlock()

	mc := &memChannel{
		bus:   bus,
		peer:  p,
		codec: c,
		recv:  make(chan Message, 128),
		done:  make(chan struct{}),
	}
	go mc.readLoop()
	return mc, nil
}

func (m *memChannel) readLoop() {
	defer func() {
		m.Close()
		close(m.recv)
	}()
	for {
		select {
		case <-m.done:
			return
		case raw, ok := <-m.peer.ch:
			if !ok {
				return
			}
			msg, valid, err := m.codec.decode(raw)
			if err != nil || !valid {
				continue
			}
			select {
			case m.recv <- msg:
			case <-m.done:
				return
			}
		}
	}
}

func (m *memChannel) Send(ctx context.Context, msg Message) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	raw, err := m.codec.encode(msg)
	if err != nil {
		return err
	}

	m.bus.mu.RLock()
	if m.bus.closed {
		m.bus.mu.RUnlock()
		return errors.New("memory signaling bus closed")
	}
	peers := m.bus.rooms[m.codec.topic]
	for p := range peers {
		if p == m.peer || p.closed {
			continue
		}
		select {
		case p.ch <- raw:
		default:
		}
	}
	m.bus.mu.RUnlock()
	return nil
}

func (m *memChannel) Receive() <-chan Message {
	return m.recv
}

func (m *memChannel) Close() error {
	m.closeOnce.Do(func() {
		close(m.done)
		m.bus.mu.Lock()
		if peers := m.bus.rooms[m.codec.topic]; peers != nil {
			delete(peers, m.peer)
			if len(peers) == 0 {
				delete(m.bus.rooms, m.codec.topic)
			}
		}
		if !m.peer.closed {
			m.peer.closed = true
			close(m.peer.ch)
		}
		m.bus.mu.Unlock()
	})
	return nil
}
