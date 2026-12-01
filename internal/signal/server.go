//go:build !cloudflare

package signal

import (
	"context"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	maxSignalMessageBytes = 256 * 1024
	maxSignalRooms        = 256
	maxSignalRoomPeers    = 64
	maxSignalTotalPeers   = 512
	signalWriteTimeout    = 10 * time.Second
)

// Server is a lightweight self-hosted WebSocket signaling relay.
// It only forwards opaque AES-256-GCM encrypted packets by topic hash.
type Server struct {
	mu         sync.RWMutex
	rooms      map[string]map[*wsPeer]struct{}
	totalPeers int
}

type wsPeer struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

func NewServer() *Server {
	return &Server{
		rooms: make(map[string]map[*wsPeer]struct{}),
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	topic := r.URL.Query().Get("topic")
	if topic == "" || len(topic) > 128 {
		http.Error(w, "invalid topic parameter", http.StatusBadRequest)
		return
	}

	s.mu.RLock()
	total := s.totalPeers
	roomCount := len(s.rooms)
	roomPeers := len(s.rooms[topic])
	_, roomExists := s.rooms[topic]
	s.mu.RUnlock()

	if total >= maxSignalTotalPeers {
		http.Error(w, "server busy", http.StatusServiceUnavailable)
		return
	}
	if !roomExists && roomCount >= maxSignalRooms {
		http.Error(w, "too many rooms", http.StatusServiceUnavailable)
		return
	}
	if roomPeers >= maxSignalRoomPeers {
		http.Error(w, "room full", http.StatusServiceUnavailable)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return
	}
	conn.SetReadLimit(maxSignalMessageBytes)
	peer := &wsPeer{conn: conn}

	s.mu.Lock()
	if s.totalPeers >= maxSignalTotalPeers || (s.rooms[topic] == nil && len(s.rooms) >= maxSignalRooms) || len(s.rooms[topic]) >= maxSignalRoomPeers {
		s.mu.Unlock()
		_ = conn.Close(websocket.StatusTryAgainLater, "server busy")
		return
	}
	if s.rooms[topic] == nil {
		s.rooms[topic] = make(map[*wsPeer]struct{})
	}
	s.rooms[topic][peer] = struct{}{}
	s.totalPeers++
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if _, ok := s.rooms[topic][peer]; ok {
			delete(s.rooms[topic], peer)
			s.totalPeers--
			if len(s.rooms[topic]) == 0 {
				delete(s.rooms, topic)
			}
		}
		s.mu.Unlock()
		_ = conn.CloseNow()
	}()

	for {
		mt, data, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		s.broadcast(topic, peer, mt, data)
	}
}

func (s *Server) broadcast(topic string, sender *wsPeer, mt websocket.MessageType, data []byte) {
	s.mu.RLock()
	peers := make([]*wsPeer, 0, len(s.rooms[topic]))
	for p := range s.rooms[topic] {
		if p != sender {
			peers = append(peers, p)
		}
	}
	s.mu.RUnlock()

	for _, p := range peers {
		p.mu.Lock()
		wctx, cancel := context.WithTimeout(context.Background(), signalWriteTimeout)
		err := p.conn.Write(wctx, mt, data)
		cancel()
		p.mu.Unlock()
		if err != nil {
			_ = p.conn.CloseNow()
		}
	}
}

// RunServer starts the self-hosted signaling HTTP/WebSocket server until ctx is canceled.
func RunServer(ctx context.Context, addr string) error {
	mux := http.NewServeMux()
	srv := NewServer()
	mux.Handle("/signal", srv)
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		_ = httpSrv.Close()
	}()

	log.Printf("[signal] listening on %s (endpoint: ws://%s/signal)", addr, addr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}
