//go:build !router && !cloudflare

package desktop

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"image"
	"image/jpeg"
	"sync"
	"time"

	"github.com/google/uuid"
	"aethermesh/internal/protocol"
)

type captureFunc func(maxWidth, quality int) ([]byte, int, int, error)
type inputFunc func(ev protocol.DesktopInputEvent) error

// Manager coordinates shared screen capture and input injection across Mesh subscribers.
type Manager struct {
	onFrame func(subscribers []string, frame protocol.DesktopFrameEvent)
	capture captureFunc
	inject  inputFunc

	mu          sync.Mutex
	sessionID   string
	subscribers map[string]struct{}
	fps         int
	quality     int
	maxWidth    int
	width       int
	height      int
	running     bool
	stopCh      chan struct{}
	seq         uint64
	lastHash    [32]byte
	ticksSince  int
}

// NewManager creates a desktop control manager using the platform capture/input backend.
func NewManager(onFrame func(subscribers []string, frame protocol.DesktopFrameEvent)) *Manager {
	return newManagerWithBackend(onFrame, capturePlatformScreen, injectPlatformInput)
}

func newManagerWithBackend(
	onFrame func(subscribers []string, frame protocol.DesktopFrameEvent),
	capture captureFunc,
	inject inputFunc,
) *Manager {
	return &Manager{
		onFrame:     onFrame,
		capture:     capture,
		inject:      inject,
		subscribers: make(map[string]struct{}),
		fps:         8,
		quality:     60,
		maxWidth:    1280,
	}
}

func clampInt(v, lo, hi, def int) int {
	if v <= 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampCoord(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// Start subscribes subscriberID to the shared desktop capture loop.
func (m *Manager) Start(subscriberID string, req protocol.DesktopStartRequest) (protocol.DesktopStartResponse, error) {
	fps := clampInt(req.FPS, 1, 20, 8)
	quality := clampInt(req.Quality, 20, 90, 60)
	maxWidth := clampInt(req.MaxWidth, 640, 2560, 1280)

	jpegBytes, w, h, err := m.capture(maxWidth, quality)
	if err != nil {
		return protocol.DesktopStartResponse{}, err
	}

	m.mu.Lock()
	if m.sessionID == "" {
		m.sessionID = uuid.NewString()[:8]
	}
	m.subscribers[subscriberID] = struct{}{}
	m.fps = fps
	m.quality = quality
	m.maxWidth = maxWidth
	m.width = w
	m.height = h
	m.lastHash = [32]byte{} // force immediate frame for the new subscriber
	m.seq++
	seq := m.seq
	sid := m.sessionID
	needStart := !m.running
	if needStart {
		m.running = true
		m.stopCh = make(chan struct{})
		go m.captureLoop(m.stopCh)
	}
	m.mu.Unlock()

	if m.onFrame != nil && len(jpegBytes) > 0 {
		m.onFrame([]string{subscriberID}, protocol.DesktopFrameEvent{
			SessionID:  sid,
			Seq:        seq,
			Width:      w,
			Height:     h,
			Format:     "jpeg",
			DataBase64: base64.StdEncoding.EncodeToString(jpegBytes),
			Timestamp:  time.Now().UnixMilli(),
		})
	}

	return protocol.DesktopStartResponse{
		SessionID: sid,
		Width:     w,
		Height:    h,
	}, nil
}

// Stop unsubscribes subscriberID and halts capture when no subscribers remain.
func (m *Manager) Stop(subscriberID string) {
	m.mu.Lock()
	delete(m.subscribers, subscriberID)
	if len(m.subscribers) == 0 && m.running {
		m.running = false
		if m.stopCh != nil {
			close(m.stopCh)
			m.stopCh = nil
		}
		m.sessionID = ""
		m.lastHash = [32]byte{}
	}
	m.mu.Unlock()
}

// Close stops all active desktop capture loops.
func (m *Manager) Close() {
	m.mu.Lock()
	m.subscribers = make(map[string]struct{})
	if m.running {
		m.running = false
		if m.stopCh != nil {
			close(m.stopCh)
			m.stopCh = nil
		}
	}
	m.mu.Unlock()
}

// InjectInput normalizes coordinates to [0,1] and dispatches mouse/keyboard input
// only when an active desktop capture session exists and ev.SessionID matches.
func (m *Manager) InjectInput(ev protocol.DesktopInputEvent) error {
	m.mu.Lock()
	active := m.running && m.sessionID != "" && len(m.subscribers) > 0
	sid := m.sessionID
	m.mu.Unlock()
	if !active {
		return errors.New("desktop session is not active")
	}
	if ev.SessionID == "" || ev.SessionID != sid {
		return errors.New("invalid or mismatched desktop session_id")
	}
	ev.X = clampCoord(ev.X)
	ev.Y = clampCoord(ev.Y)
	return m.inject(ev)
}

// InjectInputFor verifies an active desktop session exists, ev.SessionID matches,
// and subscriberID is an active subscriber before injecting input.
func (m *Manager) InjectInputFor(subscriberID string, ev protocol.DesktopInputEvent) error {
	if subscriberID == "" {
		return errors.New("desktop input subscriber_id is required")
	}
	m.mu.Lock()
	active := m.running && m.sessionID != "" && len(m.subscribers) > 0
	sid := m.sessionID
	_, isSub := m.subscribers[subscriberID]
	m.mu.Unlock()
	if !active {
		return errors.New("desktop session is not active")
	}
	if ev.SessionID == "" || ev.SessionID != sid {
		return errors.New("invalid or mismatched desktop session_id")
	}
	if !isSub {
		return errors.New("sender is not an active desktop subscriber")
	}
	ev.X = clampCoord(ev.X)
	ev.Y = clampCoord(ev.Y)
	return m.inject(ev)
}

func (m *Manager) captureLoop(stopCh <-chan struct{}) {
	for {
		m.mu.Lock()
		fps := m.fps
		quality := m.quality
		maxWidth := m.maxWidth
		m.mu.Unlock()

		interval := time.Second / time.Duration(clampInt(fps, 1, 20, 8))
		select {
		case <-stopCh:
			return
		case <-time.After(interval):
		}

		jpegBytes, w, h, err := m.capture(maxWidth, quality)
		if err != nil || len(jpegBytes) == 0 {
			continue
		}
		sum := sha256.Sum256(jpegBytes)

		m.mu.Lock()
		if !m.running || len(m.subscribers) == 0 {
			m.mu.Unlock()
			return
		}
		m.ticksSince++
		if sum == m.lastHash && m.ticksSince < 30 {
			m.mu.Unlock()
			continue
		}
		m.lastHash = sum
		m.ticksSince = 0
		m.seq++
		seq := m.seq
		sid := m.sessionID
		m.width = w
		m.height = h
		subs := make([]string, 0, len(m.subscribers))
		for s := range m.subscribers {
			subs = append(subs, s)
		}
		m.mu.Unlock()

		if m.onFrame != nil && len(subs) > 0 {
			m.onFrame(subs, protocol.DesktopFrameEvent{
				SessionID:  sid,
				Seq:        seq,
				Width:      w,
				Height:     h,
				Format:     "jpeg",
				DataBase64: base64.StdEncoding.EncodeToString(jpegBytes),
				Timestamp:  time.Now().UnixMilli(),
			})
		}
	}
}

func downscaleAndEncodeJPEG(img image.Image, maxWidth, quality int) ([]byte, int, int, error) {
	b := img.Bounds()
	srcW, srcH := b.Dx(), b.Dy()
	outImg := img
	dstW, dstH := srcW, srcH
	if maxWidth > 0 && srcW > maxWidth {
		dstW = maxWidth
		dstH = (srcH * maxWidth) / srcW
		if dstH < 1 {
			dstH = 1
		}
		scaled := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
		for y := 0; y < dstH; y++ {
			sy := b.Min.Y + (y*srcH)/dstH
			for x := 0; x < dstW; x++ {
				sx := b.Min.X + (x*srcW)/dstW
				scaled.Set(x, y, img.At(sx, sy))
			}
		}
		outImg = scaled
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, outImg, &jpeg.Options{Quality: quality}); err != nil {
		return nil, 0, 0, err
	}
	return buf.Bytes(), dstW, dstH, nil
}
