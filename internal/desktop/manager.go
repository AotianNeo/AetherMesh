//go:build !router && !ios && !android

package desktop

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"math"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"aethermesh/internal/protocol"
)

const (
	defaultDesktopFPS      = 12
	defaultDesktopQuality  = 60
	defaultDesktopMaxWidth = 1280
	idleResendInterval     = 1200 * time.Millisecond
)

type captureFunc func(maxWidth, quality int, showCursor bool) ([]byte, int, int, error)
type inputFunc func(ev protocol.DesktopInputEvent) error
type clipboardGetFunc func() (string, error)
type clipboardSetFunc func(text string) error
type actionFunc func(req protocol.DesktopActionRequest) (protocol.DesktopActionResponse, error)

type subscriberState struct {
	viewOnly bool
}

// Manager coordinates shared screen capture, input injection, clipboard, and host actions.
type Manager struct {
	onFrame      func(subscribers []string, frame protocol.DesktopFrameEvent)
	capture      captureFunc
	inject       inputFunc
	clipboardGet clipboardGetFunc
	clipboardSet clipboardSetFunc
	runAction    actionFunc

	mu            sync.Mutex
	sessionID     string
	subscribers   map[string]subscriberState
	fps           int
	quality       int
	maxWidth      int
	showCursor    bool
	showCursorSet bool
	width         int
	height        int
	running       bool
	stopCh        chan struct{}
	wakeCh        chan struct{}
	seq           uint64
	lastHash      [32]byte
	lastSentAt    time.Time
}

// NewManager creates a desktop control manager using the platform capture/input backend.
func NewManager(onFrame func(subscribers []string, frame protocol.DesktopFrameEvent)) *Manager {
	return newManagerWithBackends(
		onFrame,
		capturePlatformScreen,
		injectPlatformInput,
		getPlatformClipboard,
		setPlatformClipboard,
		runPlatformAction,
	)
}

func newManagerWithBackend(
	onFrame func(subscribers []string, frame protocol.DesktopFrameEvent),
	capture captureFunc,
	inject inputFunc,
) *Manager {
	return newManagerWithBackends(onFrame, capture, inject, getPlatformClipboard, setPlatformClipboard, runPlatformAction)
}

func newManagerWithBackends(
	onFrame func(subscribers []string, frame protocol.DesktopFrameEvent),
	capture captureFunc,
	inject inputFunc,
	clipGet clipboardGetFunc,
	clipSet clipboardSetFunc,
	runAction actionFunc,
) *Manager {
	return &Manager{
		onFrame:      onFrame,
		capture:      capture,
		inject:       inject,
		clipboardGet: clipGet,
		clipboardSet: clipSet,
		runAction:    runAction,
		subscribers:  make(map[string]subscriberState),
		fps:          defaultDesktopFPS,
		quality:      defaultDesktopQuality,
		maxWidth:     defaultDesktopMaxWidth,
		showCursor:   true,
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
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func clampDelta(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	if v < -1 {
		return -1
	}
	if v > 1 {
		return 1
	}
	return v
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// Start subscribes subscriberID to the shared desktop capture loop or hot-updates stream parameters.
func (m *Manager) Start(subscriberID string, req protocol.DesktopStartRequest) (protocol.DesktopStartResponse, error) {
	m.mu.Lock()
	isHot := m.running && m.sessionID != ""
	fps := defaultDesktopFPS
	quality := defaultDesktopQuality
	maxWidth := defaultDesktopMaxWidth
	showCursor := true
	if isHot {
		fps = m.fps
		quality = m.quality
		maxWidth = m.maxWidth
		showCursor = m.showCursor
	}
	if req.FPS > 0 {
		fps = clampInt(req.FPS, 1, 30, defaultDesktopFPS)
	}
	if req.Quality > 0 {
		quality = clampInt(req.Quality, 20, 95, defaultDesktopQuality)
	}
	if req.MaxWidth > 0 {
		maxWidth = clampInt(req.MaxWidth, 640, 2560, defaultDesktopMaxWidth)
	}
	if req.ShowCursor != nil {
		showCursor = *req.ShowCursor
	}
	m.mu.Unlock()

	jpegBytes, w, h, err := m.capture(maxWidth, quality, showCursor)
	if err != nil {
		return protocol.DesktopStartResponse{}, err
	}

	m.mu.Lock()
	if m.sessionID == "" {
		m.sessionID = uuid.NewString()[:8]
	}
	prevSub, hadSub := m.subscribers[subscriberID]
	m.subscribers[subscriberID] = subscriberState{viewOnly: req.ViewOnly}
	m.fps = fps
	m.quality = quality
	m.maxWidth = maxWidth
	m.showCursor = showCursor
	if req.ShowCursor != nil {
		m.showCursorSet = true
	}
	m.width = w
	m.height = h
	m.lastHash = [32]byte{} // force immediate frame for the subscriber / updated quality
	m.lastSentAt = time.Time{}
	m.seq++
	seq := m.seq
	sid := m.sessionID
	needStart := !m.running
	if needStart {
		m.running = true
		m.stopCh = make(chan struct{})
		m.wakeCh = make(chan struct{}, 1)
		go m.captureLoop(m.stopCh, m.wakeCh)
	} else if m.wakeCh != nil {
		select {
		case m.wakeCh <- struct{}{}:
		default:
		}
	}
	m.mu.Unlock()

	if hadSub && !prevSub.viewOnly && req.ViewOnly && m.inject != nil {
		_ = m.inject(protocol.DesktopInputEvent{Kind: "release_all"})
	}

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
		ViewOnly:  req.ViewOnly,
	}, nil
}

// Stop unsubscribes subscriberID and halts capture when no subscribers remain.
func (m *Manager) Stop(subscriberID string) {
	m.mu.Lock()
	sub, hadSub := m.subscribers[subscriberID]
	delete(m.subscribers, subscriberID)
	stopping := false
	if len(m.subscribers) == 0 && m.running {
		m.running = false
		stopping = true
		if m.stopCh != nil {
			close(m.stopCh)
			m.stopCh = nil
		}
		m.wakeCh = nil
		m.sessionID = ""
		m.lastHash = [32]byte{}
		m.lastSentAt = time.Time{}
		m.showCursor = true
		m.showCursorSet = false
	}
	m.mu.Unlock()

	if (stopping || (hadSub && !sub.viewOnly)) && m.inject != nil {
		_ = m.inject(protocol.DesktopInputEvent{Kind: "release_all"})
	}
}

// Close stops all active desktop capture loops and releases any held input state.
func (m *Manager) Close() {
	m.mu.Lock()
	wasRunning := m.running
	m.subscribers = make(map[string]subscriberState)
	if m.running {
		m.running = false
		if m.stopCh != nil {
			close(m.stopCh)
			m.stopCh = nil
		}
		m.wakeCh = nil
		m.sessionID = ""
		m.lastHash = [32]byte{}
		m.lastSentAt = time.Time{}
	}
	m.mu.Unlock()

	if wasRunning && m.inject != nil {
		_ = m.inject(protocol.DesktopInputEvent{Kind: "release_all"})
	}
}

func isValidInputKind(kind string) bool {
	switch kind {
	case "move", "rel_move", "down", "up", "dblclick", "wheel", "key", "text", "combo", "release_all":
		return true
	default:
		return false
	}
}

// InjectInput normalizes coordinates and dispatches mouse/keyboard input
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
	ev.Kind = strings.TrimSpace(ev.Kind)
	if !isValidInputKind(ev.Kind) {
		return fmt.Errorf("unsupported desktop input kind: %q", ev.Kind)
	}
	ev.X = clampCoord(ev.X)
	ev.Y = clampCoord(ev.Y)
	ev.DX = clampDelta(ev.DX)
	ev.DY = clampDelta(ev.DY)
	return m.inject(ev)
}

// InjectInputFor verifies an active desktop session exists, ev.SessionID matches,
// and subscriberID is an active non-view-only subscriber before injecting input.
func (m *Manager) InjectInputFor(subscriberID string, ev protocol.DesktopInputEvent) error {
	if subscriberID == "" {
		return errors.New("desktop input subscriber_id is required")
	}
	m.mu.Lock()
	active := m.running && m.sessionID != "" && len(m.subscribers) > 0
	sid := m.sessionID
	sub, isSub := m.subscribers[subscriberID]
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
	if sub.viewOnly {
		return errors.New("permission denied: subscriber is in view-only mode")
	}
	ev.Kind = strings.TrimSpace(ev.Kind)
	if !isValidInputKind(ev.Kind) {
		return fmt.Errorf("unsupported desktop input kind: %q", ev.Kind)
	}
	ev.X = clampCoord(ev.X)
	ev.Y = clampCoord(ev.Y)
	ev.DX = clampDelta(ev.DX)
	ev.DY = clampDelta(ev.DY)
	return m.inject(ev)
}

// Clipboard gets or sets the host clipboard with a strict 30 KiB payload cap.
func (m *Manager) Clipboard(req protocol.DesktopClipboardRequest) (protocol.DesktopClipboardResponse, error) {
	op := strings.ToLower(strings.TrimSpace(req.Op))
	switch op {
	case "get":
		if m.clipboardGet == nil {
			return protocol.DesktopClipboardResponse{}, errors.New("clipboard get unavailable")
		}
		text, err := m.clipboardGet()
		if err != nil {
			return protocol.DesktopClipboardResponse{}, err
		}
		text = truncateUTF8Bytes(text, protocol.DesktopClipboardMaxBytes)
		return protocol.DesktopClipboardResponse{OK: true, Text: text}, nil
	case "set":
		if len(req.Text) > protocol.DesktopClipboardMaxBytes {
			return protocol.DesktopClipboardResponse{}, fmt.Errorf("clipboard text exceeds %d bytes limit", protocol.DesktopClipboardMaxBytes)
		}
		if m.clipboardSet == nil {
			return protocol.DesktopClipboardResponse{}, errors.New("clipboard set unavailable")
		}
		if err := m.clipboardSet(req.Text); err != nil {
			return protocol.DesktopClipboardResponse{}, err
		}
		return protocol.DesktopClipboardResponse{OK: true}, nil
	default:
		return protocol.DesktopClipboardResponse{}, fmt.Errorf("unsupported clipboard op: %q", req.Op)
	}
}

// Action runs a host quick action, requiring confirm=true for reboot/shutdown.
func (m *Manager) Action(req protocol.DesktopActionRequest) (protocol.DesktopActionResponse, error) {
	act := strings.ToLower(strings.TrimSpace(req.Action))
	switch act {
	case "lock", "show_desktop", "task_manager":
	case "reboot", "shutdown":
		if !req.Confirm {
			return protocol.DesktopActionResponse{
				OK:      false,
				Message: "confirmation required for " + act,
			}, fmt.Errorf("confirmation required for %s", act)
		}
	default:
		return protocol.DesktopActionResponse{
			OK:      false,
			Message: "unsupported desktop action",
		}, fmt.Errorf("unsupported desktop action: %q", req.Action)
	}
	if m.runAction == nil {
		return protocol.DesktopActionResponse{}, errors.New("desktop actions unavailable")
	}
	req.Action = act
	return m.runAction(req)
}

func (m *Manager) captureLoop(stopCh <-chan struct{}, wakeCh <-chan struct{}) {
	lastCaptureAt := time.Now()
	for {
		m.mu.Lock()
		fps := m.fps
		m.mu.Unlock()

		interval := time.Second / time.Duration(clampInt(fps, 1, 30, defaultDesktopFPS))
		wait := interval - time.Since(lastCaptureAt)
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-wakeCh:
			timer.Stop()
		case <-timer.C:
		}

		m.mu.Lock()
		if !m.running || len(m.subscribers) == 0 {
			m.mu.Unlock()
			return
		}
		quality := m.quality
		maxWidth := m.maxWidth
		showCursor := m.showCursor
		m.mu.Unlock()

		lastCaptureAt = time.Now()
		jpegBytes, w, h, err := m.capture(maxWidth, quality, showCursor)
		if err != nil || len(jpegBytes) == 0 {
			errTimer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-stopCh:
				errTimer.Stop()
				return
			case <-wakeCh:
				errTimer.Stop()
			case <-errTimer.C:
			}
			continue
		}

		sum := sha256.Sum256(jpegBytes)
		now := time.Now()

		m.mu.Lock()
		if !m.running || len(m.subscribers) == 0 {
			m.mu.Unlock()
			return
		}
		if sum == m.lastHash && !m.lastSentAt.IsZero() && now.Sub(m.lastSentAt) < idleResendInterval {
			m.mu.Unlock()
			continue
		}
		m.lastHash = sum
		m.lastSentAt = now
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
				Timestamp:  now.UnixMilli(),
			})
		}
	}
}

func downscaleAndEncodeJPEG(img image.Image, maxWidth, quality int) ([]byte, int, int, error) {
	b := img.Bounds()
	srcW, srcH := b.Dx(), b.Dy()
	outImg := img
	dstW, dstH := srcW, srcH
	if maxWidth > 0 && srcW > maxWidth && srcW > 0 && srcH > 0 {
		dstW = maxWidth
		dstH = (srcH * maxWidth) / srcW
		if dstH < 1 {
			dstH = 1
		}
		scaled := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
		sxTable := make([]int, dstW)
		for x := 0; x < dstW; x++ {
			sxTable[x] = b.Min.X + (x*srcW)/dstW
		}
		switch src := img.(type) {
		case *image.RGBA:
			for y := 0; y < dstH; y++ {
				sy := b.Min.Y + (y*srcH)/dstH
				dstRow := scaled.Pix[y*scaled.Stride : y*scaled.Stride+dstW*4]
				for x := 0; x < dstW; x++ {
					so := src.PixOffset(sxTable[x], sy)
					do := x * 4
					dstRow[do+0] = src.Pix[so+0]
					dstRow[do+1] = src.Pix[so+1]
					dstRow[do+2] = src.Pix[so+2]
					dstRow[do+3] = 255
				}
			}
		case *image.NRGBA:
			for y := 0; y < dstH; y++ {
				sy := b.Min.Y + (y*srcH)/dstH
				dstRow := scaled.Pix[y*scaled.Stride : y*scaled.Stride+dstW*4]
				for x := 0; x < dstW; x++ {
					so := src.PixOffset(sxTable[x], sy)
					do := x * 4
					dstRow[do+0] = src.Pix[so+0]
					dstRow[do+1] = src.Pix[so+1]
					dstRow[do+2] = src.Pix[so+2]
					dstRow[do+3] = 255
				}
			}
		case *image.YCbCr:
			for y := 0; y < dstH; y++ {
				sy := b.Min.Y + (y*srcH)/dstH
				dstRow := scaled.Pix[y*scaled.Stride : y*scaled.Stride+dstW*4]
				for x := 0; x < dstW; x++ {
					sx := sxTable[x]
					yo := src.YOffset(sx, sy)
					co := src.COffset(sx, sy)
					r, g, bl := color.YCbCrToRGB(src.Y[yo], src.Cb[co], src.Cr[co])
					do := x * 4
					dstRow[do+0] = r
					dstRow[do+1] = g
					dstRow[do+2] = bl
					dstRow[do+3] = 255
				}
			}
		default:
			for y := 0; y < dstH; y++ {
				sy := b.Min.Y + (y*srcH)/dstH
				dstRow := scaled.Pix[y*scaled.Stride : y*scaled.Stride+dstW*4]
				for x := 0; x < dstW; x++ {
					c := color.RGBAModel.Convert(img.At(sxTable[x], sy)).(color.RGBA)
					do := x * 4
					dstRow[do+0] = c.R
					dstRow[do+1] = c.G
					dstRow[do+2] = c.B
					dstRow[do+3] = 255
				}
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
