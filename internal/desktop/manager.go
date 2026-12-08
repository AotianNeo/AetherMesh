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
	"sync/atomic"
	"time"
	"unicode/utf8"

	"aethermesh/internal/protocol"
	"github.com/google/uuid"
)

const (
	defaultDesktopFPS        = 12
	defaultDesktopQuality    = 60
	defaultDesktopMaxWidth   = 1280
	idleResendInterval       = 1200 * time.Millisecond
	maxDesktopWheelDelta     = 2400
	maxDesktopInputTextBytes = 8192
)

type captureFunc func(maxWidth, quality int, showCursor bool) ([]byte, int, int, error)
type inputFunc func(ev protocol.DesktopInputEvent) error
type clipboardGetFunc func() (string, error)
type clipboardSetFunc func(text string) error
type actionFunc func(req protocol.DesktopActionRequest) (protocol.DesktopActionResponse, error)

type subscriberState struct {
	viewOnly bool
}

type binaryVideoSub struct {
	id           string
	subscriberID string
	sessionID    string
	ch           chan []byte
	needKey      atomic.Bool
	closed       atomic.Bool
}

// Manager coordinates shared screen capture, hardware video streaming, input injection, clipboard, and host actions.
type Manager struct {
	onFrame       func(subscribers []string, frame protocol.DesktopFrameEvent)
	capture       captureFunc
	startHWStream func(cfg HardwareStreamConfig, onFrame func(VideoFrame)) (HardwareVideoStream, error)
	inject        inputFunc
	clipboardGet  clipboardGetFunc
	clipboardSet  clipboardSetFunc
	runAction     actionFunc

	mu             sync.Mutex
	sessionID      string
	subscribers    map[string]subscriberState
	binarySubs     map[string]*binaryVideoSub
	subCancelGen   map[string]uint64
	closeGen       uint64
	fps            int
	quality        int
	maxWidth       int
	bitrateKbps    int
	codec          string
	showCursor     bool
	showCursorSet  bool
	width          int
	height         int
	running        bool
	stopCh         chan struct{}
	wakeCh         chan struct{}
	hwStream       HardwareVideoStream
	hwFirstFrameCh chan VideoFrame
	lastKeyframe   []byte
	seq            uint64
	lastHash       [32]byte
	lastSentAt     time.Time
}

// NewManager creates a desktop control manager using the platform capture/input backend.
func NewManager(onFrame func(subscribers []string, frame protocol.DesktopFrameEvent)) *Manager {
	m := newManagerWithBackends(
		onFrame,
		capturePlatformScreen,
		injectPlatformInput,
		getPlatformClipboard,
		setPlatformClipboard,
		runPlatformAction,
	)
	m.startHWStream = startHardwareVideoStream
	return m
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
		binarySubs:   make(map[string]*binaryVideoSub),
		subCancelGen: make(map[string]uint64),
		fps:          defaultDesktopFPS,
		quality:      defaultDesktopQuality,
		maxWidth:     defaultDesktopMaxWidth,
		codec:        "jpeg",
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

func clampWheelDelta(v int) int {
	if v < -maxDesktopWheelDelta {
		return -maxDesktopWheelDelta
	}
	if v > maxDesktopWheelDelta {
		return maxDesktopWheelDelta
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

// Start subscribes subscriberID to the shared desktop capture loop or hardware H.264 stream,
// or hot-updates stream parameters.
func (m *Manager) Start(subscriberID string, req protocol.DesktopStartRequest) (protocol.DesktopStartResponse, error) {
	if strings.TrimSpace(subscriberID) == "" {
		return protocol.DesktopStartResponse{}, errors.New("subscriber_id is required")
	}
	wantCodec := strings.ToLower(strings.TrimSpace(req.Codec))

	m.mu.Lock()
	if m.subCancelGen == nil {
		m.subCancelGen = make(map[string]uint64)
	}
	if m.binarySubs == nil {
		m.binarySubs = make(map[string]*binaryVideoSub)
	}
	startCloseGen := m.closeGen
	startSubGen := m.subCancelGen[subscriberID]
	isHot := m.running && m.sessionID != ""
	curCodec := m.codec
	if curCodec == "" {
		curCodec = "jpeg"
	}
	useH264 := m.startHWStream != nil && (wantCodec == "h264" || (wantCodec == "" && isHot && curCodec == "h264"))

	fps := defaultDesktopFPS
	if useH264 {
		fps = 60
	}
	quality := defaultDesktopQuality
	maxWidth := defaultDesktopMaxWidth
	if useH264 {
		maxWidth = 1920
	}
	bitrateKbps := 0
	showCursor := true
	if isHot {
		fps = m.fps
		quality = m.quality
		maxWidth = m.maxWidth
		bitrateKbps = m.bitrateKbps
		showCursor = m.showCursor
	}
	if req.FPS > 0 {
		maxFPS := 60
		if useH264 {
			maxFPS = 120
		}
		fps = clampInt(req.FPS, 1, maxFPS, fps)
	}
	if req.Quality > 0 {
		quality = clampInt(req.Quality, 20, 95, defaultDesktopQuality)
	}
	if req.MaxWidth > 0 {
		maxWidth = clampInt(req.MaxWidth, 640, 2560, maxWidth)
	}
	if req.BitrateKbps > 0 {
		bitrateKbps = req.BitrateKbps
	}
	if req.ShowCursor != nil {
		showCursor = *req.ShowCursor
	}

	// Fast hot-update on an already-running hardware H.264 stream.
	if useH264 && isHot && m.hwStream != nil {
		hw := m.hwStream
		prevSub, hadSub := m.subscribers[subscriberID]
		m.subscribers[subscriberID] = subscriberState{viewOnly: req.ViewOnly}
		m.fps = fps
		m.quality = quality
		m.maxWidth = maxWidth
		m.bitrateKbps = bitrateKbps
		m.showCursor = showCursor
		if req.ShowCursor != nil {
			m.showCursorSet = true
		}
		sid := m.sessionID
		w, h := m.width, m.height
		m.mu.Unlock()

		_ = hw.Update(HardwareStreamConfig{
			FPS:         fps,
			MaxWidth:    maxWidth,
			Quality:     quality,
			BitrateKbps: bitrateKbps,
			ShowCursor:  showCursor,
		})
		hw.RequestKeyframe()
		if hadSub && !prevSub.viewOnly && req.ViewOnly && m.inject != nil {
			_ = m.inject(protocol.DesktopInputEvent{Kind: "release_all"})
		}
		return protocol.DesktopStartResponse{
			SessionID:  sid,
			Width:      w,
			Height:     h,
			ViewOnly:   req.ViewOnly,
			Codec:      "h264",
			StreamAddr: protocol.DesktopStreamAddress,
		}, nil
	}
	m.mu.Unlock()

	// Try starting continuous hardware H.264 push stream (e.g. macOS SCStream + VideoToolbox).
	if useH264 {
		res, err := m.startHardwareStreamLockedPath(subscriberID, req, startCloseGen, startSubGen, fps, quality, maxWidth, bitrateKbps, showCursor)
		if err == nil {
			return res, nil
		}
		if !errors.Is(err, errHardwareStreamUnsupported) {
			return protocol.DesktopStartResponse{}, err
		}
		// Platform has no hardware H.264 encoder (e.g. Windows/Linux); fall through smoothly to binary JPEG.
		fps = clampInt(req.FPS, 1, 60, defaultDesktopFPS)
	}

	// JPEG capture path (supports both zero-JSON binary AEDV stream and legacy EventDesktopFrame fallback).
	jpegBytes, w, h, err := m.capture(maxWidth, quality, showCursor)
	if err != nil {
		return protocol.DesktopStartResponse{}, err
	}

	var oldHW HardwareVideoStream
	m.mu.Lock()
	if m.closeGen != startCloseGen || m.subCancelGen[subscriberID] != startSubGen {
		m.mu.Unlock()
		return protocol.DesktopStartResponse{}, errors.New("desktop start superseded by concurrent stop or close")
	}
	if m.hwStream != nil {
		oldHW = m.hwStream
		m.hwStream = nil
	}
	if m.sessionID == "" {
		m.sessionID = uuid.NewString()[:8]
	}
	prevSub, hadSub := m.subscribers[subscriberID]
	m.subscribers[subscriberID] = subscriberState{viewOnly: req.ViewOnly}
	m.fps = fps
	m.quality = quality
	m.maxWidth = maxWidth
	m.bitrateKbps = 0
	m.codec = "jpeg"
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
	nowUS := time.Now().UnixMicro()
	binFrame := EncodeBinaryFrame(VideoFrame{
		Codec:       protocol.DesktopCodecJPEG,
		Keyframe:    true,
		Width:       uint16(w),
		Height:      uint16(h),
		Seq:         uint32(seq),
		TimestampUS: nowUS,
		Payload:     jpegBytes,
	})
	m.lastKeyframe = binFrame
	m.pushBinaryFrameLocked(binFrame, true)
	hasBinary := m.hasBinarySubLocked(subscriberID)

	needStart := !m.running || m.stopCh == nil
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

	if oldHW != nil {
		oldHW.Close()
	}

	if hadSub && !prevSub.viewOnly && req.ViewOnly && m.inject != nil {
		_ = m.inject(protocol.DesktopInputEvent{Kind: "release_all"})
	}

	if !hasBinary && m.onFrame != nil && len(jpegBytes) > 0 {
		m.onFrame([]string{subscriberID}, protocol.DesktopFrameEvent{
			SessionID:  sid,
			Seq:        seq,
			Width:      w,
			Height:     h,
			Format:     "jpeg",
			KeyFrame:   true,
			DataBase64: base64.StdEncoding.EncodeToString(jpegBytes),
			Timestamp:  nowUS / 1000,
		})
	}

	return protocol.DesktopStartResponse{
		SessionID:  sid,
		Width:      w,
		Height:     h,
		ViewOnly:   req.ViewOnly,
		Codec:      "jpeg",
		StreamAddr: protocol.DesktopStreamAddress,
	}, nil
}

func (m *Manager) startHardwareStreamLockedPath(
	subscriberID string,
	req protocol.DesktopStartRequest,
	startCloseGen, startSubGen uint64,
	fps, quality, maxWidth, bitrateKbps int,
	showCursor bool,
) (protocol.DesktopStartResponse, error) {
	firstCh := make(chan VideoFrame, 1)
	var firstOnce sync.Once
	var streamRef atomic.Pointer[HardwareVideoStream]

	onHWFrame := func(f VideoFrame) {
		if f.Keyframe && f.Width > 0 && f.Height > 0 && len(f.Payload) > 0 {
			firstOnce.Do(func() {
				firstCh <- f
			})
		}
		m.handleHWFrame(streamRef.Load(), f)
	}

	hw, err := m.startHWStream(HardwareStreamConfig{
		FPS:         fps,
		MaxWidth:    maxWidth,
		Quality:     quality,
		BitrateKbps: bitrateKbps,
		ShowCursor:  showCursor,
	}, onHWFrame)
	if err != nil {
		return protocol.DesktopStartResponse{}, err
	}
	streamRef.Store(&hw)
	hw.RequestKeyframe()

	var first VideoFrame
	select {
	case first = <-firstCh:
	case <-time.After(3500 * time.Millisecond):
		hw.Close()
		return protocol.DesktopStartResponse{}, errors.New("hardware H.264 stream timed out waiting for initial keyframe")
	}

	var oldStopCh chan struct{}
	var oldHW HardwareVideoStream
	m.mu.Lock()
	if m.closeGen != startCloseGen || m.subCancelGen[subscriberID] != startSubGen {
		m.mu.Unlock()
		hw.Close()
		return protocol.DesktopStartResponse{}, errors.New("desktop start superseded by concurrent stop or close")
	}
	if m.stopCh != nil {
		oldStopCh = m.stopCh
		m.stopCh = nil
		m.wakeCh = nil
	}
	if m.hwStream != nil {
		oldHW = m.hwStream
	}
	if m.sessionID == "" {
		m.sessionID = uuid.NewString()[:8]
	}
	prevSub, hadSub := m.subscribers[subscriberID]
	m.subscribers[subscriberID] = subscriberState{viewOnly: req.ViewOnly}
	m.running = true
	m.hwStream = hw
	m.codec = "h264"
	m.fps = fps
	m.quality = quality
	m.maxWidth = maxWidth
	m.bitrateKbps = bitrateKbps
	m.showCursor = showCursor
	if req.ShowCursor != nil {
		m.showCursorSet = true
	}
	m.width = int(first.Width)
	m.height = int(first.Height)
	m.seq++
	first.Seq = uint32(m.seq)
	binFirst := EncodeBinaryFrame(first)
	m.lastKeyframe = binFirst
	m.pushBinaryFrameLocked(binFirst, true)
	sid := m.sessionID
	m.mu.Unlock()

	if oldStopCh != nil {
		close(oldStopCh)
	}
	if oldHW != nil {
		oldHW.Close()
	}
	if hadSub && !prevSub.viewOnly && req.ViewOnly && m.inject != nil {
		_ = m.inject(protocol.DesktopInputEvent{Kind: "release_all"})
	}
	return protocol.DesktopStartResponse{
		SessionID:  sid,
		Width:      int(first.Width),
		Height:     int(first.Height),
		ViewOnly:   req.ViewOnly,
		Codec:      "h264",
		StreamAddr: protocol.DesktopStreamAddress,
	}, nil
}

func (m *Manager) handleHWFrame(owner *HardwareVideoStream, f VideoFrame) {
	if len(f.Payload) == 0 {
		return
	}
	m.mu.Lock()
	if !m.running || m.hwStream == nil || (owner != nil && m.hwStream != *owner) {
		m.mu.Unlock()
		return
	}
	m.seq++
	f.Seq = uint32(m.seq)
	if f.Width > 0 && f.Height > 0 {
		m.width = int(f.Width)
		m.height = int(f.Height)
	}
	raw := EncodeBinaryFrame(f)
	if f.Keyframe {
		m.lastKeyframe = raw
	}
	needReqKey := m.pushBinaryFrameLocked(raw, f.Keyframe)
	hw := m.hwStream
	m.mu.Unlock()

	if needReqKey && hw != nil {
		hw.RequestKeyframe()
	}
}

func (m *Manager) hasBinarySubLocked(subscriberID string) bool {
	for _, sub := range m.binarySubs {
		if sub.subscriberID == subscriberID && !sub.closed.Load() {
			return true
		}
	}
	return false
}

// pushBinaryFrameLocked delivers raw AEDV frames to all attached binary subscribers with
// keyframe-preserving congestion drop (never allows latency to queue up).
func (m *Manager) pushBinaryFrameLocked(raw []byte, isKey bool) (needKeyframe bool) {
	for _, sub := range m.binarySubs {
		if sub.closed.Load() {
			continue
		}
		if sub.needKey.Load() && !isKey {
			continue
		}
		select {
		case sub.ch <- raw:
			if isKey {
				sub.needKey.Store(false)
			}
		default:
			// Queue congested: flush stale frames so latency stays sub-frame.
			for {
				select {
				case <-sub.ch:
				default:
					goto drained
				}
			}
		drained:
			if isKey {
				select {
				case sub.ch <- raw:
					sub.needKey.Store(false)
				default:
				}
			} else {
				// Dropped a delta frame -> wait for next IDR keyframe to avoid H.264 decode artifacts.
				sub.needKey.Store(true)
				needKeyframe = true
			}
		}
	}
	return needKeyframe
}

// SubscribeBinary attaches a zero-JSON binary video stream reader for subscriberID + sessionID.
func (m *Manager) SubscribeBinary(subscriberID, sessionID string) (<-chan []byte, func(), error) {
	subscriberID = strings.TrimSpace(subscriberID)
	sessionID = strings.TrimSpace(sessionID)
	if subscriberID == "" || sessionID == "" {
		return nil, nil, errors.New("subscriber_id and session_id are required")
	}
	m.mu.Lock()
	if !m.running || m.sessionID == "" || m.sessionID != sessionID {
		m.mu.Unlock()
		return nil, nil, errors.New("desktop session not active or session_id mismatch")
	}
	if _, ok := m.subscribers[subscriberID]; !ok {
		m.mu.Unlock()
		return nil, nil, errors.New("subscriber is not attached to desktop session")
	}
	if m.binarySubs == nil {
		m.binarySubs = make(map[string]*binaryVideoSub)
	}
	sub := &binaryVideoSub{
		id:           uuid.NewString()[:8],
		subscriberID: subscriberID,
		sessionID:    sessionID,
		ch:           make(chan []byte, 8),
	}
	if len(m.lastKeyframe) > 0 {
		sub.ch <- m.lastKeyframe
	} else if m.codec == "h264" {
		sub.needKey.Store(true)
	}
	m.binarySubs[sub.id] = sub
	hw := m.hwStream
	wake := m.wakeCh
	m.mu.Unlock()

	if hw != nil {
		hw.RequestKeyframe()
	} else if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}

	var detachOnce sync.Once
	detach := func() {
		detachOnce.Do(func() {
			m.mu.Lock()
			if cur, ok := m.binarySubs[sub.id]; ok {
				delete(m.binarySubs, sub.id)
				if cur.closed.CompareAndSwap(false, true) {
					close(cur.ch)
				}
			}
			m.mu.Unlock()
		})
	}
	return sub.ch, detach, nil
}

// RequestKeyframe asks the active hardware encoder for an immediate IDR keyframe (or wakes JPEG loop).
func (m *Manager) RequestKeyframe() {
	m.mu.Lock()
	hw := m.hwStream
	wake := m.wakeCh
	m.mu.Unlock()
	if hw != nil {
		hw.RequestKeyframe()
		return
	}
	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

// Stop unsubscribes subscriberID and halts capture when no subscribers remain.
func (m *Manager) Stop(subscriberID string) {
	var oldHW HardwareVideoStream
	m.mu.Lock()
	if m.subCancelGen == nil {
		m.subCancelGen = make(map[string]uint64)
	}
	m.subCancelGen[subscriberID]++
	sub, hadSub := m.subscribers[subscriberID]
	delete(m.subscribers, subscriberID)
	for id, bsub := range m.binarySubs {
		if bsub.subscriberID == subscriberID {
			delete(m.binarySubs, id)
			if bsub.closed.CompareAndSwap(false, true) {
				close(bsub.ch)
			}
		}
	}
	stopping := false
	if len(m.subscribers) == 0 && m.running {
		m.running = false
		stopping = true
		if m.stopCh != nil {
			close(m.stopCh)
			m.stopCh = nil
		}
		if m.hwStream != nil {
			oldHW = m.hwStream
			m.hwStream = nil
		}
		m.wakeCh = nil
		m.sessionID = ""
		m.codec = "jpeg"
		m.lastKeyframe = nil
		m.lastHash = [32]byte{}
		m.lastSentAt = time.Time{}
		m.showCursor = true
		m.showCursorSet = false
	}
	m.mu.Unlock()

	if oldHW != nil {
		oldHW.Close()
	}
	if (stopping || (hadSub && !sub.viewOnly)) && m.inject != nil {
		_ = m.inject(protocol.DesktopInputEvent{Kind: "release_all"})
	}
}

// Close stops all active desktop capture loops and releases any held input state.
func (m *Manager) Close() {
	var oldHW HardwareVideoStream
	m.mu.Lock()
	m.closeGen++
	wasRunning := m.running
	m.subscribers = make(map[string]subscriberState)
	for id, bsub := range m.binarySubs {
		delete(m.binarySubs, id)
		if bsub.closed.CompareAndSwap(false, true) {
			close(bsub.ch)
		}
	}
	if m.running {
		m.running = false
		if m.stopCh != nil {
			close(m.stopCh)
			m.stopCh = nil
		}
		if m.hwStream != nil {
			oldHW = m.hwStream
			m.hwStream = nil
		}
		m.wakeCh = nil
		m.sessionID = ""
		m.codec = "jpeg"
		m.lastKeyframe = nil
		m.lastHash = [32]byte{}
		m.lastSentAt = time.Time{}
	}
	m.mu.Unlock()

	if oldHW != nil {
		oldHW.Close()
	}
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

func sanitizeInputEvent(ev *protocol.DesktopInputEvent) error {
	ev.Kind = strings.TrimSpace(ev.Kind)
	if !isValidInputKind(ev.Kind) {
		return fmt.Errorf("unsupported desktop input kind: %q", ev.Kind)
	}
	if strings.ContainsRune(ev.Text, 0) || strings.ContainsRune(ev.Key, 0) || strings.ContainsRune(ev.Combo, 0) {
		return errors.New("desktop input contains invalid NUL byte")
	}
	if len(ev.Text) > maxDesktopInputTextBytes {
		ev.Text = truncateUTF8Bytes(ev.Text, maxDesktopInputTextBytes)
	}
	ev.X = clampCoord(ev.X)
	ev.Y = clampCoord(ev.Y)
	ev.DX = clampDelta(ev.DX)
	ev.DY = clampDelta(ev.DY)
	ev.DeltaX = clampWheelDelta(ev.DeltaX)
	ev.DeltaY = clampWheelDelta(ev.DeltaY)
	return nil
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
	if err := sanitizeInputEvent(&ev); err != nil {
		return err
	}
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
	if err := sanitizeInputEvent(&ev); err != nil {
		return err
	}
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

		interval := time.Second / time.Duration(clampInt(fps, 1, 60, defaultDesktopFPS))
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
		binFrame := EncodeBinaryFrame(VideoFrame{
			Codec:       protocol.DesktopCodecJPEG,
			Keyframe:    true,
			Width:       uint16(w),
			Height:      uint16(h),
			Seq:         uint32(seq),
			TimestampUS: now.UnixMicro(),
			Payload:     jpegBytes,
		})
		m.lastKeyframe = binFrame
		m.pushBinaryFrameLocked(binFrame, true)
		legacySubs := make([]string, 0, len(m.subscribers))
		for s := range m.subscribers {
			if !m.hasBinarySubLocked(s) {
				legacySubs = append(legacySubs, s)
			}
		}
		m.mu.Unlock()

		if m.onFrame != nil && len(legacySubs) > 0 {
			m.onFrame(legacySubs, protocol.DesktopFrameEvent{
				SessionID:  sid,
				Seq:        seq,
				Width:      w,
				Height:     h,
				Format:     "jpeg",
				KeyFrame:   true,
				DataBase64: base64.StdEncoding.EncodeToString(jpegBytes),
				Timestamp:  now.UnixMilli(),
			})
		}
	}
}

func downscaleAndEncodeJPEG(img image.Image, maxWidth, quality int) ([]byte, int, int, error) {
	if img == nil {
		return nil, 0, 0, errors.New("nil image")
	}
	b := img.Bounds()
	srcW, srcH := b.Dx(), b.Dy()
	if srcW <= 0 || srcH <= 0 {
		return nil, 0, 0, fmt.Errorf("invalid image dimensions %dx%d", srcW, srcH)
	}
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
