//go:build darwin && cgo && !router && !ios

package desktop

/*
#cgo darwin,!ios CFLAGS: -fobjc-arc
#cgo darwin,!ios LDFLAGS: -framework ScreenCaptureKit -framework VideoToolbox -framework CoreMedia -framework CoreVideo -framework CoreGraphics -framework CoreFoundation -framework Foundation -framework IOKit
#include <stdint.h>
#include <stddef.h>

extern void *amDarwinStartVTStream(uint64_t handle, int fps, int maxWidth, int bitrateKbps, int showCursor, char *errBuf, size_t errBufLen);
extern int amDarwinUpdateVTStream(void *ptr, int fps, int maxWidth, int bitrateKbps, int showCursor, char *errBuf, size_t errBufLen);
extern void amDarwinRequestVTKeyframe(void *ptr);
extern void amDarwinStopVTStream(void *ptr);
*/
import "C"

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"aethermesh/internal/protocol"
)

type darwinVTStream struct {
	handle  uint64
	ptr     unsafe.Pointer
	onFrame func(VideoFrame)
	seq     atomic.Uint32
	closed  atomic.Bool
	mu      sync.Mutex
}

var (
	darwinVTRegistryMu sync.RWMutex
	darwinVTRegistry   = make(map[uint64]*darwinVTStream)
	darwinVTHandleSeq  atomic.Uint64
)

//export goOnDarwinVTFrame
func goOnDarwinVTFrame(handle C.uint64_t, data unsafe.Pointer, dataLen C.int, width C.int, height C.int, isKey C.int, ptsUS C.int64_t) {
	if data == nil || dataLen <= 0 {
		return
	}
	darwinVTRegistryMu.RLock()
	st := darwinVTRegistry[uint64(handle)]
	darwinVTRegistryMu.RUnlock()
	if st == nil || st.closed.Load() || st.onFrame == nil {
		return
	}
	payload := C.GoBytes(data, dataLen)
	st.onFrame(VideoFrame{
		Codec:       protocol.DesktopCodecH264,
		Keyframe:    isKey != 0,
		Width:       uint16(width),
		Height:      uint16(height),
		Seq:         st.seq.Add(1),
		TimestampUS: int64(ptsUS),
		Payload:     payload,
	})
}

func startHardwareVideoStream(cfg HardwareStreamConfig, onFrame func(VideoFrame)) (HardwareVideoStream, error) {
	darwinWakeDisplayThrottled()
	if os.Geteuid() == 0 {
		return nil, errHardwareStreamUnsupported
	}
	if err := ensureDarwinScreenCapturePermission(); err != nil {
		return nil, err
	}

	fps := clampInt(cfg.FPS, 1, 120, 60)
	maxWidth := clampInt(cfg.MaxWidth, 640, 2560, 1920)
	bitrate := computeTargetBitrateKbps(maxWidth, fps, cfg.Quality, cfg.BitrateKbps)
	cursorFlag := C.int(0)
	if cfg.ShowCursor {
		cursorFlag = 1
	}

	handle := darwinVTHandleSeq.Add(1)
	st := &darwinVTStream{
		handle:  handle,
		onFrame: onFrame,
	}
	darwinVTRegistryMu.Lock()
	darwinVTRegistry[handle] = st
	darwinVTRegistryMu.Unlock()

	var errBuf [512]C.char
	ptr := C.amDarwinStartVTStream(
		C.uint64_t(handle),
		C.int(fps),
		C.int(maxWidth),
		C.int(bitrate),
		cursorFlag,
		&errBuf[0],
		C.size_t(len(errBuf)),
	)
	if ptr == nil {
		darwinVTRegistryMu.Lock()
		delete(darwinVTRegistry, handle)
		darwinVTRegistryMu.Unlock()
		msg := strings.TrimSpace(C.GoString(&errBuf[0]))
		if msg == "" {
			msg = "failed to start SCStream+VideoToolbox H.264 stream"
		}
		return nil, fmt.Errorf("%s", msg)
	}
	st.ptr = ptr
	return st, nil
}

func (s *darwinVTStream) Update(cfg HardwareStreamConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() || s.ptr == nil {
		return fmt.Errorf("stream closed")
	}
	fps := clampInt(cfg.FPS, 1, 120, 60)
	maxWidth := clampInt(cfg.MaxWidth, 640, 2560, 1920)
	bitrate := computeTargetBitrateKbps(maxWidth, fps, cfg.Quality, cfg.BitrateKbps)
	cursorFlag := C.int(0)
	if cfg.ShowCursor {
		cursorFlag = 1
	}
	var errBuf [512]C.char
	rc := C.amDarwinUpdateVTStream(
		s.ptr,
		C.int(fps),
		C.int(maxWidth),
		C.int(bitrate),
		cursorFlag,
		&errBuf[0],
		C.size_t(len(errBuf)),
	)
	if rc != 0 {
		return fmt.Errorf("%s", strings.TrimSpace(C.GoString(&errBuf[0])))
	}
	return nil
}

func (s *darwinVTStream) RequestKeyframe() {
	s.mu.Lock()
	ptr := s.ptr
	closed := s.closed.Load()
	s.mu.Unlock()
	if closed || ptr == nil {
		return
	}
	C.amDarwinRequestVTKeyframe(ptr)
}

func (s *darwinVTStream) Close() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	s.mu.Lock()
	ptr := s.ptr
	s.ptr = nil
	s.mu.Unlock()

	if ptr != nil {
		C.amDarwinStopVTStream(ptr)
	}
	darwinVTRegistryMu.Lock()
	delete(darwinVTRegistry, s.handle)
	darwinVTRegistryMu.Unlock()
}
