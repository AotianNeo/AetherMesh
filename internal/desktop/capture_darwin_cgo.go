//go:build darwin && cgo && !router && !ios

package desktop

/*
#cgo darwin,!ios CFLAGS: -fobjc-arc
#cgo darwin,!ios LDFLAGS: -framework ScreenCaptureKit -framework CoreGraphics -framework CoreFoundation -framework ImageIO -framework Foundation -framework ApplicationServices -framework IOKit
#include <stdlib.h>

extern int amDarwinPreflightScreenCapture(void);
extern int amDarwinRequestScreenCapture(void);
extern int amDarwinPreflightAccessibility(void);
extern int amDarwinRequestAccessibility(void);
extern void amDarwinWakeDisplay(void);
extern void amDarwinInvalidateSCKCache(void);
extern int amDarwinCaptureSCKJPEG(int maxWidth, int quality, int showCursor, unsigned char **outBuf, size_t *outLen, int *outW, int *outH, char *errBuf, size_t errBufLen);
*/
import "C"

import (
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"
)

var lastDarwinWakeNS atomic.Int64

func darwinPreflightScreenCapture() bool {
	return C.amDarwinPreflightScreenCapture() != 0
}

func darwinRequestScreenCapture() bool {
	return C.amDarwinRequestScreenCapture() != 0
}

func darwinPreflightAccessibility() bool {
	return C.amDarwinPreflightAccessibility() != 0
}

func darwinRequestAccessibility() bool {
	return C.amDarwinRequestAccessibility() != 0
}

func darwinWakeDisplayThrottled() {
	now := time.Now().UnixNano()
	prev := lastDarwinWakeNS.Load()
	if now-prev < int64(30*time.Second) {
		return
	}
	if lastDarwinWakeNS.CompareAndSwap(prev, now) {
		C.amDarwinWakeDisplay()
	}
}

func darwinCaptureSCKJPEG(maxWidth, quality int, showCursor bool) ([]byte, int, int, int, error) {
	var outBuf *C.uchar
	var outLen C.size_t
	var outW, outH C.int
	var errBuf [512]C.char

	cursorFlag := C.int(0)
	if showCursor {
		cursorFlag = 1
	}
	rc := int(C.amDarwinCaptureSCKJPEG(
		C.int(maxWidth),
		C.int(quality),
		cursorFlag,
		&outBuf,
		&outLen,
		&outW,
		&outH,
		&errBuf[0],
		C.size_t(len(errBuf)),
	))
	if outBuf != nil {
		defer C.free(unsafe.Pointer(outBuf))
	}
	if rc != 0 {
		msg := strings.TrimSpace(C.GoString(&errBuf[0]))
		if msg == "" {
			msg = fmt.Sprintf("ScreenCaptureKit failed (rc=%d)", rc)
		}
		return nil, 0, 0, rc, fmt.Errorf("%s", msg)
	}
	data := C.GoBytes(unsafe.Pointer(outBuf), C.int(outLen))
	return data, int(outW), int(outH), 0, nil
}

func capturePlatformScreen(maxWidth, quality int, showCursor bool) ([]byte, int, int, error) {
	darwinWakeDisplayThrottled()

	// Root LaunchDaemon executes in Session 0 and delegates capture into the active console user session.
	if os.Geteuid() == 0 {
		return captureScreencaptureCLI(maxWidth, quality, showCursor)
	}

	// Verify official macOS Screen Recording TCC access before attempting capture,
	// triggering the system authorization registration/prompt once if missing.
	if err := ensureDarwinScreenCapturePermission(); err != nil {
		return nil, 0, 0, err
	}

	// Primary fast path: native in-process ScreenCaptureKit + Apple ImageIO hardware JPEG (zero disk I/O).
	data, w, h, rc, sckErr := darwinCaptureSCKJPEG(maxWidth, quality, showCursor)
	if sckErr == nil && len(data) > 0 && w > 0 && h > 0 {
		return data, w, h, nil
	}

	// Fallback path (macOS < 14.0 or transient SCK error): /usr/sbin/screencapture CLI.
	cliData, cliW, cliH, cliErr := captureScreencaptureCLI(maxWidth, quality, showCursor)
	if cliErr == nil {
		return cliData, cliW, cliH, nil
	}
	if rc == -2 {
		return nil, 0, 0, cliErr
	}
	return nil, 0, 0, fmt.Errorf("macOS 抓屏失败 (SCK: %v; CLI: %v)", sckErr, cliErr)
}
