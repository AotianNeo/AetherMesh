//go:build darwin && !router && !ios

package desktop

import (
	"bytes"
	"fmt"
	"image/jpeg"
	"os"
	"path/filepath"
	"strings"
)

func captureScreencaptureCLI(maxWidth, quality int, showCursor bool) ([]byte, int, int, error) {
	var (
		dir string
		err error
	)
	if uid, ok := consoleUserUID(); ok {
		// LaunchDaemon runs as root with a root-only TMPDIR; create a console-user-accessible dir in /tmp.
		dir, err = os.MkdirTemp("/tmp", "am-cap-*")
		if err != nil {
			return nil, 0, 0, err
		}
		_ = os.Chown(dir, uid, -1)
	} else {
		dir, err = os.MkdirTemp("", "am-cap-*")
		if err != nil {
			return nil, 0, 0, err
		}
	}
	defer func() { _ = os.RemoveAll(dir) }()

	tmpPath := filepath.Join(dir, "frame.jpg")
	args := []string{"-x", "-m", "-r", "-t", "jpg"}
	if showCursor {
		args = append(args, "-C")
	}
	args = append(args, tmpPath)

	cmd := consoleCmd("screencapture", args...)
	if out, runErr := cmd.CombinedOutput(); runErr != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(strings.ToLower(msg), "could not create image from display") {
			return nil, 0, 0, fmt.Errorf("macOS 无法采集屏幕画面（请确认在「系统设置 → 隐私与安全性 → 录屏与系统录音」已授权 AetherMesh 且显示器未处于锁定/无头状态）：%s", msg)
		}
		if msg != "" {
			return nil, 0, 0, fmt.Errorf("screencapture failed: %w: %s", runErr, msg)
		}
		return nil, 0, 0, fmt.Errorf("screencapture failed: %w", runErr)
	}
	raw, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, 0, 0, err
	}
	img, err := jpeg.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, 0, 0, err
	}
	return downscaleAndEncodeJPEG(img, maxWidth, quality)
}
