//go:build darwin && !router && !cloudflare

package desktop

import (
	"bytes"
	"image/jpeg"
	"os"
	"os/exec"
)

func capturePlatformScreen(maxWidth, quality int) ([]byte, int, int, error) {
	f, err := os.CreateTemp("", "am-cap-*.jpg")
	if err != nil {
		return nil, 0, 0, err
	}
	tmpPath := f.Name()
	_ = f.Close()
	defer func() { _ = os.Remove(tmpPath) }()

	if err := exec.Command("screencapture", "-x", "-t", "jpg", "-C", tmpPath).Run(); err != nil {
		return nil, 0, 0, err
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
