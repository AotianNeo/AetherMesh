//go:build linux && !router && !cloudflare

package desktop

import (
	"bytes"
	"errors"
	"image/png"
	"os"
	"os/exec"
)

func capturePlatformScreen(maxWidth, quality int) ([]byte, int, int, error) {
	f, err := os.CreateTemp("", "am-cap-*.png")
	if err != nil {
		return nil, 0, 0, err
	}
	tmpPath := f.Name()
	_ = f.Close()
	defer func() { _ = os.Remove(tmpPath) }()

	captured := false
	for _, cmdArgs := range [][]string{
		{"grim", tmpPath},
		{"scrot", "-o", tmpPath},
		{"import", "-window", "root", tmpPath},
	} {
		if _, lookErr := exec.LookPath(cmdArgs[0]); lookErr == nil {
			if exec.Command(cmdArgs[0], cmdArgs[1:]...).Run() == nil {
				captured = true
				break
			}
		}
	}
	if !captured {
		return nil, 0, 0, errors.New("no Linux screen capture tool available (grim/scrot/import)")
	}
	raw, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, 0, 0, err
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, 0, 0, err
	}
	return downscaleAndEncodeJPEG(img, maxWidth, quality)
}
