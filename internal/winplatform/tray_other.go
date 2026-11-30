//go:build !windows

package winplatform

import "errors"

func RunTray(_, _ string) error {
	return errors.New("system tray mode is designed for Windows (run aethermesh.exe --tray on Windows)")
}
