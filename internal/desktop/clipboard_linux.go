//go:build linux && !router && !android

package desktop

import (
	"errors"
	"os"
	"os/exec"
	"strings"
)

func getPlatformClipboard() (string, error) {
	var tools [][]string
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		tools = append(tools, []string{"wl-paste", "--no-newline"})
	}
	tools = append(tools,
		[]string{"xclip", "-o", "-selection", "clipboard"},
		[]string{"xsel", "-ob"},
	)
	for _, t := range tools {
		if _, err := exec.LookPath(t[0]); err == nil {
			out, err := exec.Command(t[0], t[1:]...).Output()
			if err == nil {
				return string(out), nil
			}
		}
	}
	return "", errors.New("no Linux clipboard reader available (wl-paste/xclip/xsel)")
}

func setPlatformClipboard(text string) error {
	var tools [][]string
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		tools = append(tools, []string{"wl-copy"})
	}
	tools = append(tools,
		[]string{"xclip", "-i", "-selection", "clipboard"},
		[]string{"xsel", "-ib"},
	)
	for _, t := range tools {
		if _, err := exec.LookPath(t[0]); err == nil {
			cmd := exec.Command(t[0], t[1:]...)
			cmd.Stdin = strings.NewReader(text)
			if err := cmd.Run(); err == nil {
				return nil
			}
		}
	}
	return errors.New("no Linux clipboard writer available (wl-copy/xclip/xsel)")
}
