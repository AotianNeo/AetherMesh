//go:build darwin && !router && !ios

package desktop

import (
	"fmt"
	"strings"
)

func getPlatformClipboard() (string, error) {
	cmd := consoleCmd("pbpaste")
	cmd.Env = darwinUTF8Env()
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("pbpaste failed: %w", err)
	}
	return string(out), nil
}

func setPlatformClipboard(text string) error {
	cmd := consoleCmd("pbcopy")
	cmd.Env = darwinUTF8Env()
	cmd.Stdin = strings.NewReader(text)
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("pbcopy failed: %w: %s", err, msg)
		}
		return fmt.Errorf("pbcopy failed: %w", err)
	}
	return nil
}
