//go:build windows

package tun

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

const tunOffset = 0

func createPlatformTUN(mtu int) (wgtun.Device, string, error) {
	dev, err := wgtun.CreateTUN("AetherMesh", mtu)
	if err != nil {
		return nil, "", err
	}
	name, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, "", err
	}
	return dev, name, nil
}

func netshExecutablePath() string {
	if root := strings.TrimSpace(os.Getenv("SystemRoot")); root != "" {
		cand := filepath.Join(root, "System32", "netsh.exe")
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return `C:\Windows\System32\netsh.exe`
}

func runHiddenNetsh(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, netshExecutablePath(), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	return cmd.CombinedOutput()
}

func configureInterface(ifaceName, localIP string, mtu int) error {
	if err := validateInterfaceParams(ifaceName, localIP, mtu); err != nil {
		return err
	}
	// Assign 10.24.x.y/16 with NO default gateway so existing default routes are never disturbed.
	if out, err := runHiddenNetsh("interface", "ip", "set", "address", "name="+ifaceName, "static", localIP, "255.255.0.0"); err != nil {
		return fmt.Errorf("netsh set address: %v (%s)", err, string(out))
	}
	_, _ = runHiddenNetsh("interface", "ipv4", "set", "subinterface", ifaceName, fmt.Sprintf("mtu=%d", mtu), "store=active")
	return nil
}
