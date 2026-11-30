//go:build windows

package tun

import (
	"fmt"
	"os/exec"
	"syscall"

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

func runHiddenNetsh(args ...string) ([]byte, error) {
	cmd := exec.Command("netsh", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.CombinedOutput()
}

func configureInterface(ifaceName, localIP string, mtu int) error {
	// Assign 10.24.x.y/16 with NO default gateway so existing default routes are never disturbed.
	if out, err := runHiddenNetsh("interface", "ip", "set", "address", "name="+ifaceName, "static", localIP, "255.255.0.0"); err != nil {
		return fmt.Errorf("netsh set address: %v (%s)", err, string(out))
	}
	_, _ = runHiddenNetsh("interface", "ipv4", "set", "subinterface", ifaceName, fmt.Sprintf("mtu=%d", mtu), "store=active")
	return nil
}
