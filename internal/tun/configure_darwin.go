//go:build darwin

package tun

import (
	"fmt"
	"os/exec"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// macOS utun prepends a 4-byte address-family header.
const tunOffset = 4

func createPlatformTUN(mtu int) (wgtun.Device, string, error) {
	dev, err := wgtun.CreateTUN("utun", mtu)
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

func configureInterface(ifaceName, localIP string, mtu int) error {
	if err := validateInterfaceParams(ifaceName, localIP, mtu); err != nil {
		return err
	}
	if out, err := exec.Command("ifconfig", ifaceName, "inet", localIP, localIP, "netmask", "255.255.0.0", "mtu", fmt.Sprintf("%d", mtu), "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ifconfig %s: %v (%s)", ifaceName, err, string(out))
	}
	// Add ONLY 10.24.0.0/16 route so default route and 198.18.0.0/15 remain untouched.
	_ = exec.Command("route", "-n", "delete", "-net", "10.24.0.0/16").Run()
	if out, err := exec.Command("route", "-n", "add", "-net", "10.24.0.0/16", "-interface", ifaceName).CombinedOutput(); err != nil {
		return fmt.Errorf("route add 10.24.0.0/16: %v (%s)", err, string(out))
	}
	return nil
}
