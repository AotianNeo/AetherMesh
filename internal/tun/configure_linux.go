//go:build linux

package tun

import (
	"fmt"
	"os/exec"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// wireguard-go/tun on Linux sets IFF_VNET_HDR unconditionally and requires offset >= virtioNetHdrLen (10).
const tunOffset = 16

func createPlatformTUN(mtu int) (wgtun.Device, string, error) {
	dev, err := wgtun.CreateTUN("aether0", mtu)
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
	_ = exec.Command("ip", "addr", "flush", "dev", ifaceName).Run()
	if out, err := exec.Command("ip", "addr", "add", localIP+"/16", "dev", ifaceName).CombinedOutput(); err != nil {
		return fmt.Errorf("ip addr add: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("ip", "link", "set", "dev", ifaceName, "mtu", fmt.Sprintf("%d", mtu), "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ip link up: %v (%s)", err, string(out))
	}
	return nil
}
