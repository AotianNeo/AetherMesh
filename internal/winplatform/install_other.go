//go:build !windows

package winplatform

import (
	"errors"

	"aethermesh/internal/config"
)

type InstallOptions struct {
	SignalURL  string
	PairCode   string
	ConfigPath string
}

func HandleDoubleClick() error {
	return errors.New("GUI installer dialog is only supported on Windows")
}

func RunInstallGUI(_ InstallOptions) error {
	return errors.New("GUI installer is only supported on Windows")
}

func RunUninstallGUI(_ bool) error {
	return errors.New("GUI uninstaller is only supported on Windows")
}

func Install(_ InstallOptions) (config.HostConfig, error) {
	return config.HostConfig{}, errors.New("install is only supported on Windows")
}

func Uninstall(_ bool) error {
	return errors.New("uninstall is only supported on Windows")
}
