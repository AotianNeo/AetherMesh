//go:build !darwin && !windows

package main

import "fmt"

// ServiceStatus describes background service support on non-macOS platforms.
type ServiceStatus struct {
	Supported bool   `json:"supported"`
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Label     string `json:"label,omitempty"`
}

func getServiceStatus() ServiceStatus {
	return ServiceStatus{Supported: false}
}

func InstallLaunchDaemon(execPath, uiListen, cfgPath string) error {
	return fmt.Errorf("LaunchDaemon is only supported on macOS")
}

func UninstallLaunchDaemon() error {
	return fmt.Errorf("LaunchDaemon is only supported on macOS")
}
