//go:build windows

package main

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

const winDaemonTaskName = "AetherMeshDaemon"

type ServiceStatus struct {
	Supported bool   `json:"supported"`
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Label     string `json:"label,omitempty"`
}

func getServiceStatus() ServiceStatus {
	st := ServiceStatus{
		Supported: true,
		Label:     winDaemonTaskName,
	}
	out, err := exec.Command("schtasks", "/Query", "/TN", winDaemonTaskName, "/FO", "CSV", "/NH").Output()
	if err != nil {
		return st
	}
	st.Installed = true
	st.Running = strings.Contains(strings.ToLower(string(out)), "running")
	return st
}

func InstallLaunchDaemon(execPath, uiListen, cfgPath string) error {
	if execPath == "" || !filepath.IsAbs(execPath) {
		return fmt.Errorf("invalid executable path: %q", execPath)
	}
	if err := validateLoopbackUIAddr(uiListen); err != nil {
		return err
	}
	if cfgPath == "" || !filepath.IsAbs(cfgPath) {
		return fmt.Errorf("invalid config path: %q", cfgPath)
	}

	taskCmd := fmt.Sprintf(`\"%s\" --headless --ui-listen %s --config \"%s\"`, execPath, uiListen, cfgPath)
	psScript := fmt.Sprintf(
		`$p = Start-Process -FilePath schtasks.exe -ArgumentList '/Create','/F','/RU','SYSTEM','/RL','HIGHEST','/SC','ONSTART','/TN','%s','/TR','%s' -Verb RunAs -Wait -PassThru; if ($p.ExitCode -ne 0) { exit $p.ExitCode }; $r = Start-Process -FilePath schtasks.exe -ArgumentList '/Run','/TN','%s' -Verb RunAs -Wait -PassThru; exit $r.ExitCode`,
		winDaemonTaskName,
		strings.ReplaceAll(taskCmd, `'`, `''`),
		winDaemonTaskName,
	)
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", psScript).CombinedOutput()
	if err != nil {
		return fmt.Errorf("install windows service task: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func UninstallLaunchDaemon() error {
	psScript := fmt.Sprintf(
		`Start-Process -FilePath schtasks.exe -ArgumentList '/End','/TN','%s' -Verb RunAs -Wait | Out-Null; $p = Start-Process -FilePath schtasks.exe -ArgumentList '/Delete','/F','/TN','%s' -Verb RunAs -Wait -PassThru; exit $p.ExitCode`,
		winDaemonTaskName,
		winDaemonTaskName,
	)
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", psScript).CombinedOutput()
	if err != nil {
		return fmt.Errorf("uninstall windows service task: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
