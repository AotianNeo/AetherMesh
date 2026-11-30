//go:build windows

package main

import (
	"fmt"
	"os"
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

func windowsInstalledDaemonPath() string {
	pf := os.Getenv("ProgramFiles")
	if strings.TrimSpace(pf) == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "AetherMesh", "aethermesh-daemon.exe")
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

func InstallLaunchDaemon(sourceExecPath, uiListen, cfgPath string) error {
	if sourceExecPath == "" || !filepath.IsAbs(sourceExecPath) {
		return fmt.Errorf("invalid executable path: %q", sourceExecPath)
	}
	if err := validateLoopbackUIAddr(uiListen); err != nil {
		return err
	}
	if cfgPath == "" || !filepath.IsAbs(cfgPath) {
		return fmt.Errorf("invalid config path: %q", cfgPath)
	}

	targetBin := windowsInstalledDaemonPath()
	targetDir := filepath.Dir(targetBin)
	taskCmd := fmt.Sprintf(`\"%s\" --headless --ui-listen %s --config \"%s\"`, targetBin, uiListen, cfgPath)
	psInner := fmt.Sprintf(
		`New-Item -ItemType Directory -Force -Path '%s' | Out-Null; Copy-Item -Force '%s' '%s'; & schtasks.exe /Create /F /RU SYSTEM /RL HIGHEST /SC ONSTART /TN '%s' /TR '%s'; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; & schtasks.exe /End /TN '%s' 2>$null; & schtasks.exe /Run /TN '%s'; exit $LASTEXITCODE`,
		strings.ReplaceAll(targetDir, `'`, `''`),
		strings.ReplaceAll(sourceExecPath, `'`, `''`),
		strings.ReplaceAll(targetBin, `'`, `''`),
		winDaemonTaskName,
		strings.ReplaceAll(taskCmd, `'`, `''`),
		winDaemonTaskName,
		winDaemonTaskName,
	)
	psScript := fmt.Sprintf(`$p = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile','-NonInteractive','-Command',"%s" -Verb RunAs -Wait -PassThru; exit $p.ExitCode`,
		strings.ReplaceAll(psInner, `"`, `\"`),
	)
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", psScript).CombinedOutput()
	if err != nil {
		return fmt.Errorf("install windows service task: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func UninstallLaunchDaemon() error {
	targetBin := windowsInstalledDaemonPath()
	psInner := fmt.Sprintf(
		`& schtasks.exe /End /TN '%s' 2>$null; & schtasks.exe /Delete /F /TN '%s'; $ec = $LASTEXITCODE; Remove-Item -Force -ErrorAction SilentlyContinue '%s'; exit $ec`,
		winDaemonTaskName,
		winDaemonTaskName,
		strings.ReplaceAll(targetBin, `'`, `''`),
	)
	psScript := fmt.Sprintf(`$p = Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile','-NonInteractive','-Command',"%s" -Verb RunAs -Wait -PassThru; exit $p.ExitCode`,
		strings.ReplaceAll(psInner, `"`, `\"`),
	)
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", psScript).CombinedOutput()
	if err != nil {
		return fmt.Errorf("uninstall windows service task: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
