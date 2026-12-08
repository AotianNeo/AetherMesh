//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	winDaemonTaskName  = "AetherMeshDaemon"
	winCreateNoWindow  = 0x08000000
	winServiceCacheTTL = 15 * time.Second
)

var (
	winServiceCacheMu sync.Mutex
	winServiceCached  ServiceStatus
	winServiceCacheAt time.Time
)

func invalidateWindowsServiceStatusCache() {
	winServiceCacheMu.Lock()
	winServiceCacheAt = time.Time{}
	winServiceCacheMu.Unlock()
}

func runWindowsHiddenCommand(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: winCreateNoWindow,
	}
	return cmd
}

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
	winServiceCacheMu.Lock()
	if !winServiceCacheAt.IsZero() && time.Since(winServiceCacheAt) < winServiceCacheTTL {
		cached := winServiceCached
		winServiceCacheMu.Unlock()
		return cached
	}
	winServiceCacheMu.Unlock()

	st := ServiceStatus{
		Supported: true,
		Label:     winDaemonTaskName,
	}
	out, err := runWindowsHiddenCommand("schtasks", "/Query", "/TN", winDaemonTaskName, "/FO", "CSV", "/NH").Output()
	if err == nil {
		st.Installed = true
		st.Running = isWindowsSchtasksRunning(string(out))
	}

	winServiceCacheMu.Lock()
	winServiceCached = st
	winServiceCacheAt = time.Now()
	winServiceCacheMu.Unlock()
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
		`& schtasks.exe /End /TN '%s' 2>$null; Start-Sleep -Milliseconds 300; New-Item -ItemType Directory -Force -Path '%s' | Out-Null; Copy-Item -Force '%s' '%s'; & schtasks.exe /Create /F /RU SYSTEM /RL HIGHEST /SC ONSTART /TN '%s' /TR '%s'; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; & schtasks.exe /Run /TN '%s'; exit $LASTEXITCODE`,
		winDaemonTaskName,
		strings.ReplaceAll(targetDir, `'`, `''`),
		strings.ReplaceAll(sourceExecPath, `'`, `''`),
		strings.ReplaceAll(targetBin, `'`, `''`),
		winDaemonTaskName,
		strings.ReplaceAll(taskCmd, `'`, `''`),
		winDaemonTaskName,
	)
	psScript := fmt.Sprintf(`$p = Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-WindowStyle','Hidden','-Command',"%s" -Verb RunAs -Wait -PassThru; exit $p.ExitCode`,
		escapePowerShellDoubleQuoted(psInner),
	)
	out, err := runWindowsHiddenCommand("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psScript).CombinedOutput()
	invalidateWindowsServiceStatusCache()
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
	psScript := fmt.Sprintf(`$p = Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList '-NoProfile','-NonInteractive','-WindowStyle','Hidden','-Command',"%s" -Verb RunAs -Wait -PassThru; exit $p.ExitCode`,
		escapePowerShellDoubleQuoted(psInner),
	)
	out, err := runWindowsHiddenCommand("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psScript).CombinedOutput()
	invalidateWindowsServiceStatusCache()
	if err != nil {
		return fmt.Errorf("uninstall windows service task: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
