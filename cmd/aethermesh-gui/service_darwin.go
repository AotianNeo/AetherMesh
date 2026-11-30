//go:build darwin

package main

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	launchDaemonLabel  = "com.aethermesh.daemon"
	launchDaemonPlist  = "/Library/LaunchDaemons/com.aethermesh.daemon.plist"
	installedDaemonDir = "/Library/Application Support/AetherMesh"
	installedDaemonBin = "/Library/Application Support/AetherMesh/aethermesh-daemon"
)

// ServiceStatus describes the macOS LaunchDaemon privilege-separation state.
type ServiceStatus struct {
	Supported bool   `json:"supported"`
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Label     string `json:"label,omitempty"`
}

func getServiceStatus() ServiceStatus {
	st := ServiceStatus{
		Supported: true,
		Label:     launchDaemonLabel,
	}
	if _, err := os.Stat(launchDaemonPlist); err == nil {
		st.Installed = true
	}
	if err := exec.Command("launchctl", "print", "system/"+launchDaemonLabel).Run(); err == nil {
		st.Running = true
	}
	return st
}

func xmlEscape(s string) (string, error) {
	var b bytes.Buffer
	if err := xml.EscapeText(&b, []byte(s)); err != nil {
		return "", err
	}
	return b.String(), nil
}

func buildLaunchDaemonPlist(execPath, uiListen, cfgPath, homeDir string) (string, error) {
	if execPath == "" || !filepath.IsAbs(execPath) {
		return "", fmt.Errorf("invalid executable path")
	}
	if err := validateLoopbackUIAddr(uiListen); err != nil {
		return "", err
	}
	if cfgPath == "" {
		return "", fmt.Errorf("config path required")
	}
	escExec, err := xmlEscape(execPath)
	if err != nil {
		return "", err
	}
	escListen, err := xmlEscape(uiListen)
	if err != nil {
		return "", err
	}
	escCfg, err := xmlEscape(cfgPath)
	if err != nil {
		return "", err
	}
	escHome, err := xmlEscape(homeDir)
	if err != nil {
		return "", err
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>--headless</string>
		<string>--ui-listen</string>
		<string>%s</string>
		<string>--config</string>
		<string>%s</string>
	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>HOME</key>
		<string>%s</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>StandardOutPath</key>
	<string>/var/log/aethermesh-daemon.log</string>
	<key>StandardErrorPath</key>
	<string>/var/log/aethermesh-daemon.log</string>
</dict>
</plist>
`, launchDaemonLabel, escExec, escListen, escCfg, escHome), nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func runWithAdminPrivileges(shellCmd string) error {
	// Escape backslashes and double quotes for AppleScript string literal.
	asEscaped := strings.ReplaceAll(shellCmd, `\`, `\\`)
	asEscaped = strings.ReplaceAll(asEscaped, `"`, `\"`)
	script := fmt.Sprintf(`do shell script "%s" with administrator privileges`, asEscaped)
	out, err := exec.Command("osascript", "-e", script).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// InstallLaunchDaemon prompts once via macOS native authentication, copies the binary
// into a root-owned protected directory, and registers com.aethermesh.daemon.
func InstallLaunchDaemon(sourceExecPath, uiListen, cfgPath string) error {
	if sourceExecPath == "" || !filepath.IsAbs(sourceExecPath) {
		return fmt.Errorf("invalid executable path: %q", sourceExecPath)
	}
	home, _ := os.UserHomeDir()
	plistXML, err := buildLaunchDaemonPlist(installedDaemonBin, uiListen, cfgPath, home)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "aethermesh-daemon-*.plist")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.WriteString(plistXML); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	tmpBin := installedDaemonBin + ".new"
	sh := fmt.Sprintf(
		"mkdir -p %s && chown root:wheel %s && chmod 755 %s && cp %s %s && chown root:wheel %s && chmod 755 %s && mv -f %s %s && cp %s %s && chown root:wheel %s && chmod 644 %s && (launchctl bootout system/%s >/dev/null 2>&1 || true) && launchctl bootstrap system %s",
		shellSingleQuote(installedDaemonDir),
		shellSingleQuote(installedDaemonDir),
		shellSingleQuote(installedDaemonDir),
		shellSingleQuote(sourceExecPath),
		shellSingleQuote(tmpBin),
		shellSingleQuote(tmpBin),
		shellSingleQuote(tmpBin),
		shellSingleQuote(tmpBin),
		shellSingleQuote(installedDaemonBin),
		shellSingleQuote(tmpPath),
		shellSingleQuote(launchDaemonPlist),
		shellSingleQuote(launchDaemonPlist),
		shellSingleQuote(launchDaemonPlist),
		launchDaemonLabel,
		shellSingleQuote(launchDaemonPlist),
	)
	return runWithAdminPrivileges(sh)
}

// UninstallLaunchDaemon stops and removes com.aethermesh.daemon via macOS native authentication.
func UninstallLaunchDaemon() error {
	sh := fmt.Sprintf(
		"(launchctl bootout system/%s >/dev/null 2>&1 || true) && rm -f %s %s",
		launchDaemonLabel,
		shellSingleQuote(launchDaemonPlist),
		shellSingleQuote(installedDaemonBin),
	)
	return runWithAdminPrivileges(sh)
}
