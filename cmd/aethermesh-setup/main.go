//go:build windows

package main

import (
	"compress/gzip"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

//go:embed payload/aethermesh.exe.gz payload/aethermesh-gui.exe.gz payload/seed.json
var payloadFS embed.FS

type seedConfig struct {
	MeshUserKey     string            `json:"mesh_user_key"`
	MeshTrustedKeys map[string]string `json:"mesh_trusted_keys,omitempty"`
	TrustRaw        string            `json:"trust_raw,omitempty"`
	SignalURLs      []string          `json:"signal_urls"`
	TURNServer      string            `json:"turn_server,omitempty"`
	TURNUser        string            `json:"turn_user,omitempty"`
	TURNPass        string            `json:"turn_pass,omitempty"`
	AgentListen     string            `json:"agent_listen,omitempty"`
	AgentExit       string            `json:"agent_exit,omitempty"`
}

const (
	mbOK              = 0x00000000
	mbIconInformation = 0x00000040
	mbIconError       = 0x00000010
)

var (
	user32         = syscall.NewLazyDLL("user32.dll")
	procMessageBox = user32.NewProc("MessageBoxW")
	shell32        = syscall.NewLazyDLL("shell32.dll")
	procShellExec  = shell32.NewProc("ShellExecuteW")
)

func messageBox(title, text string, flags uint32) {
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(text)
	_, _, _ = procMessageBox.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), uintptr(flags))
}

func isAdmin() bool {
	f, err := os.Open(`\\.\PHYSICALDRIVE0`)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func elevateSelf(args string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verbPtr, _ := syscall.UTF16PtrFromString("runas")
	exePtr, _ := syscall.UTF16PtrFromString(exe)
	argsPtr, _ := syscall.UTF16PtrFromString(args)
	ret, _, callErr := procShellExec.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(exePtr)),
		uintptr(unsafe.Pointer(argsPtr)),
		0,
		1, // SW_SHOWNORMAL
	)
	if ret <= 32 {
		return fmt.Errorf("UAC elevation failed (code=%d): %v", ret, callErr)
	}
	return nil
}

func runHidden(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}

func extractGZ(embedPath, dstPath string) error {
	f, err := payloadFS.Open(embedPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()

	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, gz)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func uninstall() {
	_ = runHidden("schtasks", "/end", "/tn", "AetherMeshTray")
	_ = runHidden("schtasks", "/delete", "/tn", "AetherMeshTray", "/f")
	_ = runHidden("taskkill", "/F", "/IM", "aethermesh.exe")
	_ = runHidden("taskkill", "/F", "/IM", "AetherMesh-GUI.exe")
	time.Sleep(500 * time.Millisecond)
	_ = os.RemoveAll(`C:\Program Files\AetherMesh`)
	if home, err := os.UserHomeDir(); err == nil {
		_ = os.Remove(filepath.Join(home, "Desktop", "AetherMesh GUI.lnk"))
		_ = os.Remove(filepath.Join(home, "Desktop", "AetherMesh Tray.lnk"))
	}
	messageBox("AetherMesh 卸载完成", "已停止服务并移除 C:\\Program Files\\AetherMesh 与桌面快捷方式。", mbOK|mbIconInformation)
}

func buildTrayTaskArgs(trayExe string, elevatedTask bool) []string {
	runLevel := "LIMITED"
	if elevatedTask {
		runLevel = "HIGHEST"
	}
	return []string{
		"/create", "/tn", "AetherMeshTray",
		"/tr", `"` + trayExe + `" --tray`,
		"/sc", "ONLOGON", "/rl", runLevel, "/f",
	}
}

func install(elevatedTask bool) error {
	rawSeed, err := payloadFS.ReadFile("payload/seed.json")
	if err != nil {
		return fmt.Errorf("read embedded seed: %w", err)
	}
	var seed seedConfig
	if err := json.Unmarshal(rawSeed, &seed); err != nil {
		return fmt.Errorf("parse embedded seed: %w", err)
	}

	// Stop any running instances cleanly before replacing binaries.
	_ = runHidden("schtasks", "/end", "/tn", "AetherMeshTray")
	_ = runHidden("taskkill", "/F", "/IM", "aethermesh.exe")
	_ = runHidden("taskkill", "/F", "/IM", "AetherMesh-GUI.exe")
	time.Sleep(600 * time.Millisecond)

	installDir := `C:\Program Files\AetherMesh`
	trayExe := filepath.Join(installDir, "aethermesh.exe")
	guiExe := filepath.Join(installDir, "AetherMesh-GUI.exe")

	if err := extractGZ("payload/aethermesh.exe.gz", trayExe); err != nil {
		return fmt.Errorf("extract aethermesh.exe: %w", err)
	}
	if err := extractGZ("payload/aethermesh-gui.exe.gz", guiExe); err != nil {
		return fmt.Errorf("extract AetherMesh-GUI.exe: %w", err)
	}

	hostName, _ := os.Hostname()
	hostName = strings.TrimSpace(hostName)
	if hostName == "" {
		hostName = "win-" + randomHex(3)
	}

	sigURL := "dht://mainline"
	if len(seed.SignalURLs) > 0 {
		sigURL = seed.SignalURLs[0]
	}

	hostCfg := map[string]any{
		"room":              randomHex(4),
		"token":             randomHex(16),
		"mesh_user_key":     seed.MeshUserKey,
		"mesh_trusted_keys": seed.MeshTrustedKeys,
		"mesh_name":         hostName,
		"signal_url":        sigURL,
		"signal_urls":       seed.SignalURLs,
		"turn_server":       seed.TURNServer,
		"turn_user":         seed.TURNUser,
		"turn_pass":         seed.TURNPass,
	}
	hostCfgBytes, err := json.MarshalIndent(hostCfg, "", "  ")
	if err != nil {
		return err
	}
	hostCfgPath := `C:\ProgramData\AetherMesh\config.json`
	if err := os.MkdirAll(filepath.Dir(hostCfgPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(hostCfgPath, hostCfgBytes, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", hostCfgPath, err)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	guiCfg := map[string]any{
		"user_key":     seed.MeshUserKey,
		"node_name":    strings.ToLower(hostName) + "-gui",
		"trust_raw":    seed.TrustRaw,
		"signal_urls":  strings.Join(seed.SignalURLs, ","),
		"turn_server":  seed.TURNServer,
		"turn_user":    seed.TURNUser,
		"turn_pass":    seed.TURNPass,
		"agent_listen": seed.AgentListen,
		"agent_exit":   seed.AgentExit,
	}
	guiCfgBytes, err := json.MarshalIndent(guiCfg, "", "  ")
	if err != nil {
		return err
	}
	guiCfgPath := filepath.Join(home, ".aethermesh", "gui-config.json")
	if err := os.MkdirAll(filepath.Dir(guiCfgPath), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(guiCfgPath, guiCfgBytes, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", guiCfgPath, err)
	}

	// Register and start logon tray task (standard-user LIMITED by default; HIGHEST requires explicit opt-in).
	_ = runHidden("schtasks", buildTrayTaskArgs(trayExe, elevatedTask)...)
	_ = runHidden("schtasks", "/run", "/tn", "AetherMeshTray")

	// Create Desktop shortcuts and add installDir to Machine PATH.
	psScript := fmt.Sprintf(`
$ws = New-Object -ComObject WScript.Shell
$desk = [Environment]::GetFolderPath('Desktop')
$s1 = $ws.CreateShortcut((Join-Path $desk 'AetherMesh GUI.lnk'))
$s1.TargetPath = '%s'
$s1.WorkingDirectory = '%s'
$s1.Save()

$s2 = $ws.CreateShortcut((Join-Path $desk 'AetherMesh Tray.lnk'))
$s2.TargetPath = '%s'
$s2.Arguments = '--tray'
$s2.WorkingDirectory = '%s'
$s2.Save()

$p = [Environment]::GetEnvironmentVariable('Path', 'Machine')
if ($p -notlike '*%s*') {
    [Environment]::SetEnvironmentVariable('Path', ($p.TrimEnd(';') + ';%s'), 'Machine')
}
`, guiExe, installDir, trayExe, installDir, installDir, installDir)
	_ = runHidden("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", psScript)

	taskMode := "标准用户权限自启"
	if elevatedTask {
		taskMode = "管理员最高权限自启"
	}
	msg := fmt.Sprintf(
		"AetherMesh 安装成功并已自动上线！\n\n"+
			"• 安装目录：%s\n"+
			"• 本机Agent名：%s（传统托盘已配置为%s并启动）\n"+
			"• 桌面快捷方式：AetherMesh GUI / AetherMesh Tray\n"+
			"• 智能Agent：打开桌面 AetherMesh GUI 后自动监听 %s（默认走 %s 回家）",
		installDir, hostName, taskMode, seed.AgentListen, seed.AgentExit,
	)
	messageBox("AetherMesh 安装完成", msg, mbOK|mbIconInformation)
	return nil
}

func main() {
	isUninstall := false
	elevatedTask := false
	for _, a := range os.Args[1:] {
		switch strings.ToLower(a) {
		case "--uninstall", "/uninstall":
			isUninstall = true
		case "--elevated-task", "/elevated-task", "--highest":
			elevatedTask = true
		}
	}

	if !isAdmin() {
		arg := "--elevated"
		if isUninstall {
			arg = "--uninstall"
		} else if elevatedTask {
			arg = "--elevated --elevated-task"
		}
		if err := elevateSelf(arg); err != nil {
			messageBox("需要管理员权限", "请允许 UAC 管理员提权以完成安装：\n"+err.Error(), mbOK|mbIconError)
		}
		return
	}

	if isUninstall {
		uninstall()
		return
	}

	if err := install(elevatedTask); err != nil {
		messageBox("AetherMesh 安装失败", err.Error(), mbOK|mbIconError)
		os.Exit(1)
	}
}
