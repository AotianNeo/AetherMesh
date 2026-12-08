//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	mbOK              = 0x00000000
	mbIconInformation = 0x00000040
	mbIconError       = 0x00000010
)

var (
	user32                            = syscall.NewLazyDLL("user32.dll")
	procMessageBox                    = user32.NewProc("MessageBoxW")
	procSetProcessDpiAwarenessContext = user32.NewProc("SetProcessDpiAwarenessContext")
	shell32                           = syscall.NewLazyDLL("shell32.dll")
	procShellExec                     = shell32.NewProc("ShellExecuteW")
)

func init() {
	if procSetProcessDpiAwarenessContext.Find() == nil {
		_, _, _ = procSetProcessDpiAwarenessContext.Call(^uintptr(3)) // PER_MONITOR_AWARE_V2
	}
}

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
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	return cmd.Run()
}

func extractGZ(embedPath, dstPath string) error {
	return extractGZFromFS(payloadFS, embedPath, dstPath, maxExtractedBinaryBytes, true)
}

func cleanupLegacyTasksAndShortcuts() {
	_ = runHidden("schtasks", "/end", "/tn", legacyTrayTask)
	_ = runHidden("schtasks", "/delete", "/tn", legacyTrayTask, "/f")
	if home, err := os.UserHomeDir(); err == nil {
		_ = os.Remove(filepath.Join(home, "Desktop", "AetherMesh Tray.lnk"))
		_ = os.Remove(filepath.Join(home, "Desktop", "AetherMesh GUI.lnk"))
	}
}

func uninstall(silent bool) {
	cleanupLegacyTasksAndShortcuts()
	_ = runHidden("schtasks", "/end", "/tn", appTaskName)
	_ = runHidden("schtasks", "/delete", "/tn", appTaskName, "/f")
	_ = runHidden("schtasks", "/end", "/tn", daemonTaskName)
	_ = runHidden("schtasks", "/delete", "/tn", daemonTaskName, "/f")
	_ = runHidden("taskkill", "/F", "/IM", "AetherMesh.exe")
	_ = runHidden("taskkill", "/F", "/IM", "aethermesh.exe")
	_ = runHidden("taskkill", "/F", "/IM", "AetherMesh-GUI.exe")
	_ = runHidden("taskkill", "/F", "/IM", "aethermesh-daemon.exe")
	time.Sleep(500 * time.Millisecond)
	_ = os.RemoveAll(`C:\Program Files\AetherMesh`)
	if home, err := os.UserHomeDir(); err == nil {
		_ = os.Remove(filepath.Join(home, "Desktop", "AetherMesh.lnk"))
	}
	if !silent {
		messageBox("AetherMesh 卸载完成", "已停止后台服务并移除 C:\\Program Files\\AetherMesh 与桌面快捷方式。", mbOK|mbIconInformation)
	}
}

func install(elevatedTask, silent bool) error {
	seed, err := readSeedFromFS(payloadFS, "payload/seed.json")
	if err != nil {
		return err
	}

	// Cleanly stop any legacy tray or running AetherMesh processes before replacing binaries.
	cleanupLegacyTasksAndShortcuts()
	_ = runHidden("schtasks", "/end", "/tn", appTaskName)
	_ = runHidden("taskkill", "/F", "/IM", "AetherMesh.exe")
	_ = runHidden("taskkill", "/F", "/IM", "aethermesh.exe")
	_ = runHidden("taskkill", "/F", "/IM", "AetherMesh-GUI.exe")
	time.Sleep(600 * time.Millisecond)

	installDir := `C:\Program Files\AetherMesh`
	appExe := filepath.Join(installDir, "AetherMesh.exe")

	// Remove deprecated split binaries if upgrading from an older version.
	_ = os.Remove(filepath.Join(installDir, "aethermesh.exe"))
	_ = os.Remove(filepath.Join(installDir, "AetherMesh-GUI.exe"))

	if err := extractGZ("payload/aethermesh-gui.exe.gz", appExe); err != nil {
		return fmt.Errorf("extract AetherMesh.exe: %w", err)
	}

	hostName, _ := os.Hostname()
	hostName = strings.TrimSpace(hostName)
	if hostName == "" {
		hostName = "win-" + randomHex(3)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	guiCfgPath := filepath.Join(home, ".aethermesh", "gui-config.json")
	if err := writeMergedGUIConfigFile(guiCfgPath, seed, hostName); err != nil {
		return err
	}

	// Register unified logon auto-start task (starts silently in system tray via --minimized).
	_ = runHidden("schtasks", buildLogonTaskArgs(appExe, elevatedTask)...)
	_ = runHidden("schtasks", "/run", "/tn", appTaskName)

	// Create a single clean Desktop shortcut and add installDir to Machine PATH.
	psScript := fmt.Sprintf(`
$ws = New-Object -ComObject WScript.Shell
$desk = [Environment]::GetFolderPath('Desktop')
$s1 = $ws.CreateShortcut((Join-Path $desk 'AetherMesh.lnk'))
$s1.TargetPath = '%s'
$s1.WorkingDirectory = '%s'
$s1.Save()

$p = [Environment]::GetEnvironmentVariable('Path', 'Machine')
if ($p -notlike '*%s*') {
    [Environment]::SetEnvironmentVariable('Path', ($p.TrimEnd(';') + ';%s'), 'Machine')
}
`, appExe, installDir, installDir, installDir)
	_ = runHidden("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", psScript)

	taskMode := "标准用户权限托盘自启"
	if elevatedTask {
		taskMode = "管理员最高权限托盘自启"
	}
	if !silent {
		msg := fmt.Sprintf(
			"AetherMesh 安装成功并已在系统托盘启动！\n\n"+
				"• 安装路径：%s\n"+
				"• 本机设备名：%s（%s）\n"+
				"• 桌面快捷方式：AetherMesh（GUI 与系统托盘已合二为一）\n"+
				"• 关闭主窗口自动驻留右下角托盘不掉线，随时右键或双击桌面图标打开",
			appExe, hostName, taskMode,
		)
		messageBox("AetherMesh 安装完成", msg, mbOK|mbIconInformation)
	}
	return nil
}

func main() {
	flags := parseSetupFlags(os.Args[1:])

	if !isAdmin() {
		args := buildElevationArgs(flags)
		if err := elevateSelf(strings.Join(args, " ")); err != nil && !flags.Silent {
			messageBox("需要管理员权限", "请允许 UAC 管理员提权以完成安装：\n"+err.Error(), mbOK|mbIconError)
		}
		return
	}

	if flags.Uninstall {
		uninstall(flags.Silent)
		return
	}

	if err := install(flags.ElevatedTask, flags.Silent); err != nil {
		if !flags.Silent {
			messageBox("AetherMesh 安装失败", err.Error(), mbOK|mbIconError)
		}
		os.Exit(1)
	}
}
