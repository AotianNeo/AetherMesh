//go:build windows

package winplatform

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"aethermesh/internal/config"
	"aethermesh/internal/executor"
)

const (
	TaskName       = "AetherMeshTray"
	legacyTaskName = "AetherMeshTray"

	mbOK              = 0x00000000
	mbYesNoCancel     = 0x00000003
	mbYesNo           = 0x00000004
	mbIconError       = 0x00000010
	mbIconQuestion    = 0x00000020
	mbIconInformation = 0x00000040
	mbSetForeground   = 0x00010000

	idYes = 6
	idNo  = 7
)

var messageBoxW = user32.NewProc("MessageBoxW")

// MessageBox displays a native Windows dialog box.
func MessageBox(title, text string, flags uintptr) int {
	tPtr, _ := windows.UTF16PtrFromString(title)
	mPtr, _ := windows.UTF16PtrFromString(text)
	ret, _, _ := messageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), flags|mbSetForeground)
	return int(ret)
}

// InstallOptions controls Windows installation and startup task creation.
type InstallOptions struct {
	SignalURL  string
	PairCode   string
	ConfigPath string
}

// InstallDir returns %ProgramFiles%\AetherMesh.
func InstallDir() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "AetherMesh")
}

// InstalledExePath returns C:\Program Files\AetherMesh\aethermesh.exe.
func InstalledExePath() string {
	return filepath.Join(InstallDir(), "aethermesh.exe")
}

// IsInstalled checks whether the installed binary and scheduled task exist.
func IsInstalled() bool {
	if _, err := os.Stat(InstalledExePath()); err != nil {
		return false
	}
	cmd := exec.Command("schtasks.exe", "/Query", "/TN", TaskName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run() == nil
}

// EnsureAdminWithArgs relaunches the current binary via UAC "runas" with explicit args if not elevated.
func EnsureAdminWithArgs(args []string) (bool, error) {
	if executor.IsAdmin() {
		return true, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("resolve executable: %w", err)
	}
	cwd, _ := os.Getwd()
	argStr := quoteWindowsArgs(args)

	verbPtr, _ := windows.UTF16PtrFromString("runas")
	exePtr, _ := windows.UTF16PtrFromString(exe)
	argPtr, _ := windows.UTF16PtrFromString(argStr)
	dirPtr, _ := windows.UTF16PtrFromString(cwd)

	if err := windows.ShellExecute(0, verbPtr, exePtr, argPtr, dirPtr, windows.SW_SHOWNORMAL); err != nil {
		return false, fmt.Errorf("未获得管理员权限或已取消 UAC 授权: %w", err)
	}
	return false, nil
}

// EnsureAdmin checks elevation and relaunches with os.Args[1:] if needed.
func EnsureAdmin() (bool, error) {
	return EnsureAdminWithArgs(os.Args[1:])
}

func quoteWindowsArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	return strings.Join(quoted, " ")
}

// HandleDoubleClick presents a native Windows installer/manager dialog when aethermesh.exe
// is double-clicked directly with no arguments.
func HandleDoubleClick() error {
	if !IsInstalled() {
		msg := "是否安装 AetherMesh 远程协助工具？\n\n" +
			"安装将自动完成以下配置：\n" +
			"• 安装单文件至 " + InstalledExePath() + "\n" +
			"• 注册开机管理员静默自启（右下角系统托盘常驻，无黑框）\n" +
			"• 自动添加 Windows 防火墙 P2P 内网打洞放行规则\n" +
			"• 立即启动并自动复制配对码到剪贴板\n\n" +
			"点击「是(Y)」开始安装（将请求管理员权限），点击「否(N)」退出。"
		if MessageBox("AetherMesh 安装向导", msg, mbYesNo|mbIconQuestion) != idYes {
			return nil
		}
		return RunInstallGUI(InstallOptions{})
	}

	msg := "检测到 AetherMesh 已安装（开机管理员自启到托盘）。\n\n" +
		"• 点击「是(Y)」：重新覆盖安装 / 修复并启动托盘\n" +
		"• 点击「否(N)」：彻底卸载 AetherMesh（停止托盘并移除自启任务）\n" +
		"• 点击「取消」：退出"
	switch MessageBox("AetherMesh 管理", msg, mbYesNoCancel|mbIconQuestion) {
	case idYes:
		return RunInstallGUI(InstallOptions{})
	case idNo:
		return RunUninstallGUI(false)
	default:
		return nil
	}
}

// RunInstallGUI runs installation with UAC elevation and reports result via native dialogs.
func RunInstallGUI(opts InstallOptions) error {
	elevated, err := EnsureAdminWithArgs([]string{"--install-gui"})
	if err != nil {
		MessageBox("AetherMesh 安装失败", err.Error(), mbOK|mbIconError)
		return err
	}
	if !elevated {
		return nil
	}

	cfg, err := Install(opts)
	if err != nil {
		MessageBox("AetherMesh 安装失败", err.Error(), mbOK|mbIconError)
		return err
	}

	pairStr := cfg.PairCode().String()
	_ = setClipboardText(pairStr)

	doneMsg := "AetherMesh 安装成功！\n\n" +
		"• 已以完整管理员权限启动到右下角系统托盘\n" +
		"• 已配置开机登录自动静默提权启动\n" +
		"• 配对码已自动复制到剪贴板：\n\n" +
		pairStr + "\n\n" +
		"现在可以直接到 Mac 上粘贴该配对码连接。"
	MessageBox("AetherMesh 安装完成", doneMsg, mbOK|mbIconInformation)
	return nil
}

// RunUninstallGUI runs uninstallation with UAC elevation and reports result via native dialogs.
func RunUninstallGUI(purgeConfig bool) error {
	args := []string{"--uninstall-gui"}
	if purgeConfig {
		args = append(args, "--purge")
	}
	elevated, err := EnsureAdminWithArgs(args)
	if err != nil {
		MessageBox("AetherMesh 卸载失败", err.Error(), mbOK|mbIconError)
		return err
	}
	if !elevated {
		return nil
	}

	if err := Uninstall(purgeConfig); err != nil {
		MessageBox("AetherMesh 卸载失败", err.Error(), mbOK|mbIconError)
		return err
	}
	MessageBox("AetherMesh 卸载完成", "已停止托盘程序、移除开机自启计划任务与防火墙规则。", mbOK|mbIconInformation)
	return nil
}

// Install copies this single aethermesh.exe to %ProgramFiles%\AetherMesh\aethermesh.exe,
// persists %ProgramData%\AetherMesh\config.json, registers an elevated ONLOGON scheduled task
// running `aethermesh.exe --tray`, adds firewall allow rule, and starts the tray immediately.
func Install(opts InstallOptions) (config.HostConfig, error) {
	elevated, err := EnsureAdmin()
	if err != nil {
		return config.HostConfig{}, err
	}
	if !elevated {
		return config.HostConfig{}, nil
	}

	// Terminate any previously running aethermesh.exe tray instance (excluding ourselves).
	terminateOtherInstances()
	time.Sleep(300 * time.Millisecond)

	exePath, err := os.Executable()
	if err != nil {
		return config.HostConfig{}, fmt.Errorf("locate current executable: %w", err)
	}

	installDir := InstallDir()
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		return config.HostConfig{}, fmt.Errorf("create install dir %s: %w", installDir, err)
	}

	targetExe := InstalledExePath()
	if err := copyFile(exePath, targetExe); err != nil {
		return config.HostConfig{}, fmt.Errorf("copy aethermesh.exe to %s: %w", targetExe, err)
	}

	cfgPath := opts.ConfigPath
	if cfgPath == "" {
		cfgPath = config.DefaultConfigPath()
	}
	cfg, err := config.LoadOrCreateHostConfig(cfgPath)
	if err != nil {
		return config.HostConfig{}, err
	}
	changed := false
	if opts.SignalURL != "" && opts.SignalURL != cfg.SignalURL {
		cfg.SignalURL = opts.SignalURL
		changed = true
	}
	if opts.PairCode != "" {
		parsed, err := config.ParsePairCode(opts.PairCode)
		if err != nil {
			return config.HostConfig{}, err
		}
		cfg.Room = parsed.Room
		cfg.Token = parsed.Token
		changed = true
	}
	if changed {
		if err := config.SaveHostConfig(cfgPath, cfg); err != nil {
			return config.HostConfig{}, err
		}
	}

	if err := os.MkdirAll(config.DefaultLogDir(), 0o755); err != nil {
		return config.HostConfig{}, fmt.Errorf("create log dir: %w", err)
	}

	if err := registerElevatedLogonTask(targetExe, "--tray", installDir); err != nil {
		return config.HostConfig{}, err
	}

	_ = ensureFirewallRule("AetherMesh", targetExe)
	_ = deleteFirewallRule("AetherMesh")

	legacyDel := exec.Command("schtasks.exe", "/Delete", "/TN", legacyTaskName, "/F")
	legacyDel.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = legacyDel.Run()

	runCmd := exec.Command("schtasks.exe", "/Run", "/TN", TaskName)
	runCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := runCmd.CombinedOutput(); err != nil {
		return cfg, fmt.Errorf("计划任务已创建，但立即启动失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	return cfg, nil
}

// Uninstall removes the elevated logon task, stops running tray instances, removes firewall rules,
// and cleans up installed files.
func Uninstall(purgeConfig bool) error {
	elevated, err := EnsureAdmin()
	if err != nil {
		return err
	}
	if !elevated {
		return nil
	}

	terminateOtherInstances()
	time.Sleep(300 * time.Millisecond)

	delCmd := exec.Command("schtasks.exe", "/Delete", "/TN", TaskName, "/F")
	delCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = delCmd.Run()

	_ = deleteFirewallRule("AetherMesh")
	_ = deleteFirewallRule("AetherMesh")
	_ = deleteFirewallRule("AetherMesh Tray")
	_ = deleteFirewallRule("AetherMesh CLI")

	legacyDel := exec.Command("schtasks.exe", "/Delete", "/TN", legacyTaskName, "/F")
	legacyDel.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = legacyDel.Run()

	installDir := InstallDir()
	_ = os.Remove(InstalledExePath())
	_ = os.Remove(filepath.Join(installDir, "aethermesh-tray.exe"))
	_ = os.Remove(installDir)

	if purgeConfig {
		_ = os.RemoveAll(config.DefaultConfigDir())
	}
	return nil
}

// terminateOtherInstances kills all other aethermesh.exe processes using Win32 Toolhelp32,
// never terminating the current installer/uninstaller PID.
func terminateOtherInstances() {
	selfPID := uint32(os.Getpid())
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return
	}
	for {
		name := strings.ToLower(windows.UTF16ToString(pe.ExeFile[:]))
		if pe.ProcessID != selfPID && (name == "aethermesh.exe" || name == "aethermesh-tray.exe") {
			if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pe.ProcessID); err == nil {
				_ = windows.TerminateProcess(h, 0)
				_ = windows.CloseHandle(h)
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
}

func ensureFirewallRule(name, exePath string) error {
	_ = deleteFirewallRule(name)
	cmd := exec.Command("netsh.exe", "advfirewall", "firewall", "add", "rule",
		"name="+name, "dir=in", "action=allow", "program="+exePath, "enable=yes", "profile=any")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}

func deleteFirewallRule(name string) error {
	cmd := exec.Command("netsh.exe", "advfirewall", "firewall", "delete", "rule", "name="+name)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}

func registerElevatedLogonTask(exePath, args, workDir string) error {
	var xmlBuf bytes.Buffer
	xmlBuf.WriteString(`<?xml version="1.0" encoding="UTF-16"?>` + "\r\n")
	xmlBuf.WriteString(`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">` + "\r\n")
	xmlBuf.WriteString(`  <RegistrationInfo><Description>AetherMesh AI Agent Remote CLI (Elevated Tray)</Description></RegistrationInfo>` + "\r\n")
	xmlBuf.WriteString(`  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>` + "\r\n")
	xmlBuf.WriteString(`  <Principals><Principal id="Author"><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>` + "\r\n")
	xmlBuf.WriteString(`  <Settings>` + "\r\n")
	xmlBuf.WriteString(`    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>` + "\r\n")
	xmlBuf.WriteString(`    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>` + "\r\n")
	xmlBuf.WriteString(`    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>` + "\r\n")
	xmlBuf.WriteString(`    <AllowHardTerminate>false</AllowHardTerminate>` + "\r\n")
	xmlBuf.WriteString(`    <StartWhenAvailable>true</StartWhenAvailable>` + "\r\n")
	xmlBuf.WriteString(`    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>` + "\r\n")
	xmlBuf.WriteString(`    <AllowStartOnDemand>true</AllowStartOnDemand>` + "\r\n")
	xmlBuf.WriteString(`    <Enabled>true</Enabled>` + "\r\n")
	xmlBuf.WriteString(`    <Hidden>false</Hidden>` + "\r\n")
	xmlBuf.WriteString(`    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>` + "\r\n")
	xmlBuf.WriteString(`    <Priority>7</Priority>` + "\r\n")
	xmlBuf.WriteString(`    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>` + "\r\n")
	xmlBuf.WriteString(`  </Settings>` + "\r\n")
	xmlBuf.WriteString(`  <Actions Context="Author"><Exec>` + "\r\n")
	xmlBuf.WriteString(`    <Command>` + escapeXML(exePath) + `</Command>` + "\r\n")
	if args != "" {
		xmlBuf.WriteString(`    <Arguments>` + escapeXML(args) + `</Arguments>` + "\r\n")
	}
	xmlBuf.WriteString(`    <WorkingDirectory>` + escapeXML(workDir) + `</WorkingDirectory>` + "\r\n")
	xmlBuf.WriteString(`  </Exec></Actions>` + "\r\n")
	xmlBuf.WriteString(`</Task>` + "\r\n")

	tmpFile, err := os.CreateTemp("", "aethermesh-task-*.xml")
	if err != nil {
		return fmt.Errorf("create temp task xml: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	u16 := utf16.Encode([]rune(xmlBuf.String()))
	raw := make([]byte, 2+len(u16)*2)
	raw[0] = 0xFF
	raw[1] = 0xFE
	for i, v := range u16 {
		raw[2+i*2] = byte(v)
		raw[2+i*2+1] = byte(v >> 8)
	}
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return err
	}
	_ = tmpFile.Close()

	cmd := exec.Command("schtasks.exe", "/Create", "/TN", TaskName, "/XML", tmpPath, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("schtasks /Create failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func escapeXML(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func copyFile(src, dst string) error {
	if strings.EqualFold(filepath.Clean(src), filepath.Clean(dst)) {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
