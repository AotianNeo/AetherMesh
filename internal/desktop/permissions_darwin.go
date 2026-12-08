//go:build darwin && cgo && !router && !ios

package desktop

import (
	"errors"
	"os"
	"os/exec"
	"sync"
)

const (
	darwinScreenCaptureErrMsg = "macOS 尚未授予 AetherMesh「录屏与系统录音」权限（已触发系统授权提示）：请在 Mac「系统设置 → 隐私与安全性 → 录屏与系统录音」中勾选 AetherMesh 并重启应用"
	darwinAccessibilityErrMsg = "macOS 尚未授予 AetherMesh「辅助功能」权限（已触发系统授权提示）：请在 Mac「系统设置 → 隐私与安全性 → 辅助功能」中勾选 AetherMesh 以允许远程鼠标与键盘控制"
)

var (
	screenPromptOnce sync.Once
	axPromptOnce     sync.Once
)

// PlatformPermissions inspects live macOS Screen Recording & Accessibility TCC trust for this app.
func PlatformPermissions() PlatformPermissionStatus {
	screenOK := darwinPreflightScreenCapture()
	axOK := darwinPreflightAccessibility()
	st := PlatformPermissionStatus{
		Supported:       true,
		ScreenRecording: screenOK,
		Accessibility:   axOK,
	}
	switch {
	case !screenOK && !axOK:
		st.Hint = "请在 Mac「系统设置 → 隐私与安全性」中为 AetherMesh 开启「录屏与系统录音」和「辅助功能」权限，随后重启应用即可远程控制本机桌面。"
	case !screenOK:
		st.Hint = "请在 Mac「系统设置 → 隐私与安全性 → 录屏与系统录音」中勾选 AetherMesh 并重启应用，以允许远端查看 Mac 桌面画面。"
	case !axOK:
		st.Hint = "已获得录屏权限；如需远程操作鼠标与键盘，请在「系统设置 → 隐私与安全性 → 辅助功能」中勾选 AetherMesh。"
	}
	return st
}

// RequestPlatformPermissions triggers official macOS TCC permission requests and optionally opens System Settings.
func RequestPlatformPermissions(openSettings bool) PlatformPermissionStatus {
	screenOK := darwinPreflightScreenCapture()
	axOK := darwinPreflightAccessibility()
	if !screenOK {
		_ = darwinRequestScreenCapture()
	}
	if !axOK {
		_ = darwinRequestAccessibility()
	}
	if openSettings {
		targetURL := "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
		if screenOK && !axOK {
			targetURL = "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
		}
		go func(u string) {
			_ = exec.Command(resolveDarwinBin("open"), u).Run()
		}(targetURL)
	}
	return PlatformPermissions()
}

func ensureDarwinScreenCapturePermission() error {
	if os.Geteuid() == 0 {
		return nil
	}
	if darwinPreflightScreenCapture() {
		return nil
	}
	screenPromptOnce.Do(func() {
		_ = darwinRequestScreenCapture()
	})
	if darwinPreflightScreenCapture() {
		return nil
	}
	return errors.New(darwinScreenCaptureErrMsg)
}

func ensureDarwinAccessibilityPermission() error {
	if os.Geteuid() == 0 {
		return nil
	}
	if darwinPreflightAccessibility() {
		return nil
	}
	axPromptOnce.Do(func() {
		_ = darwinRequestAccessibility()
	})
	if darwinPreflightAccessibility() {
		return nil
	}
	return errors.New(darwinAccessibilityErrMsg)
}
