//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"fyne.io/systray"
	webview2 "github.com/jchv/go-webview2"
)

var (
	winUser32            = syscall.NewLazyDLL("user32.dll")
	procFindWindowW      = winUser32.NewProc("FindWindowW")
	procShowWindow       = winUser32.NewProc("ShowWindow")
	procSetForegroundWin = winUser32.NewProc("SetForegroundWindow")
)

const swRestore = 9

func focusExistingWindow(title string) bool {
	if title == "" {
		return false
	}
	titlePtr, err := syscall.UTF16PtrFromString(title)
	if err != nil {
		return false
	}
	hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(titlePtr)))
	if hwnd == 0 {
		return false
	}
	_, _, _ = procShowWindow.Call(hwnd, swRestore)
	_, _, _ = procSetForegroundWin.Call(hwnd)
	return true
}

func openURLInDefaultBrowser(url string) {
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}

func runNativeWindow(title, url string) error {
	// If an AetherMesh GUI window is already open, focus it instead of spawning a duplicate.
	if !startMinimizedToTray && focusExistingWindow(title) {
		return nil
	}

	// Transient frontend shell (when daemon/tray already owns :10809 and user clicked desktop icon)
	// opens the native WebView2 window directly without duplicating a second system tray icon.
	if isTransientFrontendShell && !startMinimizedToTray {
		return runSingleWebViewWindow(title, url, nil)
	}

	var (
		winMu      sync.Mutex
		activeWin  webview2.WebView
		winRunning bool
		exiting    bool
	)

	openOrFocusWindow := func() {
		winMu.Lock()
		if exiting {
			winMu.Unlock()
			return
		}
		if winRunning {
			winMu.Unlock()
			_ = focusExistingWindow(title)
			return
		}
		winRunning = true
		winMu.Unlock()

		go func() {
			_ = runSingleWebViewWindow(title, url, func(w webview2.WebView) {
				winMu.Lock()
				activeWin = w
				winMu.Unlock()
			})
			winMu.Lock()
			activeWin = nil
			winRunning = false
			winMu.Unlock()
		}()
	}

	iconReady := buildGUITrayICO(37, 99, 235)   // Blue: ready / standby
	iconOnline := buildGUITrayICO(16, 185, 129) // Emerald: mesh connected
	iconWarn := buildGUITrayICO(245, 158, 11)   // Amber: offline

	stopStatusCh := make(chan struct{})

	onReady := func() {
		systray.SetIcon(iconReady)
		systray.SetTitle("AetherMesh")
		systray.SetTooltip("AetherMesh · 正在启动...")

		mStatus := systray.AddMenuItem("状态：正在初始化...", "当前 Mesh 网络连接状态")
		mStatus.Disable()
		systray.AddSeparator()

		mOpen := systray.AddMenuItem("打开 AetherMesh", "打开或唤出主界面窗口")
		mBrowser := systray.AddMenuItem("在浏览器中打开", "使用系统默认浏览器打开控制台")
		systray.AddSeparator()
		mQuit := systray.AddMenuItem("退出 AetherMesh", "断开网络并完全退出")

		if !startMinimizedToTray {
			openOrFocusWindow()
		}

		go func() {
			updateStatus := func() {
				if guiTrayStatusProvider == nil {
					systray.SetIcon(iconOnline)
					mStatus.SetTitle("状态：已连接后台服务")
					systray.SetTooltip("AetherMesh · 已连接后台服务")
					return
				}
				connected, peers, _ := guiTrayStatusProvider()
				if connected {
					systray.SetIcon(iconOnline)
					mStatus.SetTitle(fmt.Sprintf("状态：在线 · %d 台设备", peers))
					systray.SetTooltip(fmt.Sprintf("AetherMesh · 在线 (%d 台设备)", peers))
				} else {
					systray.SetIcon(iconWarn)
					mStatus.SetTitle("状态：未连接（打开主界面配置）")
					systray.SetTooltip("AetherMesh · 未连接")
				}
			}
			updateStatus()
			ticker := time.NewTicker(3 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stopStatusCh:
					return
				case <-ticker.C:
					updateStatus()
				}
			}
		}()

		go func() {
			for {
				select {
				case <-mOpen.ClickedCh:
					openOrFocusWindow()
				case <-mBrowser.ClickedCh:
					openURLInDefaultBrowser(url)
				case <-mQuit.ClickedCh:
					winMu.Lock()
					exiting = true
					w := activeWin
					winMu.Unlock()
					if w != nil {
						w.Dispatch(func() { w.Terminate() })
					}
					systray.Quit()
					return
				}
			}
		}()
	}

	onExit := func() {
		select {
		case <-stopStatusCh:
		default:
			close(stopStatusCh)
		}
	}

	systray.Run(onReady, onExit)
	return nil
}

func runSingleWebViewWindow(title, url string, onCreated func(webview2.WebView)) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		AutoFocus: true,
		WindowOptions: webview2.WindowOptions{
			Title:  title,
			Width:  1180,
			Height: 760,
			Center: true,
		},
	})
	if w == nil {
		// Fallback to default browser if WebView2 runtime is missing on legacy Windows.
		openURLInDefaultBrowser(url)
		return nil
	}
	if onCreated != nil {
		onCreated(w)
	}
	defer w.Destroy()
	w.SetSize(1180, 760, webview2.HintNone)
	w.Navigate(url)
	w.Run()
	return nil
}

func replayDockAnimation() bool {
	return false
}

// buildGUITrayICO generates a crisp 16x16 32-bit BGRA Windows .ico in memory.
func buildGUITrayICO(r, g, b byte) []byte {
	const w, h = 16, 16
	const xorSize = w * h * 4
	const andRow = ((w + 31) / 32) * 4
	const andSize = andRow * h
	const bmpInfoSize = 40
	const imageSize = bmpInfoSize + xorSize + andSize
	const headerSize = 6 + 16

	buf := make([]byte, headerSize+imageSize)
	binary.LittleEndian.PutUint16(buf[0:2], 0)
	binary.LittleEndian.PutUint16(buf[2:4], 1)
	binary.LittleEndian.PutUint16(buf[4:6], 1)

	buf[6] = w
	buf[7] = h
	binary.LittleEndian.PutUint16(buf[10:12], 1)
	binary.LittleEndian.PutUint16(buf[12:14], 32)
	binary.LittleEndian.PutUint32(buf[14:18], imageSize)
	binary.LittleEndian.PutUint32(buf[18:22], headerSize)

	dib := buf[headerSize:]
	binary.LittleEndian.PutUint32(dib[0:4], bmpInfoSize)
	binary.LittleEndian.PutUint32(dib[4:8], w)
	binary.LittleEndian.PutUint32(dib[8:12], h*2)
	binary.LittleEndian.PutUint16(dib[12:14], 1)
	binary.LittleEndian.PutUint16(dib[14:16], 32)
	binary.LittleEndian.PutUint32(dib[20:24], xorSize+andSize)

	pixels := dib[bmpInfoSize : bmpInfoSize+xorSize]
	cx, cy := 7.5, 7.5
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			dx := float64(x) - cx
			dy := float64(y) - cy
			dist2 := dx*dx + dy*dy
			off := ((h - 1 - y)*w + x) * 4
			if dist2 <= 44.0 {
				cr, cg, cb := r, g, b
				if dist2 <= 10.0 {
					cr, cg, cb = 248, 252, 255
				} else if dist2 >= 36.0 {
					cr = byte(uint16(r) * 3 / 4)
					cg = byte(uint16(g) * 3 / 4)
					cb = byte(uint16(b) * 3 / 4)
				}
				pixels[off+0] = cb
				pixels[off+1] = cg
				pixels[off+2] = cr
				pixels[off+3] = 255
			}
		}
	}
	return buf
}
