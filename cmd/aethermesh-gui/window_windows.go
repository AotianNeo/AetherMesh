//go:build windows

package main

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"fyne.io/systray"
	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/pkg/edge"
)

//go:embed tray_icon_32.png
var embeddedTrayIconPNG []byte

var (
	winKernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procGetModuleHandleW              = winKernel32.NewProc("GetModuleHandleW")
	winUser32                         = syscall.NewLazyDLL("user32.dll")
	winShcore                         = syscall.NewLazyDLL("shcore.dll")
	winDwmapi                         = syscall.NewLazyDLL("dwmapi.dll")
	winGdi32                          = syscall.NewLazyDLL("gdi32.dll")
	winAdvapi32                       = syscall.NewLazyDLL("advapi32.dll")
	procFindWindowW                   = winUser32.NewProc("FindWindowW")
	procShowWindow                    = winUser32.NewProc("ShowWindow")
	procSetForegroundWin              = winUser32.NewProc("SetForegroundWindow")
	procSetProcessDpiAwarenessContext = winUser32.NewProc("SetProcessDpiAwarenessContext")
	procSetProcessDPIAware            = winUser32.NewProc("SetProcessDPIAware")
	procGetDpiForSystem               = winUser32.NewProc("GetDpiForSystem")
	procGetDpiForWindow               = winUser32.NewProc("GetDpiForWindow")
	procGetSystemMetrics              = winUser32.NewProc("GetSystemMetrics")
	procSystemParametersInfoW         = winUser32.NewProc("SystemParametersInfoW")
	procGetWindowRect                 = winUser32.NewProc("GetWindowRect")
	procGetClientRect                 = winUser32.NewProc("GetClientRect")
	procFillRect                      = winUser32.NewProc("FillRect")
	procSetWindowPos                  = winUser32.NewProc("SetWindowPos")
	procSetWindowLongPtrW             = winUser32.NewProc("SetWindowLongPtrW")
	procCallWindowProcW               = winUser32.NewProc("CallWindowProcW")
	procLoadImageW                    = winUser32.NewProc("LoadImageW")
	procLoadCursorW                   = winUser32.NewProc("LoadCursorW")
	procSetCursor                     = winUser32.NewProc("SetCursor")
	procGetCursorPos                  = winUser32.NewProc("GetCursorPos")
	procRegisterClassExW              = winUser32.NewProc("RegisterClassExW")
	procCreateWindowExW               = winUser32.NewProc("CreateWindowExW")
	procDestroyWindow                 = winUser32.NewProc("DestroyWindow")
	procDefWindowProcW                = winUser32.NewProc("DefWindowProcW")
	procSetLayeredWindowAttributes    = winUser32.NewProc("SetLayeredWindowAttributes")
	procSendMessageW                  = winUser32.NewProc("SendMessageW")
	procPostMessageW                  = winUser32.NewProc("PostMessageW")
	procReleaseCapture                = winUser32.NewProc("ReleaseCapture")
	procIsZoomed                      = winUser32.NewProc("IsZoomed")
	procGetSystemMetricsForDpi        = winUser32.NewProc("GetSystemMetricsForDpi")
	procSetWindowCompositionAttribute = winUser32.NewProc("SetWindowCompositionAttribute")
	procSetProcessDpiAwareness        = winShcore.NewProc("SetProcessDpiAwareness")
	procDwmExtendFrameIntoClientArea  = winDwmapi.NewProc("DwmExtendFrameIntoClientArea")
	procDwmSetWindowAttribute         = winDwmapi.NewProc("DwmSetWindowAttribute")
	procGetStockObject                = winGdi32.NewProc("GetStockObject")
	procRegGetValueW                  = winAdvapi32.NewProc("RegGetValueW")
)

const (
	swHide                    = 0
	swMaximize                = 3
	swMinimize                = 6
	swRestore                 = 9
	wsChild                   = 0x40000000
	wsVisible                 = 0x10000000
	wsClipSiblings            = 0x04000000
	wsExNoParentNotify        = 0x00000004
	wsExLayered               = 0x00080000
	lwaAlpha                  = 0x00000002
	csDblClks                 = 0x0008
	hwndTop                   = 0
	smCxScreen                = 0
	smCyScreen                = 1
	smCxIcon                  = 11
	smCyIcon                  = 12
	smCxSizeFrame             = 32
	smCySizeFrame             = 33
	smCxSmIcon                = 49
	smCySmIcon                = 50
	smCxPaddedBorder          = 92
	spiGetWorkArea            = 0x0030
	swpNoSize                 = 0x0001
	swpNoMove                 = 0x0002
	swpNoZOrder               = 0x0004
	swpNoActivate             = 0x0010
	swpFrameChanged           = 0x0020
	swpShowWindow             = 0x0040
	wmSize                    = 0x0005
	wmClose                   = 0x0010
	wmEraseBkgnd              = 0x0014
	wmSetCursor               = 0x0020
	wmWindowPosChanged        = 0x0047
	wmSetIcon                 = 0x0080
	wmNCDestroy               = 0x0082
	wmNCCalcSize              = 0x0083
	wmNCLButtonDown           = 0x00A1
	wmLButtonDown             = 0x0201
	wmLButtonDblClk           = 0x0203
	wmSizing                  = 0x0214
	wmEnterSizeMove           = 0x0231
	wmExitSizeMove            = 0x0232
	wmDPIChanged              = 0x02E0
	idcSizeNWSE               = 32642
	idcSizeNESW               = 32643
	idcSizeNS                 = 32645
	htCaption                 = 2
	htTop                     = 12
	htTopLeft                 = 13
	htTopRight                = 14
	imageIcon                 = 1
	lrShared                  = 0x8000
	iconSmall                 = 0
	iconBig                   = 1
	blackBrush                = 4
	dwmwaUseImmersiveDarkOld  = 19
	dwmwaUseImmersiveDarkMode = 20
	dwmwaWindowCornerPref     = 33
	dwmwcpRound               = 2
	dwmwaSystemBackdropType   = 38
	dwmwaMicaEffectLegacy     = 1029
	dwmsbtMainWindow          = 2 // Windows 11 Mica
	dwmsbtTransientWindow     = 3 // Windows 11 native real-time Acrylic backdrop
	wcaAccentPolicy           = 19
	accentEnableBlurBehind    = 3 // Windows 10 classic blur
	accentEnableAcrylicBlur   = 4 // Windows 10/11 Acrylic real-time blur-behind
	hkeyCurrentUser           = 0x80000001
	rrfRtRegDword             = 0x00000010
	gwlpWndProc               = ^uintptr(3) // -4
	dpiCtxPerMonitorV2        = ^uintptr(3) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (-4)
)

type winRect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

type ncCalcSizeParams struct {
	Rgrc  [3]winRect
	Lppos uintptr
}

type dwmMargins struct {
	CxLeftWidth    int32
	CxRightWidth   int32
	CyTopHeight    int32
	CyBottomHeight int32
}

type winAccentPolicy struct {
	AccentState   uint32
	AccentFlags   uint32
	GradientColor uint32 // ABGR
	AnimationId   uint32
}

type winCompositionAttribData struct {
	Attribute uint32
	Data      uintptr
	SizeOf    uintptr
}

const (
	winBackdropNone = iota
	winBackdropMica
	winBackdropWin10Acrylic
)

type winPoint struct {
	X int32
	Y int32
}

type winWndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

var (
	dpiSubclassOnce   sync.Once
	dpiSubclassCB     uintptr
	topResizeOnce     sync.Once
	topResizeCB       uintptr
	topResizeClassPtr *uint16
	dpiSubclassMu     sync.Mutex
	dpiPrevWndProcs   = make(map[uintptr]uintptr)
	micaWindows       = make(map[uintptr]int)
	framelessWins     = make(map[uintptr]bool)
	resizingTopCursor = make(map[uintptr]uintptr)
	topResizeOverlays = make(map[uintptr]uintptr) // parent hwnd -> child overlay hwnd
	topResizeParents  = make(map[uintptr]uintptr) // child overlay hwnd -> parent hwnd
	winWebViews       = make(map[uintptr]webview2.WebView)
	winMaxStates      = make(map[uintptr]int) // 0=unknown, 1=normal, 2=maximized
)

func loadStdCursor(id uintptr) uintptr {
	if procLoadCursorW.Find() != nil {
		return 0
	}
	h, _, _ := procLoadCursorW.Call(0, id)
	return h
}

func currentCursorLParam() (winPoint, uintptr) {
	var pt winPoint
	if procGetCursorPos.Find() == nil {
		_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	}
	lp := uintptr(uint16(int16(pt.X))) | (uintptr(uint16(int16(pt.Y))) << 16)
	return pt, lp
}

func topResizeHitForCursor(parentHwnd uintptr) (hit uintptr, cursorID uintptr, lParam uintptr) {
	pt, lp := currentCursorLParam()
	var rc winRect
	if r, _, _ := procGetWindowRect.Call(parentHwnd, uintptr(unsafe.Pointer(&rc))); r != 0 {
		dpi := getEffectiveWindowsDPI(parentHwnd)
		corner := int32(scaleLogicalPx(12, dpi))
		if pt.X <= rc.Left+corner {
			return htTopLeft, idcSizeNWSE, lp
		}
		if pt.X >= rc.Right-corner {
			return htTopRight, idcSizeNESW, lp
		}
	}
	return htTop, idcSizeNS, lp
}

func handleTopResizeOverlayWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	dpiSubclassMu.Lock()
	parent := topResizeParents[hwnd]
	dpiSubclassMu.Unlock()

	switch msg {
	case wmSetCursor:
		if parent != 0 {
			_, curID, _ := topResizeHitForCursor(parent)
			if hCur := loadStdCursor(curID); hCur != 0 {
				_, _, _ = procSetCursor.Call(hCur)
				return 1
			}
		}
	case wmLButtonDown:
		if parent != 0 && !isWindowMaximized(parent) {
			hit, curID, scrLP := topResizeHitForCursor(parent)
			dpiSubclassMu.Lock()
			resizingTopCursor[parent] = curID
			dpiSubclassMu.Unlock()
			if hCur := loadStdCursor(curID); hCur != 0 {
				_, _, _ = procSetCursor.Call(hCur)
			}
			_, _, _ = procReleaseCapture.Call()
			_, _, _ = procSendMessageW.Call(parent, wmNCLButtonDown, hit, scrLP)
			dpiSubclassMu.Lock()
			delete(resizingTopCursor, parent)
			dpiSubclassMu.Unlock()
			return 0
		}
	case wmLButtonDblClk:
		if parent != 0 {
			if isWindowMaximized(parent) {
				_, _, _ = procShowWindow.Call(parent, swRestore)
			} else {
				_, _, _ = procShowWindow.Call(parent, swMaximize)
			}
			return 0
		}
	case wmNCDestroy:
		dpiSubclassMu.Lock()
		delete(topResizeParents, hwnd)
		dpiSubclassMu.Unlock()
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return r
}

func createTopResizeOverlay(parentHwnd uintptr) uintptr {
	if parentHwnd == 0 || procRegisterClassExW.Find() != nil || procCreateWindowExW.Find() != nil {
		return 0
	}
	hInst, _, _ := procGetModuleHandleW.Call(0)
	topResizeOnce.Do(func() {
		topResizeCB = syscall.NewCallback(handleTopResizeOverlayWndProc)
		topResizeClassPtr, _ = syscall.UTF16PtrFromString("AetherTopResizeStrip")
		br, _, _ := procGetStockObject.Call(blackBrush)
		wc := winWndClassExW{
			CbSize:        uint32(unsafe.Sizeof(winWndClassExW{})),
			Style:         csDblClks,
			LpfnWndProc:   topResizeCB,
			HInstance:     hInst,
			HCursor:       loadStdCursor(idcSizeNS),
			HbrBackground: br,
			LpszClassName: topResizeClassPtr,
		}
		_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	})
	if topResizeClassPtr == nil {
		return 0
	}
	child, _, _ := procCreateWindowExW.Call(
		wsExLayered|wsExNoParentNotify,
		uintptr(unsafe.Pointer(topResizeClassPtr)),
		0,
		wsChild|wsVisible|wsClipSiblings,
		0, 0, 100, 6,
		parentHwnd,
		0,
		hInst,
		0,
	)
	if child == 0 {
		return 0
	}
	// Alpha=1 (0.39% opacity): visually imperceptible while keeping 100% native Win32 mouse hit-testing.
	if procSetLayeredWindowAttributes.Find() == nil {
		_, _, _ = procSetLayeredWindowAttributes.Call(child, 0, 1, lwaAlpha)
	}
	dpiSubclassMu.Lock()
	topResizeOverlays[parentHwnd] = child
	topResizeParents[child] = parentHwnd
	dpiSubclassMu.Unlock()
	layoutTopResizeOverlay(parentHwnd)
	return child
}

func layoutTopResizeOverlay(parentHwnd uintptr) {
	dpiSubclassMu.Lock()
	child := topResizeOverlays[parentHwnd]
	dpiSubclassMu.Unlock()
	if child == 0 {
		return
	}
	if isWindowMaximized(parentHwnd) {
		_, _, _ = procShowWindow.Call(child, swHide)
		return
	}
	var rc winRect
	if r, _, _ := procGetClientRect.Call(parentHwnd, uintptr(unsafe.Pointer(&rc))); r == 0 {
		return
	}
	w := rc.Right - rc.Left
	if w <= 0 {
		return
	}
	dpi := getEffectiveWindowsDPI(parentHwnd)
	topH := int32(scaleLogicalPx(5, dpi))
	if topH < 5 {
		topH = 5
	}
	_, _, _ = procSetWindowPos.Call(
		child,
		hwndTop,
		0, 0, uintptr(w), uintptr(topH),
		swpNoActivate|swpShowWindow,
	)
}

func init() {
	enableWindowsHiDPI()
}

// enableWindowsHiDPI opts the process into Per-Monitor V2 DPI awareness before any
// Win32 window, system tray icon, or WebView2 controller is created.
func enableWindowsHiDPI() {
	if procSetProcessDpiAwarenessContext.Find() == nil {
		if r, _, _ := procSetProcessDpiAwarenessContext.Call(dpiCtxPerMonitorV2); r != 0 {
			return
		}
	}
	if procSetProcessDpiAwareness.Find() == nil {
		const processPerMonitorDPIAware = 2
		r, _, _ := procSetProcessDpiAwareness.Call(processPerMonitorDPIAware)
		if r == 0 || r == 0x80070005 { // S_OK or E_ACCESSDENIED (already set)
			return
		}
	}
	if procSetProcessDPIAware.Find() == nil {
		_, _, _ = procSetProcessDPIAware.Call()
	}
}

func getEffectiveWindowsDPI(hwnd uintptr) uint {
	if hwnd != 0 && procGetDpiForWindow.Find() == nil {
		if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 96 && d <= 480 {
			return uint(d)
		}
	}
	if procGetDpiForSystem.Find() == nil {
		if d, _, _ := procGetDpiForSystem.Call(); d >= 96 && d <= 480 {
			return uint(d)
		}
	}
	return 96
}

func scaleLogicalPx(logical, dpi uint) uint {
	return (logical*dpi + 48) / 96
}

func getPrimaryWorkArea() winRect {
	var rc winRect
	if procSystemParametersInfoW.Find() == nil {
		if r, _, _ := procSystemParametersInfoW.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&rc)), 0); r != 0 {
			if rc.Right > rc.Left && rc.Bottom > rc.Top {
				return rc
			}
		}
	}
	sw, _, _ := procGetSystemMetrics.Call(smCxScreen)
	sh, _, _ := procGetSystemMetrics.Call(smCyScreen)
	if sw == 0 {
		sw = 1920
	}
	if sh == 0 {
		sh = 1080
	}
	return winRect{Left: 0, Top: 0, Right: int32(sw), Bottom: int32(sh)}
}

func computeInitialWindowSize(logicalW, logicalH uint) (uint, uint) {
	dpi := getEffectiveWindowsDPI(0)
	physW := scaleLogicalPx(logicalW, dpi)
	physH := scaleLogicalPx(logicalH, dpi)

	wa := getPrimaryWorkArea()
	maxW := uint(float64(wa.Right-wa.Left) * 0.92)
	maxH := uint(float64(wa.Bottom-wa.Top) * 0.92)
	if maxW > 640 && physW > maxW {
		physW = maxW
	}
	if maxH > 480 && physH > maxH {
		physH = maxH
	}
	return physW, physH
}

func centerWindowInWorkArea(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	var cur winRect
	if r, _, _ := procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&cur))); r == 0 {
		return
	}
	w := cur.Right - cur.Left
	h := cur.Bottom - cur.Top
	wa := getPrimaryWorkArea()
	x := wa.Left + ((wa.Right-wa.Left)-w)/2
	y := wa.Top + ((wa.Bottom-wa.Top)-h)/2
	if x < wa.Left {
		x = wa.Left
	}
	if y < wa.Top {
		y = wa.Top
	}
	_, _, _ = procSetWindowPos.Call(hwnd, 0, uintptr(x), uintptr(y), 0, 0, swpNoSize|swpNoZOrder|swpNoActivate)
}

func getWindowMetricForDPI(idx int, dpi uint) int32 {
	if procGetSystemMetricsForDpi.Find() == nil {
		v, _, _ := procGetSystemMetricsForDpi.Call(uintptr(idx), uintptr(dpi))
		return int32(v)
	}
	v, _, _ := procGetSystemMetrics.Call(uintptr(idx))
	return int32(v)
}

func isWindowMaximized(hwnd uintptr) bool {
	if hwnd == 0 || procIsZoomed.Find() != nil {
		return false
	}
	r, _, _ := procIsZoomed.Call(hwnd)
	return r != 0
}

func handleDPISubclassWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	dpiSubclassMu.Lock()
	prev := dpiPrevWndProcs[hwnd]
	backdropKind := micaWindows[hwnd]
	isFrameless := framelessWins[hwnd]
	resizeCurID := resizingTopCursor[hwnd]
	wv := winWebViews[hwnd]
	dpiSubclassMu.Unlock()

	if resizeCurID != 0 {
		if msg == wmSetCursor {
			if hCur := loadStdCursor(resizeCurID); hCur != 0 {
				_, _, _ = procSetCursor.Call(hCur)
				return 1
			}
		} else if msg == wmEnterSizeMove || msg == wmSizing {
			if hCur := loadStdCursor(resizeCurID); hCur != 0 {
				_, _, _ = procSetCursor.Call(hCur)
			}
		} else if msg == wmExitSizeMove {
			dpiSubclassMu.Lock()
			delete(resizingTopCursor, hwnd)
			dpiSubclassMu.Unlock()
		}
	}

	if msg == wmNCCalcSize && isFrameless && wParam != 0 && lParam != 0 {
		// Remove the standard Windows title bar while keeping native outer resize borders,
		// DWM drop shadow, Win11 rounded corners, and Aero Snap behavior.
		nc := (*ncCalcSizeParams)(unsafe.Pointer(lParam))
		dpi := getEffectiveWindowsDPI(hwnd)
		pad := getWindowMetricForDPI(smCxPaddedBorder, dpi)
		frameX := getWindowMetricForDPI(smCxSizeFrame, dpi) + pad
		frameY := getWindowMetricForDPI(smCySizeFrame, dpi) + pad
		if isWindowMaximized(hwnd) {
			nc.Rgrc[0].Left += frameX
			nc.Rgrc[0].Right -= frameX
			nc.Rgrc[0].Top += frameY
			nc.Rgrc[0].Bottom -= frameY
		} else {
			nc.Rgrc[0].Left += frameX
			nc.Rgrc[0].Right -= frameX
			nc.Rgrc[0].Bottom -= frameY
		}
		return 0
	}

	if msg == wmEraseBkgnd && backdropKind != winBackdropNone && wParam != 0 {
		if procGetClientRect.Find() == nil && procFillRect.Find() == nil && procGetStockObject.Find() == nil {
			var rc winRect
			if r, _, _ := procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc))); r != 0 {
				if br, _, _ := procGetStockObject.Call(blackBrush); br != 0 {
					_, _, _ = procFillRect.Call(wParam, uintptr(unsafe.Pointer(&rc)), br)
					return 1
				}
			}
		}
	}

	if msg == wmDPIChanged && lParam != 0 {
		rc := (*winRect)(unsafe.Pointer(lParam))
		w := rc.Right - rc.Left
		h := rc.Bottom - rc.Top
		if w > 0 && h > 0 {
			_, _, _ = procSetWindowPos.Call(
				hwnd, 0,
				uintptr(rc.Left), uintptr(rc.Top), uintptr(w), uintptr(h),
				swpNoZOrder|swpNoActivate,
			)
		}
		return 0
	}

	var ret uintptr
	if prev != 0 {
		ret, _, _ = procCallWindowProcW.Call(prev, hwnd, msg, wParam, lParam)
	}
	if (msg == wmSize || msg == wmWindowPosChanged) && isFrameless {
		layoutTopResizeOverlay(hwnd)
	}
	if msg == wmEnterSizeMove && wv != nil {
		wv.Eval("document.documentElement.dataset.resizing='1';")
	} else if msg == wmExitSizeMove && wv != nil {
		wv.Eval("delete document.documentElement.dataset.resizing;")
	}
	if msg == wmSize && isFrameless && wv != nil {
		wantState := 1
		if isWindowMaximized(hwnd) {
			wantState = 2
		}
		dpiSubclassMu.Lock()
		prevState := winMaxStates[hwnd]
		if prevState != wantState {
			winMaxStates[hwnd] = wantState
		}
		dpiSubclassMu.Unlock()
		if prevState != wantState {
			if wantState == 2 {
				wv.Eval("window.__aetherOnWinMaxChange && window.__aetherOnWinMaxChange(true);")
			} else {
				wv.Eval("window.__aetherOnWinMaxChange && window.__aetherOnWinMaxChange(false);")
			}
		}
	}
	if msg == wmNCDestroy {
		dpiSubclassMu.Lock()
		child := topResizeOverlays[hwnd]
		delete(topResizeOverlays, hwnd)
		if child != 0 {
			delete(topResizeParents, child)
		}
		delete(dpiPrevWndProcs, hwnd)
		delete(micaWindows, hwnd)
		delete(framelessWins, hwnd)
		delete(resizingTopCursor, hwnd)
		delete(winWebViews, hwnd)
		delete(winMaxStates, hwnd)
		dpiSubclassMu.Unlock()
	}
	return ret
}

func isWindowsSystemDarkTheme() bool {
	if procRegGetValueW.Find() != nil {
		return false
	}
	subKey, err := syscall.UTF16PtrFromString(`Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`)
	if err != nil {
		return false
	}
	valName, err := syscall.UTF16PtrFromString(`AppsUseLightTheme`)
	if err != nil {
		return false
	}
	var val uint32 = 1
	cbData := uint32(unsafe.Sizeof(val))
	r, _, _ := procRegGetValueW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(subKey)),
		uintptr(unsafe.Pointer(valName)),
		rrfRtRegDword,
		0,
		uintptr(unsafe.Pointer(&val)),
		uintptr(unsafe.Pointer(&cbData)),
	)
	if r != 0 {
		return false
	}
	return val == 0
}

func applyWindowsImmersiveDarkMode(hwnd uintptr, dark bool) {
	if hwnd == 0 || procDwmSetWindowAttribute.Find() != nil {
		return
	}
	var v int32
	if dark {
		v = 1
	}
	r, _, _ := procDwmSetWindowAttribute.Call(hwnd, dwmwaUseImmersiveDarkMode, uintptr(unsafe.Pointer(&v)), unsafe.Sizeof(v))
	if r != 0 {
		_, _, _ = procDwmSetWindowAttribute.Call(hwnd, dwmwaUseImmersiveDarkOld, uintptr(unsafe.Pointer(&v)), unsafe.Sizeof(v))
	}
}

func applyWin10AcrylicBackdrop(hwnd uintptr, dark bool) bool {
	if hwnd == 0 || procSetWindowCompositionAttribute.Find() != nil {
		return false
	}
	// ABGR tint: vivid frosted translucent Acrylic (reveals real windows & wallpaper behind sidebar).
	tint := uint32(0x7CFBF6F3) // Light: A=0x7C (~49%), B=0xFB, G=0xF6, R=0xF3
	if dark {
		tint = uint32(0x8E201610) // Dark: A=0x8E (~56%), B=0x20, G=0x16, R=0x10
	}
	policy := winAccentPolicy{
		AccentState:   accentEnableAcrylicBlur,
		AccentFlags:   2,
		GradientColor: tint,
	}
	data := winCompositionAttribData{
		Attribute: wcaAccentPolicy,
		Data:      uintptr(unsafe.Pointer(&policy)),
		SizeOf:    unsafe.Sizeof(policy),
	}
	if r, _, _ := procSetWindowCompositionAttribute.Call(hwnd, uintptr(unsafe.Pointer(&data))); r != 0 {
		return true
	}
	// Older Windows 10 (pre-1803): fallback to classic DWM BlurBehind.
	policy.AccentState = accentEnableBlurBehind
	policy.GradientColor = 0
	if r, _, _ := procSetWindowCompositionAttribute.Call(hwnd, uintptr(unsafe.Pointer(&data))); r != 0 {
		return true
	}
	return false
}

// enableWindowsBackdrop enables native Windows 11 Mica (22H2+/26H1 DWMSBT_MAINWINDOW,
// 21H2 DWMWA_MICA_EFFECT) and falls back to Windows 10 Acrylic blur-behind via
// SetWindowCompositionAttribute.
func enableWindowsBackdrop(hwnd uintptr, dark bool) int {
	if hwnd == 0 || procDwmExtendFrameIntoClientArea.Find() != nil {
		return winBackdropNone
	}
	applyWindowsImmersiveDarkMode(hwnd, dark)

	// Enable Win11 native rounded corners cleanly for frameless windows (ignored on Win10).
	if procDwmSetWindowAttribute.Find() == nil {
		cornerPref := int32(dwmwcpRound)
		_, _, _ = procDwmSetWindowAttribute.Call(hwnd, dwmwaWindowCornerPref, uintptr(unsafe.Pointer(&cornerPref)), unsafe.Sizeof(cornerPref))
	}

	// Extend DWM glass frame across the entire client area so transparent WebView2 pixels reveal Mica/Acrylic.
	margins := dwmMargins{-1, -1, -1, -1}
	if hr, _, _ := procDwmExtendFrameIntoClientArea.Call(hwnd, uintptr(unsafe.Pointer(&margins))); hr != 0 {
		return winBackdropNone
	}

	// Windows 11 22H2+ / 26H1: native Mica (DWMSBT_MAINWINDOW = 2), fallback to Win11 21H2 legacy Mica.
	if procDwmSetWindowAttribute.Find() == nil {
		backdrop := int32(dwmsbtMainWindow)
		if hr, _, _ := procDwmSetWindowAttribute.Call(hwnd, dwmwaSystemBackdropType, uintptr(unsafe.Pointer(&backdrop)), unsafe.Sizeof(backdrop)); hr == 0 {
			return winBackdropMica
		}
		legacyMica := int32(1)
		if hr, _, _ := procDwmSetWindowAttribute.Call(hwnd, dwmwaMicaEffectLegacy, uintptr(unsafe.Pointer(&legacyMica)), unsafe.Sizeof(legacyMica)); hr == 0 {
			return winBackdropMica
		}
	}

	// Windows 10 (1803–22H2): native SetWindowCompositionAttribute Acrylic blur-behind.
	if applyWin10AcrylicBackdrop(hwnd, dark) {
		return winBackdropWin10Acrylic
	}
	return winBackdropNone
}

func getChromiumFromWebView(w webview2.WebView) *edge.Chromium {
	if w == nil {
		return nil
	}
	rv := reflect.ValueOf(w)
	if rv.Kind() != reflect.Ptr || rv.IsNil() {
		return nil
	}
	f := rv.Elem().FieldByName("browser")
	if !f.IsValid() || !f.CanAddr() {
		return nil
	}
	raw := reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Interface()
	ch, ok := raw.(*edge.Chromium)
	if !ok {
		return nil
	}
	return ch
}

// setWebView2TransparentBackground configures WebView2 Controller2 default background to ARGB(0,0,0,0)
// so CSS transparent regions (the full-height left sidebar) composite directly over Windows Mica/Acrylic.
// Note: go-webview2's PutDefaultBackgroundColor checks GetLastError() instead of COM HRESULT r1,
// so a stale thread error can cause a false error return even when HRESULT == S_OK; we invoke it
// alongside WEBVIEW2_DEFAULT_BACKGROUND_COLOR=00000000 and treat a live Controller2 as ready.
func setWebView2TransparentBackground(w webview2.WebView) bool {
	ch := getChromiumFromWebView(w)
	if ch == nil {
		return false
	}
	ctrl := ch.GetController()
	if ctrl == nil {
		return false
	}
	ctrl2 := ctrl.GetICoreWebView2Controller2()
	if ctrl2 == nil {
		return false
	}
	_ = ctrl2.PutDefaultBackgroundColor(edge.COREWEBVIEW2_COLOR{A: 0, R: 0, G: 0, B: 0})
	return true
}

// enableWebView2NonClientRegionSupport queries ICoreWebView2Settings9 and calls
// put_IsNonClientRegionSupportEnabled(TRUE) before navigation so WebView2 natively
// processes CSS app-region: drag / no-drag in the browser compositor (zero JS drag
// latency, zero pixel dead-zone, native HTCAPTION dragging, double-click maximize,
// right-click system menu, and Windows 11 Aero Snap).
func enableWebView2NonClientRegionSupport(w webview2.WebView) bool {
	ch := getChromiumFromWebView(w)
	if ch == nil {
		return false
	}
	// go-webview2's GetSettings() checks GetLastError() instead of HRESULT r1, so
	// trust the returned non-nil COM pointer directly and validate via HRESULT below.
	settings, _ := ch.GetSettings()
	if settings == nil {
		return false
	}
	basePtr := uintptr(unsafe.Pointer(settings))
	vtbl := *(*[3]uintptr)(unsafe.Pointer(*(*uintptr)(unsafe.Pointer(basePtr))))
	if vtbl[0] == 0 {
		return false
	}
	// IID_ICoreWebView2Settings9 = {0528A73B-E92D-49F4-927A-E547DDDAA37D}
	iid := edge.NewGUID("{0528A73B-E92D-49F4-927A-E547DDDAA37D}")
	var s9Ptr uintptr
	hr, _, _ := syscall.SyscallN(vtbl[0], basePtr, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&s9Ptr)))
	if hr != 0 || s9Ptr == 0 {
		return false
	}
	s9Vtbl := *(*[39]uintptr)(unsafe.Pointer(*(*uintptr)(unsafe.Pointer(s9Ptr))))
	defer func() {
		if s9Vtbl[2] != 0 {
			_, _, _ = syscall.SyscallN(s9Vtbl[2], s9Ptr) // IUnknown::Release
		}
	}()
	getFn := s9Vtbl[37] // get_IsNonClientRegionSupportEnabled
	putFn := s9Vtbl[38] // put_IsNonClientRegionSupportEnabled
	if getFn == 0 || putFn == 0 {
		return false
	}
	var val int32
	if hr, _, _ := syscall.SyscallN(getFn, s9Ptr, uintptr(unsafe.Pointer(&val))); hr != 0 {
		return false
	}
	if hr, _, _ := syscall.SyscallN(putFn, s9Ptr, 1); hr != 0 {
		return false
	}
	val = 0
	if hr, _, _ := syscall.SyscallN(getFn, s9Ptr, uintptr(unsafe.Pointer(&val))); hr != 0 || val == 0 {
		return false
	}
	return true
}

func installDPISubclass(hwnd uintptr) {
	if hwnd == 0 || procSetWindowLongPtrW.Find() != nil || procCallWindowProcW.Find() != nil {
		return
	}
	dpiSubclassOnce.Do(func() {
		dpiSubclassCB = syscall.NewCallback(handleDPISubclassWndProc)
	})
	prev, _, _ := procSetWindowLongPtrW.Call(hwnd, gwlpWndProc, dpiSubclassCB)
	if prev != 0 && prev != dpiSubclassCB {
		dpiSubclassMu.Lock()
		dpiPrevWndProcs[hwnd] = prev
		dpiSubclassMu.Unlock()
	}
}

func windowsWebView2DataPath() string {
	if dir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(dir) != "" {
		p := filepath.Join(dir, "AetherMesh", "WebView2")
		_ = os.MkdirAll(p, 0o700)
		return p
	}
	p := filepath.Join(os.TempDir(), "AetherMesh-WebView2")
	_ = os.MkdirAll(p, 0o700)
	return p
}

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
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: winCreateNoWindow,
	}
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
		systray.SetTooltip("AetherMesh · 左键打开主界面，右键菜单")
		systray.SetOnTapped(func() {
			openOrFocusWindow()
		})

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

func applyWindowAppIcons(hwnd uintptr) {
	if hwnd == 0 || procLoadImageW.Find() != nil || procSendMessageW.Find() != nil {
		return
	}
	hInst, _, _ := procGetModuleHandleW.Call(0)
	if hInst == 0 {
		return
	}
	bigW, _, _ := procGetSystemMetrics.Call(smCxIcon)
	bigH, _, _ := procGetSystemMetrics.Call(smCyIcon)
	if bigW == 0 {
		bigW, bigH = 32, 32
	}
	smW, _, _ := procGetSystemMetrics.Call(smCxSmIcon)
	smH, _, _ := procGetSystemMetrics.Call(smCySmIcon)
	if smW == 0 {
		smW, smH = 16, 16
	}
	if hBig, _, _ := procLoadImageW.Call(hInst, 1, imageIcon, bigW, bigH, lrShared); hBig != 0 {
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconBig, hBig)
	}
	if hSm, _, _ := procLoadImageW.Call(hInst, 1, imageIcon, smW, smH, lrShared); hSm != 0 {
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, hSm)
	}
}

func runSingleWebViewWindow(title, url string, onCreated func(webview2.WebView)) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Force transparent WebView2 default background from frame 0 before controller creation.
	_ = os.Setenv("WEBVIEW2_DEFAULT_BACKGROUND_COLOR", "00000000")

	initW, initH := computeInitialWindowSize(1180, 760)
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		AutoFocus: true,
		DataPath:  windowsWebView2DataPath(),
		WindowOptions: webview2.WindowOptions{
			Title:  title,
			Width:  initW,
			Height: initH,
			IconId: 1,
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

	hwnd := uintptr(w.Window())
	applyWindowAppIcons(hwnd)
	installDPISubclass(hwnd)

	// Enable frameless custom titlebar + full-height real-time Acrylic translucent left sidebar
	// (Win10 Settings aesthetic on both Win11 and Win10).
	initialDark := isWindowsSystemDarkTheme()
	backdropKind := enableWindowsBackdrop(hwnd, initialDark)
	transparentOK := setWebView2TransparentBackground(w)
	nativeDragOK := enableWebView2NonClientRegionSupport(w)
	dpiSubclassMu.Lock()
	framelessWins[hwnd] = true
	winWebViews[hwnd] = w
	if backdropKind != winBackdropNone && transparentOK {
		micaWindows[hwnd] = backdropKind
	}
	dpiSubclassMu.Unlock()

	// Trigger immediate WM_NCCALCSIZE recalculation so the native white title bar disappears before first paint.
	_, _, _ = procSetWindowPos.Call(hwnd, 0, 0, 0, 0, 0, swpFrameChanged|swpNoMove|swpNoSize|swpNoZOrder|swpNoActivate)
	createTopResizeOverlay(hwnd)

	acrylicOK := backdropKind != winBackdropNone && transparentOK
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		logPath := filepath.Join(dir, "AetherMesh", "window.log")
		_ = os.MkdirAll(filepath.Dir(logPath), 0o700)
		_ = os.WriteFile(logPath, []byte(fmt.Sprintf("%s hwnd=0x%x dark=%v backdropKind=%d transparentOK=%v acrylicOK=%v nativeDragOK=%v\n",
			time.Now().Format(time.RFC3339), hwnd, initialDark, backdropKind, transparentOK, acrylicOK, nativeDragOK)), 0o600)
	}

	// Note: In WebView2 AddScriptToExecuteOnDocumentCreated runs BEFORE <html> is parsed,
	// so document.documentElement is null at top-level. Never touch document.documentElement
	// unconditionally here; set flags on window + apply via DOMContentLoaded + query params.
	initJS := fmt.Sprintf(`(function(){
  window.__AETHER_WIN_FRAMELESS = true;
  window.__AETHER_WIN_ACRYLIC = %v;
  window.__AETHER_WIN_NATIVE_DRAG = %v;
  function applyWinFlags(){
    if (!document.documentElement) return;
    document.documentElement.dataset.winFrameless = '1';
    if (window.__AETHER_WIN_ACRYLIC) {
      document.documentElement.dataset.winMica = '1';
    }
  }
  applyWinFlags();
  document.addEventListener('readystatechange', applyWinFlags);
  document.addEventListener('DOMContentLoaded', applyWinFlags);
  if (!window.__AETHER_WIN_NATIVE_DRAG && !window.__aetherWinDragBound) {
    window.__aetherWinDragBound = true;
    var noDragSel = 'button,a,input,select,textarea,label,summary,[role="button"],[contenteditable="true"],.btn,.icon-btn,.pill-btn,.pill-switch-btn,.nav-btn,.nav-item,.peer-list,.peer-item,.peer-card,.brand-icon-wrap,.chip,.pty-tab,.tab-btn,.win-cap-btn,canvas,.xterm';
    var dragPending = null;
    var lastMaxTs = 0;

    function isInDragZone(e) {
      var t = e.target;
      var el = (t && t.nodeType === 1) ? t : (t && t.parentElement);
      if (el && el.closest && el.closest(noDragSel)) return false;
      if (el && el.closest && el.closest('.uu-overlay, .modal-backdrop, .onboarding-layer, .win-caption-controls')) return false;
      if (e.clientY <= 36) return true;
      return Boolean(el && el.closest && el.closest('.topbar, .brand, .sec-title, .sidebar'));
    }

    function triggerMaxToggle() {
      var now = Date.now();
      if (now - lastMaxTs < 200) return;
      lastMaxTs = now;
      dragPending = null;
      window.__aetherWinMax && window.__aetherWinMax();
    }

    document.addEventListener('dblclick', function(e) {
      if (e.button !== 0 || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;
      if (!isInDragZone(e)) return;
      e.preventDefault();
      triggerMaxToggle();
    }, true);

    document.addEventListener('mousedown', function(e) {
      if (e.button !== 0 || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;
      if (!isInDragZone(e)) return;
      if (e.detail >= 2) {
        e.preventDefault();
        triggerMaxToggle();
        return;
      }
      dragPending = { x: e.clientX, y: e.clientY };
    }, true);

    document.addEventListener('mousemove', function(e) {
      if (!dragPending) return;
      if ((e.buttons & 1) === 0) {
        dragPending = null;
        return;
      }
      var dx = e.clientX - dragPending.x;
      var dy = e.clientY - dragPending.y;
      if (dx*dx + dy*dy >= 36) {
        dragPending = null;
        window.__aetherWinDrag && window.__aetherWinDrag();
      }
    }, true);

    document.addEventListener('mouseup', function() {
      dragPending = null;
    }, true);
    window.addEventListener('blur', function() {
      dragPending = null;
    });
  }
})();`, acrylicOK, nativeDragOK)
	w.Init(initJS)

	// Also append query flags so app.js applies frameless + acrylic attributes synchronously even on cached/reloaded pages.
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	navURL := url + sep + "win_frameless=1"
	if acrylicOK {
		navURL += "&win_acrylic=1"
	}

	_ = w.Bind("__aetherWinDrag", func() {
		w.Dispatch(func() {
			_, scrLP := currentCursorLParam()
			_, _, _ = procReleaseCapture.Call()
			_, _, _ = procSendMessageW.Call(hwnd, wmNCLButtonDown, htCaption, scrLP)
		})
	})
	_ = w.Bind("__aetherWinMin", func() {
		w.Dispatch(func() {
			_, _, _ = procShowWindow.Call(hwnd, swMinimize)
		})
	})
	_ = w.Bind("__aetherWinMax", func() {
		w.Dispatch(func() {
			if isWindowMaximized(hwnd) {
				_, _, _ = procShowWindow.Call(hwnd, swRestore)
			} else {
				_, _, _ = procShowWindow.Call(hwnd, swMaximize)
			}
		})
	})
	_ = w.Bind("__aetherWinClose", func() {
		w.Dispatch(func() {
			_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
		})
	})
	_ = w.Bind("__aetherSetWinTheme", func(theme string) {
		t := strings.ToLower(strings.TrimSpace(theme))
		dark := initialDark
		if t == "dark" {
			dark = true
		} else if t == "light" {
			dark = false
		} else {
			dark = isWindowsSystemDarkTheme()
		}
		w.Dispatch(func() {
			applyWindowsImmersiveDarkMode(hwnd, dark)
			if backdropKind == winBackdropWin10Acrylic {
				applyWin10AcrylicBackdrop(hwnd, dark)
			}
		})
	})
	// Recompute exact physical size for the window's actual monitor DPI (important on multi-monitor setups).
	winDPI := getEffectiveWindowsDPI(hwnd)
	finalW := scaleLogicalPx(1180, winDPI)
	finalH := scaleLogicalPx(760, winDPI)
	wa := getPrimaryWorkArea()
	if maxW := uint(float64(wa.Right-wa.Left) * 0.92); maxW > 640 && finalW > maxW {
		finalW = maxW
	}
	if maxH := uint(float64(wa.Bottom-wa.Top) * 0.92); maxH > 480 && finalH > maxH {
		finalH = maxH
	}
	w.SetSize(int(finalW), int(finalH), webview2.HintNone)
	centerWindowInWorkArea(hwnd)
	layoutTopResizeOverlay(hwnd)
	w.Navigate(navURL)
	w.Run()
	return nil
}

func replayDockAnimation() bool {
	return false
}

// buildGUITrayICO generates a crisp 32x32 32-bit BGRA Windows .ico from the real
// AetherMesh prism logo with a subtle status indicator dot in the bottom-right corner.
func buildGUITrayICO(r, g, b byte) []byte {
	const w, h = 32, 32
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
	andMask := dib[bmpInfoSize+xorSize:]

	baseImg, err := png.Decode(bytes.NewReader(embeddedTrayIconPNG))
	if err == nil && baseImg.Bounds().Dx() == w && baseImg.Bounds().Dy() == h {
		sb := baseImg.Bounds()
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				pr, pg, pb, pa := baseImg.At(sb.Min.X+x, sb.Min.Y+y).RGBA()
				a := byte(pa >> 8)
				var cr, cg, cb byte
				if a > 0 {
					cr = byte((pr * 255) / pa)
					cg = byte((pg * 255) / pa)
					cb = byte((pb * 255) / pa)
				}
				// Overlay a crisp status dot (with subtle dark halo) at bottom-right (25.5, 25.5).
				dx := float64(x) - 25.5
				dy := float64(y) - 25.5
				d2 := dx*dx + dy*dy
				if d2 <= 25.0 {
					if d2 <= 14.5 {
						cr, cg, cb, a = r, g, b, 255
					} else {
						cr, cg, cb, a = 15, 23, 42, 240
					}
				}
				dstY := h - 1 - y
				off := (dstY*w + x) * 4
				pixels[off+0] = cb
				pixels[off+1] = cg
				pixels[off+2] = cr
				pixels[off+3] = a
				if a < 16 {
					andMask[dstY*andRow+x/8] |= 1 << (7 - uint(x%8))
				}
			}
		}
		return buf
	}

	cx, cy := 15.5, 15.5
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			dx := float64(x) - cx
			dy := float64(y) - cy
			dist2 := dx*dx + dy*dy
			off := ((h-1-y)*w + x) * 4
			if dist2 <= 182.0 {
				cr, cg, cb := r, g, b
				if dist2 <= 42.0 {
					cr, cg, cb = 248, 252, 255
				} else if dist2 >= 148.0 {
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
