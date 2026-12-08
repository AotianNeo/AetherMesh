//go:build windows && !router

package desktop

import (
	"fmt"
	"image"
	"syscall"
	"unsafe"
)

var (
	modUser32               = syscall.NewLazyDLL("user32.dll")
	modGdi32                = syscall.NewLazyDLL("gdi32.dll")
	modKernel32             = syscall.NewLazyDLL("kernel32.dll")
	procGetSystemMetrics    = modUser32.NewProc("GetSystemMetrics")
	procGetDC               = modUser32.NewProc("GetDC")
	procReleaseDC           = modUser32.NewProc("ReleaseDC")
	procGetCursorInfo       = modUser32.NewProc("GetCursorInfo")
	procGetIconInfo         = modUser32.NewProc("GetIconInfo")
	procDrawIconEx          = modUser32.NewProc("DrawIconEx")
	procCreateCompatibleDC  = modGdi32.NewProc("CreateCompatibleDC")
	procDeleteDC            = modGdi32.NewProc("DeleteDC")
	procCreateCompatibleBmp = modGdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject        = modGdi32.NewProc("SelectObject")
	procDeleteObject        = modGdi32.NewProc("DeleteObject")
	procBitBlt              = modGdi32.NewProc("BitBlt")
	procGetDIBits           = modGdi32.NewProc("GetDIBits")
)

const (
	smCxScreen    = 0
	smCyScreen    = 1
	srcCopy       = 0x00CC0020
	diRGB         = 0
	cursorShowing = 0x00000001
	diNormal      = 0x0003
)

type winPoint struct {
	X int32
	Y int32
}

type cursorInfo struct {
	CbSize      uint32
	Flags       uint32
	HCursor     uintptr
	PtScreenPos winPoint
}

type iconInfo struct {
	FIcon    uint32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

func capturePlatformScreen(maxWidth, quality int, showCursor bool) ([]byte, int, int, error) {
	wRet, _, _ := procGetSystemMetrics.Call(smCxScreen)
	hRet, _, _ := procGetSystemMetrics.Call(smCyScreen)
	w, h := int(wRet), int(hRet)
	if w <= 0 || h <= 0 || w > 16384 || h > 16384 {
		return nil, 0, 0, fmt.Errorf("invalid screen dimensions %dx%d", w, h)
	}

	hdcScreen, _, err := procGetDC.Call(0)
	if hdcScreen == 0 {
		return nil, 0, 0, fmt.Errorf("GetDC failed: %v", err)
	}
	defer procReleaseDC.Call(0, hdcScreen)

	hdcMem, _, err := procCreateCompatibleDC.Call(hdcScreen)
	if hdcMem == 0 {
		return nil, 0, 0, fmt.Errorf("CreateCompatibleDC failed: %v", err)
	}
	defer procDeleteDC.Call(hdcMem)

	hBmp, _, err := procCreateCompatibleBmp.Call(hdcScreen, uintptr(w), uintptr(h))
	if hBmp == 0 {
		return nil, 0, 0, fmt.Errorf("CreateCompatibleBitmap failed: %v", err)
	}
	defer procDeleteObject.Call(hBmp)

	oldObj, _, err := procSelectObject.Call(hdcMem, hBmp)
	if oldObj == 0 || oldObj == ^uintptr(0) {
		return nil, 0, 0, fmt.Errorf("SelectObject failed: %v", err)
	}
	defer procSelectObject.Call(hdcMem, oldObj)

	ok, _, err := procBitBlt.Call(hdcMem, 0, 0, uintptr(w), uintptr(h), hdcScreen, 0, 0, srcCopy)
	if ok == 0 {
		return nil, 0, 0, fmt.Errorf("BitBlt failed: %v", err)
	}

	if showCursor {
		ci := cursorInfo{CbSize: uint32(unsafe.Sizeof(cursorInfo{}))}
		if r, _, _ := procGetCursorInfo.Call(uintptr(unsafe.Pointer(&ci))); r != 0 && (ci.Flags&cursorShowing) != 0 && ci.HCursor != 0 {
			drawX := ci.PtScreenPos.X
			drawY := ci.PtScreenPos.Y
			var ii iconInfo
			if ir, _, _ := procGetIconInfo.Call(ci.HCursor, uintptr(unsafe.Pointer(&ii))); ir != 0 {
				drawX -= int32(ii.XHotspot)
				drawY -= int32(ii.YHotspot)
				if ii.HbmMask != 0 {
					procDeleteObject.Call(ii.HbmMask)
				}
				if ii.HbmColor != 0 {
					procDeleteObject.Call(ii.HbmColor)
				}
			}
			procDrawIconEx.Call(hdcMem, uintptr(drawX), uintptr(drawY), ci.HCursor, 0, 0, 0, 0, diNormal)
		}
	}

	var bi bitmapInfoHeader
	bi.BiSize = uint32(unsafe.Sizeof(bi))
	bi.BiWidth = int32(w)
	bi.BiHeight = -int32(h) // top-down DIB
	bi.BiPlanes = 1
	bi.BiBitCount = 32
	bi.BiCompression = diRGB

	buf := make([]byte, w*h*4)
	lines, _, err := procGetDIBits.Call(
		hdcMem,
		hBmp,
		0,
		uintptr(h),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bi)),
		0,
	)
	if lines == 0 {
		return nil, 0, 0, fmt.Errorf("GetDIBits failed: %v", err)
	}

	img := image.NewRGBA(image.Rect(0, 0, w, h))
	pix := img.Pix
	for i := 0; i < len(buf); i += 4 {
		pix[i+0] = buf[i+2] // R
		pix[i+1] = buf[i+1] // G
		pix[i+2] = buf[i+0] // B
		pix[i+3] = 255      // A
	}

	return downscaleAndEncodeJPEG(img, maxWidth, quality)
}
