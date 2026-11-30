//go:build windows

package winplatform

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"fyne.io/systray"
	"aethermesh/internal/config"
	"aethermesh/internal/executor"
	"aethermesh/internal/host"
	"aethermesh/internal/protocol"
)

var (
	user32           = syscall.NewLazyDLL("user32.dll")
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	openClipboard    = user32.NewProc("OpenClipboard")
	closeClipboard   = user32.NewProc("CloseClipboard")
	emptyClipboard   = user32.NewProc("EmptyClipboard")
	setClipboardData = user32.NewProc("SetClipboardData")
	globalAlloc      = kernel32.NewProc("GlobalAlloc")
	globalLock       = kernel32.NewProc("GlobalLock")
	globalUnlock     = kernel32.NewProc("GlobalUnlock")
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

// RunTray launches the Windows system tray icon and runs the background P2P host service.
// If healthFile is non-empty, it is written once signaling connects so an upgrade watchdog can verify health.
func RunTray(cfgPath, healthFile string) error {
	if cfgPath == "" {
		cfgPath = config.DefaultConfigPath()
	}
	setupTrayLogging()

	cfg, err := config.LoadOrCreateHostConfig(cfgPath)
	if err != nil {
		return err
	}

	var (
		mu         sync.Mutex
		curCfg     = cfg
		cancelHost context.CancelFunc
	)

	iconIdle := buildTrayICO(30, 144, 255)      // Blue: ready / waiting
	iconConnected := buildTrayICO(34, 197, 94)  // Green: P2P active
	iconWarn := buildTrayICO(245, 158, 11)      // Amber: non-admin or signaling offline

	onReady := func() {
		if executor.IsAdmin() {
			systray.SetIcon(iconIdle)
		} else {
			systray.SetIcon(iconWarn)
		}
		systray.SetTitle("AetherMesh")
		systray.SetTooltip("AetherMesh - 正在启动...")

		mStatus := systray.AddMenuItem("状态: 正在连接信令...", "当前运行与打洞状态")
		mStatus.Disable()
		mAdmin := systray.AddMenuItem(adminLabel(), "管理员权限状态")
		mAdmin.Disable()
		mCode := systray.AddMenuItem("配对码: "+shortCode(curCfg.PairCode().String()), "当前配对码")
		mCode.Disable()
		systray.AddSeparator()

		mCopyCode := systray.AddMenuItem("复制配对码", "复制配对码到剪贴板")
		mCopyCmd := systray.AddMenuItem("复制 Mac 连接命令", "复制 Mac 端连接命令")
		mRotate := systray.AddMenuItem("重新生成配对码", "刷新配对码并重新注册")
		mLogs := systray.AddMenuItem("打开日志目录", "查看运行日志")

		startHost := func(c config.HostConfig) {
			mu.Lock()
			if cancelHost != nil {
				cancelHost()
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancelHost = cancel
			curCfg = c
			mu.Unlock()

			mCode.SetTitle("配对码: " + shortCode(c.PairCode().String()))

			svc := host.NewService(c, func(st host.Status) {
				permTag := "普通权限"
				if st.IsAdmin {
					permTag = "管理员"
				}
				switch {
				case st.ActivePeers > 0:
					systray.SetIcon(iconConnected)
					mStatus.SetTitle(fmt.Sprintf("状态: P2P 已直连 (%d 个会话)", st.ActivePeers))
					systray.SetTooltip(fmt.Sprintf("AetherMesh [%s] - P2P 已连接 (%d)", permTag, st.ActivePeers))
				case st.SignalingConnected:
					if st.IsAdmin {
						systray.SetIcon(iconIdle)
					} else {
						systray.SetIcon(iconWarn)
					}
					if st.TotalChannels > 1 {
						mStatus.SetTitle(fmt.Sprintf("状态: 在线 (%d/%d 通道) 等待连接", st.ConnectedChannels, st.TotalChannels))
						systray.SetTooltip(fmt.Sprintf("AetherMesh [%s] - 在线 (%d/%d 通道)", permTag, st.ConnectedChannels, st.TotalChannels))
					} else {
						mStatus.SetTitle("状态: 在线等待 Mac 连接")
						systray.SetTooltip(fmt.Sprintf("AetherMesh [%s] - 等待连接", permTag))
					}
				default:
					systray.SetIcon(iconWarn)
					mStatus.SetTitle("状态: 信令重连中...")
					systray.SetTooltip(fmt.Sprintf("AetherMesh [%s] - 信令重连中", permTag))
				}
			})

			svc.SetUpgradeSupport(
				healthFile,
				func(req protocol.UpgradeRequest) (int, error) {
					return StageSelfUpgrade(UpgradeStageOptions{
						NewBinaryPath: req.StagedPath,
						ExpectedSHA:   req.SHA256,
					})
				},
				func() {
					mu.Lock()
					if cancelHost != nil {
						cancelHost()
					}
					mu.Unlock()
					systray.Quit()
				},
			)

			go func() {
				if err := svc.Run(ctx); err != nil && ctx.Err() == nil {
					log.Printf("[tray] host service error: %v", err)
				}
			}()
		}

		startHost(cfg)

		go func() {
			for {
				select {
				case <-mCopyCode.ClickedCh:
					mu.Lock()
					code := curCfg.PairCode().String()
					mu.Unlock()
					_ = setClipboardText(code)
				case <-mCopyCmd.ClickedCh:
					mu.Lock()
					code := curCfg.PairCode().String()
					sig := curCfg.SignalURL
					mu.Unlock()
					cmd := fmt.Sprintf("aethermesh connect --code %s", code)
					if sig != "" && sig != config.DefaultDHTSignal {
						cmd += fmt.Sprintf(" --signal %s", sig)
					}
					_ = setClipboardText(cmd)
				case <-mRotate.ClickedCh:
					newCode, err := config.GeneratePairCode()
					if err != nil {
						log.Printf("[tray] rotate pair code error: %v", err)
						continue
					}
					mu.Lock()
					next := curCfg
					mu.Unlock()
					next.Room = newCode.Room
					next.Token = newCode.Token
					if err := config.SaveHostConfig(cfgPath, next); err != nil {
						log.Printf("[tray] save rotated config error: %v", err)
						continue
					}
					_ = setClipboardText(next.PairCode().String())
					startHost(next)
				case <-mLogs.ClickedCh:
					logDir := config.DefaultLogDir()
					_ = os.MkdirAll(logDir, 0o755)
					cmd := exec.Command("explorer.exe", logDir)
					cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
					_ = cmd.Start()
				}
			}
		}()
	}

	onExit := func() {
		mu.Lock()
		if cancelHost != nil {
			cancelHost()
		}
		mu.Unlock()
	}

	systray.Run(onReady, onExit)
	return nil
}

func setupTrayLogging() {
	logDir := config.DefaultLogDir()
	_ = os.MkdirAll(logDir, 0o755)
	logPath := filepath.Join(logDir, "aethermesh.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err == nil {
		log.SetOutput(f)
		log.SetFlags(log.LstdFlags | log.Lshortfile)
	}
}

func adminLabel() string {
	if executor.IsAdmin() {
		return "权限: 完整管理员 (Elevated)"
	}
	return "权限: 普通用户 (建议用 install 提权)"
}

func shortCode(code string) string {
	if len(code) <= 20 {
		return code
	}
	return code[:18] + "..."
}

// setClipboardText copies UTF-16 text into the Windows clipboard using Win32 APIs.
func setClipboardText(text string) error {
	r, _, err := openClipboard.Call(0)
	if r == 0 {
		return err
	}
	defer closeClipboard.Call()
	_, _, _ = emptyClipboard.Call()

	u16 := utf16.Encode([]rune(text + "\x00"))
	size := uintptr(len(u16) * 2)
	hMem, _, err := globalAlloc.Call(gmemMoveable, size)
	if hMem == 0 {
		return err
	}
	ptr, _, err := globalLock.Call(hMem)
	if ptr == 0 {
		return err
	}
	dst := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(u16))
	copy(dst, u16)
	_, _, _ = globalUnlock.Call(hMem)

	r, _, err = setClipboardData.Call(cfUnicodeText, hMem)
	if r == 0 {
		return err
	}
	return nil
}

// buildTrayICO generates a valid 16x16 32-bit BGRA Windows .ico image in memory
// showing a crisp terminal badge in the requested RGB color.
func buildTrayICO(r, g, b byte) []byte {
	const w, h = 16, 16
	pixelBytes := w * h * 4
	andMaskBytes := ((w + 31) / 32) * 4 * h // 4 bytes per row * 16 = 64
	dibSize := 40 + pixelBytes + andMaskBytes

	buf := make([]byte, 6+16+dibSize)
	// ICONDIR
	binary.LittleEndian.PutUint16(buf[0:2], 0)
	binary.LittleEndian.PutUint16(buf[2:4], 1) // type = ICO
	binary.LittleEndian.PutUint16(buf[4:6], 1) // count = 1
	// ICONDIRENTRY
	buf[6] = w
	buf[7] = h
	buf[8] = 0
	buf[9] = 0
	binary.LittleEndian.PutUint16(buf[10:12], 1)  // planes
	binary.LittleEndian.PutUint16(buf[12:14], 32) // bpp
	binary.LittleEndian.PutUint32(buf[14:18], uint32(dibSize))
	binary.LittleEndian.PutUint32(buf[18:22], 22) // image offset

	// BITMAPINFOHEADER
	off := 22
	binary.LittleEndian.PutUint32(buf[off+0:off+4], 40)
	binary.LittleEndian.PutUint32(buf[off+4:off+8], w)
	binary.LittleEndian.PutUint32(buf[off+8:off+12], h*2) // XOR + AND height
	binary.LittleEndian.PutUint16(buf[off+12:off+14], 1)
	binary.LittleEndian.PutUint16(buf[off+14:off+16], 32)
	binary.LittleEndian.PutUint32(buf[off+20:off+24], uint32(pixelBytes))

	// Draw rounded terminal box with ">_" glyph (DIB rows are bottom-up)
	pxOff := off + 40
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			// Skip 4 outer corners for rounded look
			if (x == 0 || x == w-1) && (y == 0 || y == h-1) {
				continue
			}
			cr, cg, cb, ca := r, g, b, byte(255)
			// Inner dark terminal screen
			if x >= 2 && x <= w-3 && y >= 2 && y <= h-3 {
				cr, cg, cb = 20, 24, 32
			}
			// Draw ">" prompt on left and "_" cursor on right (top-down coords)
			isPrompt := (x == 4 && (y == 5 || y == 10)) ||
				(x == 5 && (y == 6 || y == 9)) ||
				(x == 6 && (y == 7 || y == 8)) ||
				(y == 10 && x >= 8 && x <= 11)
			if isPrompt {
				cr, cg, cb = 255, 255, 255
			}
			row := (h - 1 - y)
			idx := pxOff + (row*w+x)*4
			buf[idx+0] = cb
			buf[idx+1] = cg
			buf[idx+2] = cr
			buf[idx+3] = ca
		}
	}
	return buf
}
