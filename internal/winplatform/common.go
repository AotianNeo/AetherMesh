package winplatform

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"aethermesh/internal/config"
	"aethermesh/internal/mesh"
	"aethermesh/internal/protocol"
)

const (
	TaskName           = "AetherMeshTray"
	legacyTaskName     = "WinAssistTray"
	legacyFirewallRule = "WinAssist"
)

// InstallOptions controls Windows installation and startup task creation.
type InstallOptions struct {
	SignalURL  string
	PairCode   string
	ConfigPath string
}

// UpgradeStageOptions specifies parameters for launching the detached updater watchdog.
type UpgradeStageOptions struct {
	NewBinaryPath string
	ExpectedSHA   string
	ManifestPath  string
	PubKeyHex     string
}

func installDirFromEnv(programFiles string) string {
	pf := strings.TrimSpace(programFiles)
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "AetherMesh")
}

func shortCode(code string) string {
	if len(code) <= 20 {
		return code
	}
	return code[:18] + "..."
}

func formatConnectCommand(code, sig string) string {
	cmd := fmt.Sprintf("aethermesh connect --code %s", code)
	if sig != "" && sig != config.DefaultDHTSignal {
		cmd += fmt.Sprintf(" --signal %s", sig)
	}
	return cmd
}

func escapeXML(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func buildElevatedLogonTaskXML(exePath, args, workDir string) (string, []byte) {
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

	xmlText := xmlBuf.String()
	u16 := utf16.Encode([]rune(xmlText))
	raw := make([]byte, 2+len(u16)*2)
	raw[0] = 0xFF
	raw[1] = 0xFE
	for i, v := range u16 {
		raw[2+i*2] = byte(v)
		raw[2+i*2+1] = byte(v >> 8)
	}
	return xmlText, raw
}

func sameFileOrPath(a, b string) bool {
	if strings.EqualFold(filepath.Clean(a), filepath.Clean(b)) {
		return true
	}
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	if errA == nil && errB == nil && os.SameFile(ia, ib) {
		return true
	}
	return false
}

func copyFile(src, dst string) error {
	if sameFileOrPath(src, dst) {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}

	tmpDst := fmt.Sprintf("%s.tmp.%d", dst, os.Getpid())
	out, err := os.OpenFile(tmpDst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpDst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpDst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpDst)
		return err
	}
	if err := os.Rename(tmpDst, dst); err != nil {
		_ = os.Remove(dst)
		if rerr := os.Rename(tmpDst, dst); rerr != nil {
			_ = os.Remove(tmpDst)
			return rerr
		}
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
			if (x == 0 || x == w-1) && (y == 0 || y == h-1) {
				continue
			}
			cr, cg, cb, ca := r, g, b, byte(255)
			if x >= 2 && x <= w-3 && y >= 2 && y <= h-3 {
				cr, cg, cb = 20, 24, 32
			}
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

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func verifyPEHeader(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return fmt.Errorf("read binary header: %w", err)
	}
	if hdr[0] != 'M' || hdr[1] != 'Z' {
		return errors.New("staged file is not a valid Windows PE executable (missing MZ header)")
	}
	return nil
}

func verifyUpgradeBinaryCommon(opts UpgradeStageOptions, currentVersion string) error {
	if strings.TrimSpace(opts.NewBinaryPath) == "" || strings.ContainsRune(opts.NewBinaryPath, 0) {
		return errors.New("new binary path is required")
	}
	info, err := os.Stat(opts.NewBinaryPath)
	if err != nil {
		return fmt.Errorf("stat staged binary: %w", err)
	}
	if info.IsDir() || info.Size() <= 0 {
		return errors.New("staged binary path is invalid or empty")
	}
	gotSHA, err := sha256File(opts.NewBinaryPath)
	if err != nil {
		return fmt.Errorf("hash staged binary: %w", err)
	}
	if opts.ExpectedSHA != "" && !strings.EqualFold(gotSHA, strings.TrimSpace(opts.ExpectedSHA)) {
		return fmt.Errorf("sha256 mismatch: got %s, expected %s", gotSHA, opts.ExpectedSHA)
	}
	if err := verifyPEHeader(opts.NewBinaryPath); err != nil {
		return err
	}

	var pubKey ed25519.PublicKey
	if strings.TrimSpace(opts.PubKeyHex) != "" {
		pubKey, err = mesh.ParseOTAPublicKeyHex(opts.PubKeyHex)
	} else {
		pubKey, err = mesh.ResolveOTAPublisherPublicKey()
	}
	if err != nil {
		return fmt.Errorf("resolve OTA publisher Ed25519 public key: %w", err)
	}

	candidates := make([]string, 0, 4)
	if strings.TrimSpace(opts.ManifestPath) != "" {
		candidates = append(candidates, strings.TrimSpace(opts.ManifestPath))
	}
	candidates = append(candidates,
		opts.NewBinaryPath+".manifest.json",
		filepath.Join(filepath.Dir(opts.NewBinaryPath), "manifest.json"),
		filepath.Join(filepath.Dir(filepath.Dir(opts.NewBinaryPath)), "manifest.json"),
	)

	var lastErr error
	for _, cand := range candidates {
		raw, err := os.ReadFile(cand)
		if err != nil {
			continue
		}
		var m protocol.OTAManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			lastErr = fmt.Errorf("parse signed manifest %s: %w", cand, err)
			continue
		}
		if err := mesh.VerifyOTABinaryManifest(pubKey, m, "windows", currentVersion, gotSHA, info.Size()); err != nil {
			lastErr = err
			continue
		}
		return nil
	}
	if lastErr != nil {
		return fmt.Errorf("refusing upgrade without valid Ed25519 publisher signature: %w", lastErr)
	}
	return errors.New("refusing upgrade: missing Ed25519 signed OTA manifest")
}

func isAbsHostOrWindowsPath(p string) bool {
	if filepath.IsAbs(p) {
		return true
	}
	if len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

func validateUpgradeWatchdogPaths(selfExe, targetExe, backupExe, healthFile string) error {
	if strings.TrimSpace(targetExe) == "" || strings.TrimSpace(backupExe) == "" || strings.TrimSpace(healthFile) == "" {
		return fmt.Errorf("invalid upgrade watchdog arguments: target=%q backup=%q health=%q", targetExe, backupExe, healthFile)
	}
	if strings.ContainsRune(targetExe, 0) || strings.ContainsRune(backupExe, 0) || strings.ContainsRune(healthFile, 0) {
		return errors.New("upgrade watchdog path contains NUL byte")
	}
	if !isAbsHostOrWindowsPath(targetExe) || !isAbsHostOrWindowsPath(backupExe) {
		return fmt.Errorf("upgrade target and backup paths must be absolute: target=%q backup=%q", targetExe, backupExe)
	}
	if !strings.HasSuffix(strings.ToLower(targetExe), ".exe") {
		return fmt.Errorf("upgrade target must end with .exe: %q", targetExe)
	}
	if sameFileOrPath(targetExe, backupExe) {
		return fmt.Errorf("upgrade target and backup paths must be distinct: %q", targetExe)
	}
	if strings.TrimSpace(selfExe) != "" && sameFileOrPath(selfExe, targetExe) {
		return fmt.Errorf("staged binary must not be the active target binary: %q", targetExe)
	}
	return nil
}
