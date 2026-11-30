//go:build windows

package winplatform

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"aethermesh/internal/config"
	"aethermesh/internal/mesh"
	"aethermesh/internal/protocol"
)

const (
	upgradeHealthWait = 45 * time.Second
)

// UpgradeStageOptions specifies parameters for launching the detached updater watchdog.
type UpgradeStageOptions struct {
	NewBinaryPath string
	ExpectedSHA   string
	ManifestPath  string
	PubKeyHex     string
}

// VerifyUpgradeBinary verifies the staged Windows binary's SHA-256, PE header,
// version non-downgrade, and offline Ed25519 publisher manifest signature before binary swap.
func VerifyUpgradeBinary(opts UpgradeStageOptions) error {
	if opts.NewBinaryPath == "" {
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
		if err := mesh.VerifyOTABinaryManifest(pubKey, m, "windows", mesh.BuildVersion, gotSHA, info.Size()); err != nil {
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

// StageSelfUpgrade verifies the uploaded binary's SHA-256, PE header, and Ed25519 publisher signature,
// spawns a detached watchdog process (`newBin --apply-upgrade ...`), and returns its PID so the caller can exit cleanly.
func StageSelfUpgrade(opts UpgradeStageOptions) (int, error) {
	if err := VerifyUpgradeBinary(opts); err != nil {
		return 0, err
	}

	targetExe, err := os.Executable()
	if err != nil {
		return 0, fmt.Errorf("resolve current exe: %w", err)
	}
	backupExe := targetExe + ".bak"
	healthFile := filepath.Join(config.DefaultConfigDir(), "upgrade.health.ok")
	_ = os.Remove(healthFile)

	cmd := exec.Command(
		opts.NewBinaryPath,
		"--apply-upgrade",
		"--target", targetExe,
		"--backup", backupExe,
		"--old-pid", fmt.Sprintf("%d", os.Getpid()),
		"--health-file", healthFile,
	)
	cmd.Dir = filepath.Dir(targetExe)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("spawn detached updater watchdog: %w", err)
	}
	return cmd.Process.Pid, nil
}

// RunUpgradeWatchdog executes inside the detached updater process (P2):
//  0. Re-verifies the staged binary's Ed25519 publisher signature, SHA-256, PE header, and non-downgrade before binary swap;
//  1. Waits for the old host process (P1) to exit (killing if hung after 8s);
//  2. Atomically backs up target -> backup and moves staged binary -> target;
//  3. Launches the new host process (P3) with --tray --health-file <path>;
//  4. Monitors P3 for up to 25s; if P3 crashes or fails to write health.ok (signaling ready),
//     automatically terminates P3, restores backup -> target, and relaunches the old version.
func RunUpgradeWatchdog(targetExe, backupExe string, oldPID int, healthFile string) error {
	logPath := filepath.Join(config.DefaultLogDir(), "upgrade.log")
	_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
	if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
		defer f.Close()
		log.SetOutput(f)
		log.SetFlags(log.LstdFlags)
	}

	selfExe, err := os.Executable()
	if err != nil {
		return err
	}
	if targetExe == "" || backupExe == "" || !filepath.IsAbs(targetExe) || !strings.HasSuffix(strings.ToLower(targetExe), ".exe") {
		err := fmt.Errorf("invalid upgrade watchdog arguments: target=%q backup=%q", targetExe, backupExe)
		log.Printf("[upgrade] ABORT: %v", err)
		return err
	}
	if err := VerifyUpgradeBinary(UpgradeStageOptions{NewBinaryPath: selfExe}); err != nil {
		log.Printf("[upgrade] ABORT: Ed25519 publisher signature check failed before binary swap: %v", err)
		return err
	}
	log.Printf("[upgrade] watchdog started (Ed25519 verified): self=%s target=%s backup=%s old_pid=%d", selfExe, targetExe, backupExe, oldPID)

	if oldPID > 0 {
		waitForProcessExit(oldPID, 8*time.Second)
	}
	// Ensure no other stale aethermesh.exe holds a lock on targetExe.
	terminateOtherInstances()
	time.Sleep(400 * time.Millisecond)

	// Step 1: Backup existing targetExe -> backupExe
	if _, err := os.Stat(targetExe); err == nil {
		_ = os.Remove(backupExe)
		if err := os.Rename(targetExe, backupExe); err != nil {
			log.Printf("[upgrade] ERROR backup rename failed: %v (attempting copy)", err)
			if cerr := copyFile(targetExe, backupExe); cerr != nil {
				return fmt.Errorf("backup target failed: %w", cerr)
			}
		}
	}

	// Step 2: Copy new binary (selfExe) -> targetExe
	if err := copyFile(selfExe, targetExe); err != nil {
		log.Printf("[upgrade] ERROR copy new binary failed: %v -> rolling back", err)
		rollback(targetExe, backupExe)
		return err
	}

	// Step 3: Launch new targetExe --tray --health-file <healthFile>
	_ = os.Remove(healthFile)
	newCmd := exec.Command(targetExe, "--tray", "--health-file", healthFile)
	newCmd.Dir = filepath.Dir(targetExe)
	newCmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	if err := newCmd.Start(); err != nil {
		log.Printf("[upgrade] ERROR start new process failed: %v -> rolling back", err)
		rollback(targetExe, backupExe)
		return err
	}
	log.Printf("[upgrade] launched new host pid=%d, awaiting health probe %s (timeout=%s)...", newCmd.Process.Pid, healthFile, upgradeHealthWait)

	exitedCh := make(chan error, 1)
	go func() {
		exitedCh <- newCmd.Wait()
	}()

	deadline := time.NewTimer(upgradeHealthWait)
	defer deadline.Stop()
	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case err := <-exitedCh:
			log.Printf("[upgrade] NEW PROCESS CRASHED EARLY (err=%v) -> AUTOMATIC ROLLBACK", err)
			rollback(targetExe, backupExe)
			return fmt.Errorf("new version crashed during startup: %v", err)
		case <-deadline.C:
			log.Printf("[upgrade] HEALTH PROBE TIMEOUT after %s -> TERMINATING NEW PID %d AND ROLLING BACK", upgradeHealthWait, newCmd.Process.Pid)
			_ = newCmd.Process.Kill()
			<-exitedCh
			rollback(targetExe, backupExe)
			return errors.New("new version failed health check; rolled back to previous binary")
		case <-ticker.C:
			if data, err := os.ReadFile(healthFile); err == nil && len(strings.TrimSpace(string(data))) > 0 {
				log.Printf("[upgrade] SUCCESS! health probe verified (%s). Upgrade complete.", strings.TrimSpace(string(data)))
				return nil
			}
		}
	}
}

func rollback(targetExe, backupExe string) {
	terminateOtherInstances()
	time.Sleep(400 * time.Millisecond)

	if _, err := os.Stat(backupExe); err != nil {
		log.Printf("[upgrade] rollback error: backup %s missing", backupExe)
		return
	}
	_ = os.Remove(targetExe)
	if err := os.Rename(backupExe, targetExe); err != nil {
		_ = copyFile(backupExe, targetExe)
	}
	relaunch := exec.Command(targetExe, "--tray")
	relaunch.Dir = filepath.Dir(targetExe)
	relaunch.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	if err := relaunch.Start(); err != nil {
		log.Printf("[upgrade] rollback relaunch failed: %v", err)
		// Last resort: trigger scheduled task
		tcmd := exec.Command("schtasks.exe", "/Run", "/TN", TaskName)
		tcmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = tcmd.Run()
		return
	}
	log.Printf("[upgrade] rollback complete; previous host relaunched pid=%d", relaunch.Process.Pid)
}

func waitForProcessExit(pid int, maxWait time.Duration) {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	ev, _ := windows.WaitForSingleObject(h, uint32(maxWait.Milliseconds()))
	if ev != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(h, 0)
		_, _ = windows.WaitForSingleObject(h, 3000)
	}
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
