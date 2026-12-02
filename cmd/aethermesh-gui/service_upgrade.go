package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// currentDaemonFeatureVersion tracks privileged daemon protocol/network
// capability revisions so UI-only rebuilds of aethermesh-gui do not falsely
// prompt the user to re-authorize root LaunchDaemon installation.
// v4: bidirectional EventTCPAck sliding window + 2048-packet PFS anti-replay window.
// v5: zero-base64 binary data plane + VisionTCP v2 BBR/SACK ARQ + multi-TCP underlay pool.
// v6: UU-grade remote desktop control, clipboard sync, and system actions.
const currentDaemonFeatureVersion = 6

// releaseOTAPubKeyHex can be injected at build time via:
// -ldflags "-X main.releaseOTAPubKeyHex=<64-hex-char-ed25519-pubkey>"
var releaseOTAPubKeyHex = ""

func activeReleasePubKeyHex() string {
	if v := strings.TrimSpace(releaseOTAPubKeyHex); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("AETHER_RELEASE_PUBKEY"))
}

func computeFileSHA256(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("empty path")
	}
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

func decodeEd25519Sig(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
		return b, nil
	}
	return nil, errors.New("invalid ed25519 signature encoding")
}

func verifyEd25519UpgradeFile(candidatePath, pubHex string) (bool, error) {
	sigBytesRaw, err := os.ReadFile(candidatePath + ".sig")
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	pub, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false, errors.New("invalid release ed25519 public key")
	}
	sig, err := decodeEd25519Sig(string(sigBytesRaw))
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(candidatePath)
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(data)
	if ed25519.Verify(ed25519.PublicKey(pub), sum[:], sig) || ed25519.Verify(ed25519.PublicKey(pub), data, sig) {
		return true, nil
	}
	return false, errors.New("ed25519 signature mismatch")
}

func codesignTeamID(path string) (string, error) {
	out, err := exec.Command("codesign", "-dv", path).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("codesign inspect failed: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "TeamIdentifier=") {
			tid := strings.TrimSpace(strings.TrimPrefix(line, "TeamIdentifier="))
			if tid == "" || strings.EqualFold(tid, "not set") {
				return "", errors.New("adhoc or unsigned binary")
			}
			return tid, nil
		}
	}
	return "", errors.New("missing TeamIdentifier")
}

// verifySignedUpgradeBinary ensures a passwordless root/SYSTEM daemon upgrade
// can ONLY replace itself with a cryptographically trusted binary (Ed25519
// release signature or matching Apple Developer TeamIdentifier). Adhoc/unsigned
// binaries are strictly rejected so callers must fall back to OS elevation.
func verifySignedUpgradeBinary(currentExec, candidatePath string) (string, error) {
	if !filepath.IsAbs(candidatePath) {
		return "", errors.New("candidate path must be absolute")
	}
	info, err := os.Lstat(candidatePath)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("candidate must be a regular file (symlinks rejected)")
	}

	if pubHex := activeReleasePubKeyHex(); pubHex != "" {
		ok, verr := verifyEd25519UpgradeFile(candidatePath, pubHex)
		if verr != nil {
			return "", verr
		}
		if ok {
			return "ed25519", nil
		}
	}

	if runtime.GOOS == "darwin" && filepath.IsAbs(currentExec) {
		if err := exec.Command("codesign", "--verify", "--strict", candidatePath).Run(); err == nil {
			curTID, errCur := codesignTeamID(currentExec)
			candTID, errCand := codesignTeamID(candidatePath)
			if errCur == nil && errCand == nil && curTID == candTID {
				return "apple-teamid", nil
			}
		}
	}

	return "", errors.New("unsigned or untrusted binary: elevation required")
}

func atomicReplaceExecutable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".aether-upgrade-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
