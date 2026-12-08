package winplatform

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"

	"aethermesh/internal/config"
	"aethermesh/internal/mesh"
	"aethermesh/internal/protocol"
)

func TestTaskAndFirewallConstantsDistinct(t *testing.T) {
	if TaskName == "" {
		t.Fatal("TaskName must not be empty")
	}
	if TaskName == legacyTaskName {
		t.Fatalf("TaskName %q must not equal legacyTaskName %q (would delete newly registered task during Install)", TaskName, legacyTaskName)
	}
	if legacyFirewallRule == "AetherMesh" {
		t.Fatalf("legacyFirewallRule %q must not equal active firewall rule 'AetherMesh'", legacyFirewallRule)
	}
}

func TestInstallDirAndFormattingHelpers(t *testing.T) {
	if got := installDirFromEnv(""); !strings.HasSuffix(got, "AetherMesh") {
		t.Fatalf("unexpected default install dir: %q", got)
	}
	custom := filepath.Join(t.TempDir(), "ProgFiles")
	if got := installDirFromEnv("  " + custom + "  "); got != filepath.Join(custom, "AetherMesh") {
		t.Fatalf("unexpected custom install dir: %q", got)
	}

	if got := shortCode("short-code"); got != "short-code" {
		t.Fatalf("shortCode altered short input: %q", got)
	}
	if got := shortCode("12345678901234567890"); got != "12345678901234567890" {
		t.Fatalf("shortCode altered 20-char input: %q", got)
	}
	if got := shortCode("123456789012345678901"); got != "123456789012345678..." {
		t.Fatalf("unexpected truncated shortCode: %q", got)
	}

	if got := formatConnectCommand("RM-TOK", ""); got != "aethermesh connect --code RM-TOK" {
		t.Fatalf("unexpected connect cmd (empty sig): %q", got)
	}
	if got := formatConnectCommand("RM-TOK", config.DefaultDHTSignal); got != "aethermesh connect --code RM-TOK" {
		t.Fatalf("expected DefaultDHTSignal to be omitted, got: %q", got)
	}
	if got := formatConnectCommand("RM-TOK", "wss://sig.example/ws"); got != "aethermesh connect --code RM-TOK --signal wss://sig.example/ws" {
		t.Fatalf("unexpected connect cmd (custom sig): %q", got)
	}
}

func TestBuildElevatedLogonTaskXMLAndUTF16BOM(t *testing.T) {
	exe := `C:\Program Files\AetherMesh\aethermesh&v2.exe`
	args := `--tray --tag "<admin>"`
	workDir := `C:\Program Files\AetherMesh`

	xmlText, rawUTF16 := buildElevatedLogonTaskXML(exe, args, workDir)
	if !strings.Contains(xmlText, `aethermesh&amp;v2.exe`) || !strings.Contains(xmlText, `&lt;admin&gt;`) {
		t.Fatalf("expected XML special chars to be escaped, got:\n%s", xmlText)
	}
	if len(rawUTF16) < 4 || rawUTF16[0] != 0xFF || rawUTF16[1] != 0xFE || len(rawUTF16)%2 != 0 {
		t.Fatalf("invalid UTF-16LE BOM buffer (len=%d)", len(rawUTF16))
	}

	units := make([]uint16, (len(rawUTF16)-2)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(rawUTF16[2+i*2:])
	}
	decoded := string(utf16.Decode(units))
	if decoded != xmlText {
		t.Fatalf("UTF-16LE round-trip mismatch")
	}

	// Verify well-formed XML body (after stripping UTF-16 declaration which Go's xml.Decoder rejects on UTF-8 input).
	body := strings.TrimPrefix(xmlText, `<?xml version="1.0" encoding="UTF-16"?>`+"\r\n")
	var parsed struct {
		XMLName xml.Name `xml:"Task"`
		Actions struct {
			Exec struct {
				Command          string `xml:"Command"`
				Arguments        string `xml:"Arguments"`
				WorkingDirectory string `xml:"WorkingDirectory"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	if err := xml.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatalf("generated Task XML is malformed: %v\n%s", err, body)
	}
	if parsed.Actions.Exec.Command != exe || parsed.Actions.Exec.Arguments != args || parsed.Actions.Exec.WorkingDirectory != workDir {
		t.Fatalf("decoded XML action mismatch: %+v", parsed.Actions.Exec)
	}

	// Verify empty args omits <Arguments>.
	noArgsXML, _ := buildElevatedLogonTaskXML(`C:\AetherMesh\aethermesh.exe`, "", `C:\AetherMesh`)
	if strings.Contains(noArgsXML, "<Arguments>") {
		t.Fatalf("expected <Arguments> omitted when args is empty")
	}
}

func TestCopyFileAtomicOverwriteAndSameFile(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.exe")
	payload := []byte("MZ-AETHERMESH-BINARY-PAYLOAD-123456")
	if err := os.WriteFile(src, payload, 0o755); err != nil {
		t.Fatal(err)
	}

	// Same path must be a safe no-op and never truncate src.
	if err := copyFile(src, src); err != nil {
		t.Fatalf("copyFile same path failed: %v", err)
	}
	if got, _ := os.ReadFile(src); !bytes.Equal(got, payload) {
		t.Fatalf("same-path copyFile corrupted source: len=%d", len(got))
	}

	// Symlink / hardlink pointing to same underlying file must also not self-truncate.
	linkPath := filepath.Join(dir, "link-src.exe")
	if err := os.Link(src, linkPath); err == nil {
		if err := copyFile(src, linkPath); err != nil {
			t.Fatalf("copyFile hardlink same file failed: %v", err)
		}
		if got, _ := os.ReadFile(src); !bytes.Equal(got, payload) {
			t.Fatalf("hardlink copyFile corrupted source: len=%d", len(got))
		}
	}

	// Copy into nested destination and then overwrite with new payload.
	dst := filepath.Join(dir, "nested", "sub", "dst.exe")
	if err := copyFile(src, dst); err != nil {
		t.Fatalf("copyFile nested failed: %v", err)
	}
	if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("copied payload mismatch: err=%v", err)
	}

	payload2 := []byte("MZ-UPDATED-PAYLOAD-999")
	src2 := filepath.Join(dir, "src2.exe")
	if err := os.WriteFile(src2, payload2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(src2, dst); err != nil {
		t.Fatalf("copyFile overwrite failed: %v", err)
	}
	if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, payload2) {
		t.Fatalf("overwritten payload mismatch: got=%q err=%v", string(got), err)
	}

	if err := copyFile(filepath.Join(dir, "nonexistent.exe"), dst); err == nil {
		t.Fatal("expected error copying nonexistent source")
	}
}

func TestBuildTrayICOBinaryFormat(t *testing.T) {
	ico := buildTrayICO(30, 144, 255)
	const wantLen = 6 + 16 + 40 + 16*16*4 + 64
	if len(ico) != wantLen {
		t.Fatalf("ICO size = %d, want %d", len(ico), wantLen)
	}
	if typ := binary.LittleEndian.Uint16(ico[2:4]); typ != 1 {
		t.Fatalf("ICO type = %d, want 1", typ)
	}
	if count := binary.LittleEndian.Uint16(ico[4:6]); count != 1 {
		t.Fatalf("ICO count = %d, want 1", count)
	}
	if ico[6] != 16 || ico[7] != 16 {
		t.Fatalf("ICO dimensions = %dx%d, want 16x16", ico[6], ico[7])
	}
	// Top-left outer corner (x=0, y=0 -> bottom-up row=15) must remain transparent (alpha=0).
	pxOff := 22 + 40
	cornerIdx := pxOff + (15*16+0)*4
	if ico[cornerIdx+3] != 0 {
		t.Fatalf("expected transparent corner alpha=0, got %d", ico[cornerIdx+3])
	}
	// Border pixel (x=1, y=0 -> row=15) must match BGRA(255, 144, 30, 255).
	borderIdx := pxOff + (15*16+1)*4
	if ico[borderIdx+0] != 255 || ico[borderIdx+1] != 144 || ico[borderIdx+2] != 30 || ico[borderIdx+3] != 255 {
		t.Fatalf("unexpected border BGRA: %v", ico[borderIdx:borderIdx+4])
	}
	// Prompt pixel (x=4, y=5 -> row=10) must be white (255,255,255,255).
	promptIdx := pxOff + (10*16+4)*4
	if ico[promptIdx+0] != 255 || ico[promptIdx+1] != 255 || ico[promptIdx+2] != 255 || ico[promptIdx+3] != 255 {
		t.Fatalf("unexpected prompt BGRA: %v", ico[promptIdx:promptIdx+4])
	}
}

func TestVerifyUpgradeBinaryAndPEHeader(t *testing.T) {
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)

	pePayload := append([]byte{'M', 'Z', 0x90, 0x00}, bytes.Repeat([]byte{0xAB}, 128)...)
	binPath := filepath.Join(dir, "aethermesh-staged.exe")
	if err := os.WriteFile(binPath, pePayload, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pePayload)
	shaHex := hex.EncodeToString(sum[:])

	manifest := protocol.OTAManifest{
		Version: "1.2.0",
		Artifacts: map[string]protocol.OTAArtifact{
			"windows/amd64/full": {
				OS:      "windows",
				Arch:    "amd64",
				Variant: "full",
				Size:    int64(len(pePayload)),
				SHA256:  shaHex,
			},
		},
	}
	if err := mesh.SignOTAManifestEd25519(priv, &manifest); err != nil {
		t.Fatalf("SignOTAManifestEd25519: %v", err)
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := binPath + ".manifest.json"
	if err := os.WriteFile(manifestPath, manifestBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Valid PE + SHA-256 + Ed25519 manifest + version upgrade must succeed.
	err = verifyUpgradeBinaryCommon(UpgradeStageOptions{
		NewBinaryPath: binPath,
		ExpectedSHA:   strings.ToUpper(shaHex),
		PubKeyHex:     pubHex,
	}, "1.0.0")
	if err != nil {
		t.Fatalf("expected valid staged upgrade binary to pass, got: %v", err)
	}

	// 2. Version downgrade / replay must be rejected.
	if err := verifyUpgradeBinaryCommon(UpgradeStageOptions{
		NewBinaryPath: binPath,
		PubKeyHex:     pubHex,
	}, "2.0.0"); err == nil {
		t.Fatal("expected downgrade to be rejected")
	}

	// 3. Wrong publisher public key must be rejected.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := verifyUpgradeBinaryCommon(UpgradeStageOptions{
		NewBinaryPath: binPath,
		PubKeyHex:     hex.EncodeToString(otherPub),
	}, "1.0.0"); err == nil {
		t.Fatal("expected wrong Ed25519 public key to be rejected")
	}

	// 4. SHA-256 mismatch must be rejected.
	if err := verifyUpgradeBinaryCommon(UpgradeStageOptions{
		NewBinaryPath: binPath,
		ExpectedSHA:   strings.Repeat("0", 64),
		PubKeyHex:     pubHex,
	}, "1.0.0"); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch error, got: %v", err)
	}

	// 5. Non-PE file (missing MZ header) must be rejected.
	nonPE := filepath.Join(dir, "not-pe.exe")
	_ = os.WriteFile(nonPE, []byte("\x7fELF-linux-binary"), 0o755)
	if err := verifyUpgradeBinaryCommon(UpgradeStageOptions{
		NewBinaryPath: nonPE,
		PubKeyHex:     pubHex,
	}, "1.0.0"); err == nil || !strings.Contains(err.Error(), "MZ") {
		t.Fatalf("expected MZ PE header error, got: %v", err)
	}

	// 6. Missing / empty / directory / missing manifest errors.
	if err := verifyUpgradeBinaryCommon(UpgradeStageOptions{}, "1.0.0"); err == nil {
		t.Fatal("expected empty path error")
	}
	if err := verifyUpgradeBinaryCommon(UpgradeStageOptions{NewBinaryPath: dir}, "1.0.0"); err == nil {
		t.Fatal("expected directory path error")
	}
	unmanDir := t.TempDir()
	unmanBin := filepath.Join(unmanDir, "bare.exe")
	_ = os.WriteFile(unmanBin, pePayload, 0o755)
	if err := verifyUpgradeBinaryCommon(UpgradeStageOptions{
		NewBinaryPath: unmanBin,
		PubKeyHex:     pubHex,
	}, "1.0.0"); err == nil || !strings.Contains(err.Error(), "missing Ed25519") {
		t.Fatalf("expected missing manifest error, got: %v", err)
	}
}

func TestValidateUpgradeWatchdogPaths(t *testing.T) {
	validSelf := `C:\Users\Admin\AppData\Local\Temp\staged-aethermesh.exe`
	validTarget := `C:\Program Files\AetherMesh\aethermesh.exe`
	validBackup := `C:\Program Files\AetherMesh\aethermesh.exe.bak`
	validHealth := `C:\ProgramData\AetherMesh\upgrade.health.ok`

	if err := validateUpgradeWatchdogPaths(validSelf, validTarget, validBackup, validHealth); err != nil {
		t.Fatalf("expected valid watchdog paths to pass, got: %v", err)
	}

	badCases := []struct {
		name                   string
		self, target, bak, hlt string
	}{
		{"empty target", validSelf, "", validBackup, validHealth},
		{"empty backup", validSelf, validTarget, "", validHealth},
		{"empty health", validSelf, validTarget, validBackup, ""},
		{"nul byte", validSelf, validTarget + "\x00", validBackup, validHealth},
		{"relative target", validSelf, `relative\aethermesh.exe`, validBackup, validHealth},
		{"relative backup", validSelf, validTarget, `aethermesh.exe.bak`, validHealth},
		{"non-exe target", validSelf, `C:\Program Files\AetherMesh\aethermesh.bat`, validBackup, validHealth},
		{"target equals backup", validSelf, validTarget, validTarget, validHealth},
		{"self equals target", validTarget, validTarget, validBackup, validHealth},
	}
	for _, tc := range badCases {
		if err := validateUpgradeWatchdogPaths(tc.self, tc.target, tc.bak, tc.hlt); err == nil {
			t.Fatalf("case %q: expected error, got nil", tc.name)
		}
	}
}

func TestNonWindowsStubsReturnCleanErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("non-Windows stub test")
	}
	if err := HandleDoubleClick(); err == nil {
		t.Fatal("expected error on non-Windows")
	}
	if err := RunInstallGUI(InstallOptions{}); err == nil {
		t.Fatal("expected error on non-Windows")
	}
	if err := RunUninstallGUI(false); err == nil {
		t.Fatal("expected error on non-Windows")
	}
	if _, err := Install(InstallOptions{}); err == nil {
		t.Fatal("expected error on non-Windows")
	}
	if err := Uninstall(false); err == nil {
		t.Fatal("expected error on non-Windows")
	}
	if err := RunTray("", ""); err == nil {
		t.Fatal("expected error on non-Windows")
	}
	if err := VerifyUpgradeBinary(UpgradeStageOptions{}); err == nil {
		t.Fatal("expected error on non-Windows")
	}
	if _, err := StageSelfUpgrade(UpgradeStageOptions{}); err == nil {
		t.Fatal("expected error on non-Windows")
	}
	if err := RunUpgradeWatchdog("", "", 0, ""); err == nil {
		t.Fatal("expected error on non-Windows")
	}
}
