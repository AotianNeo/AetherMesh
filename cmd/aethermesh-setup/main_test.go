package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

func makeGzipBytes(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(payload); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestParseSetupFlagsAndElevationArgs(t *testing.T) {
	def := parseSetupFlags(nil)
	if def.Uninstall || !def.ElevatedTask || def.Silent {
		t.Fatalf("unexpected default flags: %+v", def)
	}
	if got := buildElevationArgs(def); !reflect.DeepEqual(got, []string{"--elevated"}) {
		t.Fatalf("unexpected default elevation args: %v", got)
	}

	limSilent := parseSetupFlags([]string{"/limited-task", "-s"})
	if limSilent.ElevatedTask || !limSilent.Silent || limSilent.Uninstall {
		t.Fatalf("unexpected limited+silent flags: %+v", limSilent)
	}
	if got := buildElevationArgs(limSilent); !reflect.DeepEqual(got, []string{"--elevated", "--limited-task", "--silent"}) {
		t.Fatalf("unexpected limited+silent elevation args: %v", got)
	}

	uninstSilent := parseSetupFlags([]string{"--uninstall", "--silent"})
	if !uninstSilent.Uninstall || !uninstSilent.Silent {
		t.Fatalf("unexpected uninstall+silent flags: %+v", uninstSilent)
	}
	if got := buildElevationArgs(uninstSilent); !reflect.DeepEqual(got, []string{"--uninstall", "--silent"}) {
		t.Fatalf("expected --silent preserved on uninstall elevation, got %v", got)
	}

	highTask := parseSetupFlags([]string{"--limited-task", "--highest"})
	if !highTask.ElevatedTask {
		t.Fatalf("expected --highest to override --limited-task")
	}
}

func TestBuildLogonTaskArgs(t *testing.T) {
	exe := `C:\Program Files\AetherMesh\AetherMesh.exe`
	hi := buildLogonTaskArgs(exe, true)
	joinedHi := strings.Join(hi, " ")
	if !strings.Contains(joinedHi, "/rl HIGHEST") || !strings.Contains(joinedHi, `"C:\Program Files\AetherMesh\AetherMesh.exe" --minimized`) {
		t.Fatalf("unexpected elevated logon task args: %v", hi)
	}
	lo := buildLogonTaskArgs(exe, false)
	if !strings.Contains(strings.Join(lo, " "), "/rl LIMITED") {
		t.Fatalf("unexpected limited logon task args: %v", lo)
	}
	if h := randomHex(6); len(h) != 12 {
		t.Fatalf("expected 12 hex chars, got %q", h)
	}
}

func TestMergeInstallerGUIConfigPreservesBootstrapAndSettings(t *testing.T) {
	existing := map[string]any{
		"user_key":        "existing-secret-user-key-1234",
		"node_name":       "office-workstation",
		"trust_raw":       "aepk-friend1:control",
		"signal_urls":     "wss://custom.example/ws,lan://multicast",
		"bootstrap_addrs": []any{"198.51.100.10:8443", " 203.0.113.8:443 ", "198.51.100.10:8443"},
		"agent_listen":    "127.0.0.1:20808",
		"agent_exit":      "hk-gateway",
		"hide_relay":      true,
		"disable_lan":     true,
		"guard_peers":     []any{"guard-route-1"},
	}

	// 1. Unseeded installer upgrade must preserve all existing user settings and bootstrap_addrs.
	unseeded := seedConfig{
		SignalURLs:  []string{"lan://multicast", "dht://mainline"},
		AgentListen: "127.0.0.1:10808",
	}
	m1 := mergeInstallerGUIConfig(unseeded, "fallback-host", existing)
	if m1["user_key"] != "existing-secret-user-key-1234" {
		t.Fatalf("unseeded upgrade lost user_key: %#v", m1["user_key"])
	}
	if m1["node_name"] != "office-workstation" {
		t.Fatalf("unseeded upgrade lost node_name: %#v", m1["node_name"])
	}
	if m1["signal_urls"] != "wss://custom.example/ws,lan://multicast" {
		t.Fatalf("unseeded upgrade overwrote custom signal_urls: %#v", m1["signal_urls"])
	}
	if m1["agent_listen"] != "127.0.0.1:20808" || m1["agent_exit"] != "hk-gateway" {
		t.Fatalf("unseeded upgrade lost agent settings: listen=%#v exit=%#v", m1["agent_listen"], m1["agent_exit"])
	}
	if m1["hide_relay"] != true || m1["disable_lan"] != true {
		t.Fatalf("unseeded upgrade dropped advanced boolean fields: %#v", m1)
	}
	wantBoot := []string{"198.51.100.10:8443", "203.0.113.8:443"}
	if !reflect.DeepEqual(m1["bootstrap_addrs"], wantBoot) {
		t.Fatalf("expected deduplicated bootstrap_addrs %v, got %#v", wantBoot, m1["bootstrap_addrs"])
	}

	// 2. Seeded installer with empty seed.BootstrapAddrs still preserves existing bootstrap_addrs & node_name.
	seededNoBoot := seedConfig{
		MeshUserKey: "new-seeded-user-key-9999",
		MeshTrustedKeys: map[string]string{
			"friend-b": "tcp",
			"friend-a": "control",
		},
		SignalURLs:  []string{"lan://multicast"},
		AgentListen: "127.0.0.1:10808",
	}
	m2 := mergeInstallerGUIConfig(seededNoBoot, "new-host", existing)
	if m2["user_key"] != "new-seeded-user-key-9999" {
		t.Fatalf("seeded upgrade did not apply MeshUserKey: %#v", m2["user_key"])
	}
	if m2["trust_raw"] != "friend-a:control\nfriend-b:tcp" {
		t.Fatalf("unexpected formatted trust_raw: %#v", m2["trust_raw"])
	}
	if !reflect.DeepEqual(m2["bootstrap_addrs"], wantBoot) {
		t.Fatalf("seeded upgrade without seed bootstrap lost existing bootstrap_addrs: %#v", m2["bootstrap_addrs"])
	}
	if m2["node_name"] != "office-workstation" {
		t.Fatalf("expected existing node_name preserved, got %#v", m2["node_name"])
	}

	// 3. Fresh install with no bootstrap_addrs omits bootstrap_addrs instead of null.
	m3 := mergeInstallerGUIConfig(unseeded, "fresh-win-pc", nil)
	if _, hasBoot := m3["bootstrap_addrs"]; hasBoot {
		t.Fatalf("expected empty bootstrap_addrs to be omitted, got %#v", m3["bootstrap_addrs"])
	}
	if m3["node_name"] != "fresh-win-pc" {
		t.Fatalf("expected hostName on fresh install, got %#v", m3["node_name"])
	}

	// 4. File write round-trip and symlink rejection.
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, ".aethermesh", "gui-config.json")
	seedWithBoot := seedConfig{
		MeshUserKey:    "seeded-key-abcdef1234567890",
		BootstrapAddrs: []string{"198.51.100.99:443"},
		SignalURLs:     []string{"lan://multicast"},
		AgentListen:    "127.0.0.1:10808",
	}
	if err := writeMergedGUIConfigFile(cfgPath, seedWithBoot, "win-box"); err != nil {
		t.Fatalf("writeMergedGUIConfigFile initial: %v", err)
	}
	// Subsequent unseeded upgrade on disk keeps both user_key and bootstrap_addrs.
	if err := writeMergedGUIConfigFile(cfgPath, unseeded, "other-host"); err != nil {
		t.Fatalf("writeMergedGUIConfigFile upgrade: %v", err)
	}
	rawDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read merged config: %v", err)
	}
	var diskMap map[string]any
	if err := json.Unmarshal(rawDisk, &diskMap); err != nil {
		t.Fatalf("unmarshal merged config: %v", err)
	}
	if diskMap["user_key"] != "seeded-key-abcdef1234567890" {
		t.Fatalf("disk upgrade lost user_key: %#v", diskMap)
	}
	if got := normalizeStringSlice(diskMap["bootstrap_addrs"]); !reflect.DeepEqual(got, []string{"198.51.100.99:443"}) {
		t.Fatalf("disk upgrade lost bootstrap_addrs: %#v", diskMap["bootstrap_addrs"])
	}

	symlinkCfg := filepath.Join(tmpDir, "symlink-config.json")
	if err := os.Symlink(cfgPath, symlinkCfg); err == nil {
		if err := writeMergedGUIConfigFile(symlinkCfg, unseeded, "win-box"); err == nil {
			t.Fatalf("expected symlinked config path to be rejected")
		}
	}
}

func TestExtractGZFromFSSecurityAndAtomicity(t *testing.T) {
	tmpDir := t.TempDir()
	pePayload := append([]byte("MZ"), bytes.Repeat([]byte{0x90}, 2048)...)
	nonPEPayload := []byte("ELF-not-a-windows-pe-binary")

	fsys := fstest.MapFS{
		"payload/valid.exe.gz":  {Data: makeGzipBytes(t, pePayload)},
		"payload/notpe.exe.gz":  {Data: makeGzipBytes(t, nonPEPayload)},
		"payload/corrupt.gz":    {Data: []byte("not-valid-gzip-bytes")},
		"payload/empty.gz":      {Data: makeGzipBytes(t, nil)},
		"payload/bomb.exe.gz":   {Data: makeGzipBytes(t, append([]byte("MZ"), bytes.Repeat([]byte("A"), 8192)...))},
		"payload/seed-ok.json":  {Data: []byte(`{"mesh_user_key":"0123456789abcdef","bootstrap_addrs":["198.51.100.1:443"]}`)},
		"payload/seed-bad.json": {Data: []byte(`{invalid-json`)},
	}

	// 1. Valid PE extraction succeeds.
	dstExe := filepath.Join(tmpDir, "install", "AetherMesh.exe")
	if err := extractGZFromFS(fsys, "payload/valid.exe.gz", dstExe, 1<<20, true); err != nil {
		t.Fatalf("extract valid PE failed: %v", err)
	}
	gotBytes, err := os.ReadFile(dstExe)
	if err != nil || !bytes.Equal(gotBytes, pePayload) {
		t.Fatalf("extracted binary mismatch (len=%d err=%v)", len(gotBytes), err)
	}

	// 2. Size-limit violation must abort and keep existing AetherMesh.exe untouched!
	if err := extractGZFromFS(fsys, "payload/bomb.exe.gz", dstExe, 4096, true); err == nil {
		t.Fatalf("expected size limit error for oversized gzip payload")
	}
	afterBomb, err := os.ReadFile(dstExe)
	if err != nil || !bytes.Equal(afterBomb, pePayload) {
		t.Fatalf("failed atomic extraction corrupted existing binary!")
	}

	// 3. Non-PE, empty, and corrupt payloads must be rejected and leave no stray .tmp files.
	for _, tc := range []string{"payload/notpe.exe.gz", "payload/corrupt.gz", "payload/empty.gz", "payload/missing.gz"} {
		if err := extractGZFromFS(fsys, tc, dstExe, 1<<20, true); err == nil {
			t.Fatalf("expected error for %s", tc)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(dstExe))
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		if strings.Contains(ent.Name(), ".tmp") {
			t.Fatalf("leaked temporary extraction file: %s", ent.Name())
		}
	}

	// 4. Refuses overwriting a symlink or directory destination.
	if err := extractGZFromFS(fsys, "payload/valid.exe.gz", filepath.Dir(dstExe), 1<<20, true); err == nil {
		t.Fatalf("expected directory destination to be rejected")
	}
	victim := filepath.Join(tmpDir, "victim.txt")
	_ = os.WriteFile(victim, []byte("keep-safe"), 0o600)
	linkDst := filepath.Join(tmpDir, "link.exe")
	if err := os.Symlink(victim, linkDst); err == nil {
		if err := extractGZFromFS(fsys, "payload/valid.exe.gz", linkDst, 1<<20, true); err == nil {
			t.Fatalf("expected symlink destination to be rejected")
		}
		vData, _ := os.ReadFile(victim)
		if string(vData) != "keep-safe" {
			t.Fatalf("symlink target was overwritten!")
		}
	}

	// 5. Embedded stub & readSeedFromFS checks.
	if _, err := payloadFS.ReadFile("payload_stub.json"); err != nil {
		t.Fatalf("expected payload_stub.json in payloadFS: %v", err)
	}
	seed, err := readSeedFromFS(fsys, "payload/seed-ok.json")
	if err != nil || seed.MeshUserKey != "0123456789abcdef" || len(seed.BootstrapAddrs) != 1 {
		t.Fatalf("unexpected seed: %+v err=%v", seed, err)
	}
	if _, err := readSeedFromFS(fsys, "payload/seed-bad.json"); err == nil {
		t.Fatalf("expected error on invalid seed json")
	}
	if _, err := readSeedFromFS(fsys, "payload/nonexistent.json"); err == nil {
		t.Fatalf("expected error on missing seed json")
	}
}
