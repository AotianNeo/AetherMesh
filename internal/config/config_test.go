package config

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestEnvFlagsAndSignalURLFiltering(t *testing.T) {
	t.Setenv("AETHER_NO_LAN", "")
	t.Setenv("AETHER_NO_BT", "")
	if EnvNoLAN() || EnvNoBT() {
		t.Fatal("expected false when env vars are unset")
	}

	for _, truthy := range []string{"1", "true", "TRUE", " yes "} {
		t.Setenv("AETHER_NO_LAN", truthy)
		t.Setenv("AETHER_NO_BT", truthy)
		if !EnvNoLAN() || !EnvNoBT() {
			t.Fatalf("expected truthy env %q to enable flags", truthy)
		}
	}

	t.Setenv("AETHER_NO_LAN", "0")
	t.Setenv("AETHER_NO_BT", "false")
	if EnvNoLAN() || EnvNoBT() {
		t.Fatal("expected falsy env values to return false")
	}

	// EnsureLANSignal behavior.
	got := EnsureLANSignal([]string{"dht://mainline"})
	want := []string{DefaultLANSignal, "dht://mainline"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("EnsureLANSignal mismatch: got %v want %v", got, want)
	}
	gotExisting := EnsureLANSignal([]string{" LAN://custom ", "dht://mainline"})
	if len(gotExisting) != 2 {
		t.Fatalf("EnsureLANSignal duplicated lan:// entry: %v", gotExisting)
	}
	t.Setenv("AETHER_NO_LAN", "1")
	if gotDisabled := EnsureLANSignal([]string{"dht://mainline"}); !reflect.DeepEqual(gotDisabled, []string{"dht://mainline"}) {
		t.Fatalf("EnsureLANSignal ignored AETHER_NO_LAN: %v", gotDisabled)
	}
	t.Setenv("AETHER_NO_LAN", "")

	// IsBTURL & FilterSignalURLs.
	if !IsBTURL(" DHT://Mainline ") || IsBTURL("lan://multicast") {
		t.Fatal("IsBTURL classification mismatch")
	}
	mixed := []string{"lan://multicast", "dht://mainline", "wss://relay.example/ws"}
	if unfiltered := FilterSignalURLs(mixed, false); len(unfiltered) != 3 {
		t.Fatalf("unexpected filtering when noBT=false: %v", unfiltered)
	}
	filteredArg := FilterSignalURLs(mixed, true)
	if !reflect.DeepEqual(filteredArg, []string{"lan://multicast", "wss://relay.example/ws"}) {
		t.Fatalf("FilterSignalURLs(noBT=true) mismatch: %v", filteredArg)
	}
	t.Setenv("AETHER_NO_BT", "yes")
	filteredEnv := FilterSignalURLs(mixed, false)
	if !reflect.DeepEqual(filteredEnv, []string{"lan://multicast", "wss://relay.example/ws"}) {
		t.Fatalf("FilterSignalURLs(AETHER_NO_BT=yes) mismatch: %v", filteredEnv)
	}
}

func TestParseAndMergeSignalLists(t *testing.T) {
	parsed := ParseSignalList(" lan://multicast , , dht://mainline , lan://multicast , wss://a.example ")
	want := []string{"lan://multicast", "dht://mainline", "wss://a.example"}
	if !reflect.DeepEqual(parsed, want) {
		t.Fatalf("ParseSignalList got %v want %v", parsed, want)
	}
	if len(ParseSignalList(" ,  , ")) != 0 {
		t.Fatal("expected empty slice for blank signal list")
	}

	merged := MergeSignalURLs(
		[]string{"wss://primary.example", " "},
		[]string{"lan://multicast", "wss://primary.example"},
		[]string{"dht://mainline", "lan://multicast"},
	)
	wantMerged := []string{"wss://primary.example", "lan://multicast", "dht://mainline"}
	if !reflect.DeepEqual(merged, wantMerged) {
		t.Fatalf("MergeSignalURLs got %v want %v", merged, wantMerged)
	}
}

func TestPairCodeAndNetworkKeyValidation(t *testing.T) {
	pc1, err := GeneratePairCode()
	if err != nil {
		t.Fatalf("GeneratePairCode: %v", err)
	}
	pc2, err := GeneratePairCode()
	if err != nil {
		t.Fatalf("GeneratePairCode: %v", err)
	}
	if pc1 == pc2 {
		t.Fatal("GeneratePairCode produced duplicate random pair codes")
	}
	if len(pc1.Room) != 8 || len(pc1.Token) != 32 {
		t.Fatalf("unexpected generated lengths: room=%d token=%d", len(pc1.Room), len(pc1.Token))
	}

	parsed, err := ParsePairCode("  " + pc1.String() + "\n")
	if err != nil || parsed != pc1 {
		t.Fatalf("ParsePairCode round-trip failed: got %+v, err=%v", parsed, err)
	}

	badCodes := []string{
		"",
		"other-abcd1234-0123456789abcdef",
		"wina-onlytwo",
		"wina-a-b-c",
		"wina-abc-0123456789abcdef",      // room < 4
		"wina-abcd-0123456789abcde",      // token < 16
		"wina-    -                ",     // whitespace bypass attempt
		"wina-ab\tcd-0123456789abcdef",   // embedded tab
		"wina-abcd-01234567\x0089abcdef", // embedded NUL control char
		"wina-abcd-01234567 89abcdef0",   // embedded space in token
	}
	for _, bad := range badCodes {
		if _, err := ParsePairCode(bad); err == nil {
			t.Fatalf("expected ParsePairCode(%q) to fail", bad)
		}
	}

	// ParseNetworkKey: legacy wina- code, valid passphrase, and short passphrase rejection.
	fromLegacy, err := ParseNetworkKey(pc1.String())
	if err != nil || fromLegacy != pc1 {
		t.Fatalf("ParseNetworkKey(wina-...) failed: %+v, %v", fromLegacy, err)
	}
	if _, err := ParseNetworkKey("wina-bad"); err == nil {
		t.Fatal("expected invalid wina- prefix key to fail")
	}
	if _, err := ParseNetworkKey("too-short-15chr"); err == nil {
		t.Fatal("expected <16 char network key to fail")
	}

	nk1, err := ParseNetworkKey("correct-horse-battery-staple-2026")
	if err != nil {
		t.Fatalf("ParseNetworkKey passphrase failed: %v", err)
	}
	nk2, err := ParseNetworkKey("  correct-horse-battery-staple-2026  ")
	if err != nil || nk1 != nk2 {
		t.Fatalf("expected trimmed deterministic Argon2id derivation: %+v vs %+v (err=%v)", nk1, nk2, err)
	}
	if len(nk1.Room) != 32 || len(nk1.Token) != 64 {
		t.Fatalf("unexpected Argon2id derived lengths: room=%d token=%d", len(nk1.Room), len(nk1.Token))
	}

	// DerivePrivateSignalRoom: empty fallback vs isolated Argon2id domain separation.
	defRoom, defTok := DerivePrivateSignalRoom("   ")
	if defRoom != DefaultGlobalMeshRoom || defTok != DefaultGlobalMeshToken {
		t.Fatalf("expected global defaults for empty userKey, got %q / %q", defRoom, defTok)
	}
	privRoom, privTok := DerivePrivateSignalRoom("correct-horse-battery-staple-2026")
	if privRoom == DefaultGlobalMeshRoom || privTok == DefaultGlobalMeshToken {
		t.Fatal("DerivePrivateSignalRoom fell back to global room for non-empty key")
	}
	if privRoom == nk1.Room || privTok == nk1.Token {
		t.Fatal("expected domain separation between DerivePrivateSignalRoom and ParseNetworkKey")
	}
}

func TestHostConfigEffectiveSignalURLs(t *testing.T) {
	t.Setenv("AETHER_NO_BT", "")
	t.Setenv("AETHER_NO_LAN", "")

	// 1. Empty config uses DefaultSignalURLs.
	var empty HostConfig
	if got := empty.EffectiveSignalURLs(); !reflect.DeepEqual(got, DefaultSignalURLs) {
		t.Fatalf("empty EffectiveSignalURLs = %v, want %v", got, DefaultSignalURLs)
	}

	// 2. Single private SignalURL appends DefaultSignalURLs as fallback.
	single := HostConfig{SignalURL: "wss://broker1.example"}
	wantSingle := []string{"wss://broker1.example", DefaultLANSignal, DefaultDHTSignal}
	if got := single.EffectiveSignalURLs(); !reflect.DeepEqual(got, wantSingle) {
		t.Fatalf("single EffectiveSignalURLs = %v, want %v", got, wantSingle)
	}

	// 3. Explicit multi-channel SignalURLs (>=2) honored without injecting stale SignalURL or global DHT.
	multi := HostConfig{
		SignalURL:  DefaultDHTSignal,
		SignalURLs: []string{"wss://priv1.internal", "wss://priv2.internal"},
	}
	wantMulti := []string{"wss://priv1.internal", "wss://priv2.internal"}
	if got := multi.EffectiveSignalURLs(); !reflect.DeepEqual(got, wantMulti) {
		t.Fatalf("multi EffectiveSignalURLs = %v, want %v", got, wantMulti)
	}

	// 4. In-memory mem:// bus never leaks LAN multicast or public BitTorrent DHT.
	memOnly := HostConfig{SignalURL: "mem://unit-test-bus"}
	if got := memOnly.EffectiveSignalURLs(); !reflect.DeepEqual(got, []string{"mem://unit-test-bus"}) {
		t.Fatalf("mem:// EffectiveSignalURLs leaked external brokers: %v", got)
	}

	// 5. Respects both AETHER_NO_BT and AETHER_NO_LAN.
	t.Setenv("AETHER_NO_BT", "1")
	t.Setenv("AETHER_NO_LAN", "1")
	if got := single.EffectiveSignalURLs(); !reflect.DeepEqual(got, []string{"wss://broker1.example"}) {
		t.Fatalf("expected BT and LAN stripped when disabled via env, got %v", got)
	}
}

func TestLoadSaveHostConfigPermissionsRepairAndConcurrency(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)
	t.Setenv("ProgramData", filepath.Join(tmpHome, "ProgramData"))
	t.Setenv("AETHER_NO_BT", "")
	t.Setenv("AETHER_NO_LAN", "")

	if !strings.Contains(DefaultLogDir(), "logs") {
		t.Fatalf("unexpected DefaultLogDir: %q", DefaultLogDir())
	}

	// 1. Fresh creation via default path (inside isolated tmpHome).
	cfg, err := LoadOrCreateHostConfig("")
	if err != nil {
		t.Fatalf("LoadOrCreateHostConfig fresh failed: %v", err)
	}
	if cfg.PairCode().Room == "" || cfg.PairCode().Token == "" {
		t.Fatalf("expected generated pair code, got %+v", cfg)
	}

	cfgPath := DefaultConfigPath()
	if runtime.GOOS != "windows" {
		st, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 permissions on created config.json, got %#o", perm)
		}
	}

	// 2. Existing world-readable 0644 config with omitted signal_url and missing token:
	//    must preserve explicit signal_urls[0] (not clobber with dht://mainline), regenerate credentials,
	//    and tighten file permissions back to 0600.
	customPath := filepath.Join(tmpHome, "sub", "host.json")
	if err := os.MkdirAll(filepath.Dir(customPath), 0o755); err != nil {
		t.Fatal(err)
	}
	rawJSON := `{"room":"","token":"","signal_urls":["wss://corp-a.internal","wss://corp-b.internal"]}`
	if err := os.WriteFile(customPath, []byte(rawJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(customPath, 0o644)
	}

	repaired, err := LoadOrCreateHostConfig(customPath)
	if err != nil {
		t.Fatalf("LoadOrCreateHostConfig repair failed: %v", err)
	}
	if repaired.Room == "" || repaired.Token == "" {
		t.Fatalf("expected missing room/token to be regenerated, got %+v", repaired)
	}
	if repaired.SignalURL != "wss://corp-a.internal" {
		t.Fatalf("expected SignalURL to default to first explicit SignalURLs entry, got %q", repaired.SignalURL)
	}
	if got := repaired.EffectiveSignalURLs(); !reflect.DeepEqual(got, []string{"wss://corp-a.internal", "wss://corp-b.internal"}) {
		t.Fatalf("expected explicit SignalURLs preserved, got %v", got)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(customPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Fatalf("SaveHostConfig failed to tighten 0644 file to 0600 (got %#o)", perm)
		}
	}

	// 3. Corrupt JSON fails cleanly without clobbering.
	corruptPath := filepath.Join(tmpHome, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateHostConfig(corruptPath); err == nil {
		t.Fatal("expected error loading corrupt JSON config")
	}

	// 4. Atomic concurrent SaveHostConfig + LoadOrCreateHostConfig never exposes torn JSON.
	racePath := filepath.Join(tmpHome, "race.json")
	if err := SaveHostConfig(racePath, repaired); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c := repaired
			c.MeshName = strings.Repeat("n", id+1)
			for i := 0; i < 20; i++ {
				if err := SaveHostConfig(racePath, c); err != nil {
					t.Errorf("concurrent SaveHostConfig failed: %v", err)
					return
				}
			}
		}(w)
	}
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				loaded, err := LoadOrCreateHostConfig(racePath)
				if err != nil {
					t.Errorf("concurrent LoadOrCreateHostConfig saw torn state: %v", err)
					return
				}
				if loaded.Room == "" || loaded.Token == "" {
					t.Errorf("unexpected empty loaded config: %+v", loaded)
					return
				}
			}
		}()
	}
	wg.Wait()
}
