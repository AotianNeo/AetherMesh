package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"aethermesh/internal/mesh"
	"aethermesh/internal/mobileengine"
)

func TestMobileSessionAccountLifecycleAndVPN(t *testing.T) {
	eng := mobileengine.NewEngine(t.TempDir(), "test-mobile-token-123456")
	defer eng.Close()
	ts := httptest.NewServer(eng.Handler())
	defer ts.Close()

	doJSON := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequest(method, ts.URL+path, &buf)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Aether-Token", "test-mobile-token-123456")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// 1. Initial state has no account.
	code, st := doJSON(http.MethodGet, "/api/state", nil)
	if code != 200 || st["has_account"] != false {
		t.Fatalf("expected has_account=false, got code=%d state=%v", code, st)
	}

	// 2. Create new Session Account ID (without connecting network in unit test).
	noConnect := false
	code, created := doJSON(http.MethodPost, "/api/account/create", map[string]any{
		"display_name": "Neo-Mobile",
		"connect":      &noConnect,
	})
	if code != 200 || created["ok"] != true {
		t.Fatalf("create failed: code=%d resp=%v", code, created)
	}
	accID, _ := created["account_id"].(string)
	mnemonic, _ := created["mnemonic"].(string)
	if len(accID) != mesh.SessionAccountIDLen || !strings.HasPrefix(accID, "05") {
		t.Fatalf("unexpected Session Account ID: %q", accID)
	}
	if len(strings.Fields(mnemonic)) != mesh.SessionMnemonicWords {
		t.Fatalf("unexpected mnemonic word count: %q", mnemonic)
	}

	// 3. Configure and probe system VPN userspace router.
	enabled := true
	code, vpnCfg := doJSON(http.MethodPost, "/api/vpn/configure", map[string]any{
		"enabled":   &enabled,
		"mode":      "global",
		"exit_peer": "auto",
	})
	if code != 200 || vpnCfg["ok"] != true || vpnCfg["enabled"] != true {
		t.Fatalf("vpn configure failed: code=%d resp=%v", code, vpnCfg)
	}
	if pipeAddr, _ := vpnCfg["pipe_addr"].(string); !strings.HasPrefix(pipeAddr, "127.0.0.1:") {
		t.Fatalf("expected loopback pipe_addr, got %q", pipeAddr)
	}

	code, probe := doJSON(http.MethodPost, "/api/vpn/probe", map[string]any{})
	if code != 200 || probe["ok"] != true {
		t.Fatalf("vpn probe failed: code=%d resp=%v", code, probe)
	}

	// 4. Preview valid mnemonic returns identical Account ID; invalid phrase fails.
	code, prev := doJSON(http.MethodPost, "/api/account/preview-mnemonic", map[string]any{"mnemonic": mnemonic})
	if code != 200 || prev["valid"] != true || prev["account_id"] != accID {
		t.Fatalf("preview valid failed: %v", prev)
	}
	code, badPrev := doJSON(http.MethodPost, "/api/account/preview-mnemonic", map[string]any{"mnemonic": "abandon abandon abandon"})
	if code != 200 || badPrev["valid"] != false {
		t.Fatalf("expected invalid preview, got %v", badPrev)
	}

	// 5. Logout clears persisted account.
	code, _ = doJSON(http.MethodPost, "/api/account/logout", nil)
	if code != 200 {
		t.Fatalf("logout failed: %d", code)
	}
	_, st = doJSON(http.MethodGet, "/api/state", nil)
	if st["has_account"] != false {
		t.Fatalf("expected has_account=false after logout")
	}

	// 6. Import mnemonic restores exact same Account ID.
	code, restored := doJSON(http.MethodPost, "/api/account/import", map[string]any{
		"mnemonic":     mnemonic,
		"display_name": "Restored-Phone",
		"connect":      &noConnect,
	})
	if code != 200 || restored["account_id"] != accID {
		t.Fatalf("import mismatch: code=%d resp=%v want=%q", code, restored, accID)
	}

	// 7. Add friend via 66-hex Session Account ID.
	friend, err := mesh.GenerateSessionAccount("friend-bob")
	if err != nil {
		t.Fatal(err)
	}
	defer friend.Wipe()
	code, added := doJSON(http.MethodPost, "/api/contacts/add", map[string]any{
		"account_id": friend.AccountID,
		"alias":      "Bob",
		"scope":      "chat",
	})
	if code != 200 || added["account_id"] != friend.AccountID {
		t.Fatalf("add contact failed: code=%d resp=%v", code, added)
	}

	// 8. Reject adding own Account ID.
	code, _ = doJSON(http.MethodPost, "/api/contacts/add", map[string]any{
		"account_id": accID,
		"alias":      "Self",
	})
	if code != 400 {
		t.Fatalf("expected 400 when adding self Account ID, got %d", code)
	}
}

func TestMobileCLIFlagsAndPTYValidation(t *testing.T) {
	// Default flags use 127.0.0.1:18089.
	defFlags, err := parseMobileMainFlags(nil)
	if err != nil || defFlags.ListenAddr != "127.0.0.1:18089" {
		t.Fatalf("unexpected default mobile flags: %+v err=%v", defFlags, err)
	}

	// Explicit IPv6 loopback and localhost succeed.
	v6Flags, err := parseMobileMainFlags([]string{"--listen", "[::1]:0", "--data-dir", "/tmp/am-mob", "--dns", "1.1.1.1", "--token", "tok123"})
	if err != nil || v6Flags.ListenAddr != "[::1]:0" || v6Flags.Token != "tok123" {
		t.Fatalf("unexpected custom mobile flags: %+v err=%v", v6Flags, err)
	}

	// Non-loopback listen addresses, invalid ports, unknown flags, and positional args MUST fail.
	for _, badArgs := range [][]string{
		{"--listen", "0.0.0.0:18089"},
		{"--listen", ":18089"},
		{"--listen", "192.168.1.50:18089"},
		{"--listen", "127.0.0.1:99999"},
		{"--unknown-flag"},
		{"unexpected-positional"},
	} {
		if _, err := parseMobileMainFlags(badArgs); err == nil {
			t.Fatalf("expected parseMobileMainFlags(%v) to fail", badArgs)
		}
	}

	// runMobilePTYDaemonErr rejects invalid dimensions and unknown flags.
	if err := runMobilePTYDaemonErr([]string{"--cols", "0"}); err == nil {
		t.Fatal("expected runMobilePTYDaemonErr(--cols 0) to fail")
	}
	if err := runMobilePTYDaemonErr([]string{"--rows", "-5"}); err == nil {
		t.Fatal("expected runMobilePTYDaemonErr(--rows -5) to fail")
	}
	if err := runMobilePTYDaemonErr([]string{"--bad-flag"}); err == nil {
		t.Fatal("expected runMobilePTYDaemonErr(--bad-flag) to fail")
	}
}
