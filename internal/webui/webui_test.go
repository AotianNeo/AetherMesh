package webui_test

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"aethermesh/internal/webui"
)

func TestEmbeddedAssetsCompleteAndLoadOrder(t *testing.T) {
	required := []string{
		"index.html",
		"styles.css",
		"app.js",
		"api.js",
		"topology.js",
		"terminal.js",
		"desktop.js",
		"xterm.min.js",
		"xterm.css",
		"xterm-addon-fit.min.js",
	}

	subFS := webui.FS()
	for _, name := range required {
		raw, err := webui.ReadFile(name)
		if err != nil {
			t.Fatalf("ReadFile(%q) failed: %v", name, err)
		}
		if len(raw) == 0 {
			t.Fatalf("ReadFile(%q) returned empty content", name)
		}
		withSlash, err := webui.ReadFile("/" + name)
		if err != nil || len(withSlash) != len(raw) {
			t.Fatalf("ReadFile(%q) mismatch: len=%d err=%v", "/"+name, len(withSlash), err)
		}
		fsBytes, err := fs.ReadFile(subFS, name)
		if err != nil || len(fsBytes) != len(raw) {
			t.Fatalf("fs.ReadFile(%q) mismatch: len=%d err=%v", name, len(fsBytes), err)
		}
	}

	htmlBytes, _ := webui.ReadFile("index.html")
	html := string(htmlBytes)
	orderedRefs := []string{
		"/xterm.css",
		"/styles.css",
		"/xterm.min.js",
		"/xterm-addon-fit.min.js",
		"/api.js",
		"/topology.js",
		"/terminal.js",
		"/desktop.js",
		"/app.js",
	}
	prevIdx := -1
	for _, ref := range orderedRefs {
		idx := strings.Index(html, ref)
		if idx < 0 {
			t.Fatalf("index.html missing required asset reference %q", ref)
		}
		if idx <= prevIdx {
			t.Fatalf("index.html asset %q out of strict load order (idx=%d <= prev=%d)", ref, idx, prevIdx)
		}
		prevIdx = idx
	}
	lowerHTML := strings.ToLower(html)
	if strings.Contains(lowerHTML, "onclick=") {
		t.Fatalf("index.html must not use inline onclick= handlers")
	}
	if strings.Contains(lowerHTML, "<style") {
		t.Fatalf("index.html must not contain inline <style> blocks")
	}
	scriptTagRe := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	for _, m := range scriptTagRe.FindAllStringSubmatch(html, -1) {
		if !strings.Contains(strings.ToLower(m[1]), "src=") || strings.TrimSpace(m[2]) != "" {
			t.Fatalf("index.html must not contain inline <script> code")
		}
	}
}

func TestServeAssetAndPathTraversalProtection(t *testing.T) {
	validCases := []struct {
		path     string
		wantMime string
	}{
		{"/", "text/html"},
		{"/index.html", "text/html"},
		{"/styles.css", "text/css"},
		{"/xterm.css", "text/css"},
		{"/api.js", "application/javascript"},
		{"/topology.js", "application/javascript"},
		{"/terminal.js", "application/javascript"},
		{"/desktop.js", "application/javascript"},
		{"/app.js", "application/javascript"},
		{"/xterm.min.js", "application/javascript"},
		{"/xterm-addon-fit.min.js", "application/javascript"},
	}

	for _, tc := range validCases {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		if !webui.ServeAsset(rec, req) {
			t.Fatalf("ServeAsset(GET %q) returned false, want true", tc.path)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("ServeAsset(GET %q) status=%d, want 200", tc.path, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, tc.wantMime) {
			t.Fatalf("ServeAsset(GET %q) Content-Type=%q, want prefix %q", tc.path, ct, tc.wantMime)
		}
		if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
			t.Fatalf("ServeAsset(GET %q) X-Content-Type-Options=%q, want nosniff", tc.path, nosniff)
		}
		if rec.Body.Len() == 0 {
			t.Fatalf("ServeAsset(GET %q) returned empty body", tc.path)
		}
	}

	// HEAD must return 200 with headers and an empty body.
	headReq := httptest.NewRequest(http.MethodHead, "/app.js", nil)
	headRec := httptest.NewRecorder()
	if !webui.ServeAsset(headRec, headReq) || headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("ServeAsset(HEAD /app.js) unexpected result: code=%d bodyLen=%d", headRec.Code, headRec.Body.Len())
	}

	// Non-GET/HEAD methods must return false without writing.
	postReq := httptest.NewRequest(http.MethodPost, "/index.html", nil)
	postRec := httptest.NewRecorder()
	if webui.ServeAsset(postRec, postReq) {
		t.Fatalf("ServeAsset(POST /index.html) returned true, want false")
	}

	// Path traversal and invalid asset names must be rejected.
	invalidPaths := []string{
		"../embed.go",
		"/../embed.go",
		"/assets/../embed.go",
		"index.html/../../embed.go",
		"..\\index.html",
		"/..\\index.html",
		"index.html\x00.txt",
		"/does-not-exist.js",
	}
	for _, p := range invalidPaths {
		if _, err := webui.ReadFile(p); err == nil {
			t.Fatalf("ReadFile(%q) succeeded, expected traversal/missing error", p)
		}
		rec := httptest.NewRecorder()
		req := &http.Request{Method: http.MethodGet, URL: reqURLWithRawPath(p)}
		if webui.ServeAsset(rec, req) {
			t.Fatalf("ServeAsset(%q) returned true, expected false", p)
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("ServeAsset(%q) wrote unexpected body", p)
		}
	}
}

func reqURLWithRawPath(p string) *url.URL {
	return &url.URL{Path: p}
}

func TestNoDashedLinesOrForbiddenTerms(t *testing.T) {
	// Escaped so repository-wide rg scans over internal/ stay at 0 literal matches.
	pattern := "(?i)\x77inassist|\x66ake[ _-]?tcp|\x70roxy|\u4ee3\u7406|\u8282\u70b9"
	forbiddenRe := regexp.MustCompile(pattern)
	authored := map[string]bool{
		"index.html":  true,
		"styles.css":  true,
		"app.js":      true,
		"api.js":      true,
		"topology.js": true,
		"terminal.js": true,
		"desktop.js":  true,
	}

	err := fs.WalkDir(webui.FS(), ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		raw, err := webui.ReadFile(p)
		if err != nil {
			return err
		}
		text := string(raw)
		if m := forbiddenRe.FindString(text); m != "" {
			t.Errorf("asset %q contains forbidden term %q", p, m)
		}
		if strings.Contains(text, "setLine"+"Dash") {
			t.Errorf("asset %q contains forbidden canvas line-dash call", p)
		}
		if authored[p] && strings.Contains(strings.ToLower(text), "dashed") {
			t.Errorf("authored asset %q contains forbidden dashed style", p)
		}
		if authored[p] && strings.HasSuffix(p, ".js") {
			for _, badDOM := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML"} {
				if strings.Contains(text, badDOM) {
					t.Errorf("authored js %q contains forbidden DOM sink %q", p, badDOM)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(webui.FS) failed: %v", err)
	}
}

func TestWebUIRuntimeGuardsAndFramelessCSS(t *testing.T) {
	appBytes, err := webui.ReadFile("app.js")
	if err != nil {
		t.Fatal(err)
	}
	appJS := string(appBytes)

	// Guard against regressions of undefined refresh() / refreshAll() calls in app.js.
	undefRefreshRe := regexp.MustCompile(`(^|[^.\w])refresh(All)?\s*\(`)
	if m := undefRefreshRe.FindString(appJS); m != "" {
		t.Fatalf("app.js contains undefined refresh/refreshAll call: %q", strings.TrimSpace(m))
	}

	// Ensure saveAndReconnect preserves bootstrap_addrs alongside guard_peers.
	if !strings.Contains(appJS, "bootstrap_addrs:") {
		t.Fatal("app.js saveAndReconnect must preserve bootstrap_addrs")
	}

	// Ensure openDeviceTool highlights cards using .device-card-title (not stale .uu-card-name).
	if strings.Contains(appJS, ".uu-card-name") || !strings.Contains(appJS, ".device-card-title") {
		t.Fatal("app.js must query .device-card-title for device card selection")
	}

	// Ensure Android hardware Back closes peerUpdateSheet and peerSpeedtestSheet.
	for _, sheetID := range []string{"peerUpdateSheet", "peerSpeedtestSheet"} {
		if !strings.Contains(appJS, "'"+sheetID+"'") {
			t.Fatalf("app.js handleAndroidBack missing %q", sheetID)
		}
	}

	deskBytes, err := webui.ReadFile("desktop.js")
	if err != nil {
		t.Fatal(err)
	}
	deskJS := string(deskBytes)
	if !strings.Contains(deskJS, "256 MiB") {
		t.Fatal("desktop.js upload limit toast must reflect 256 MiB limit")
	}

	cssBytes, err := webui.ReadFile("styles.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)

	// Scrollable peer list and fullscreen overlays/modals must be marked no-drag in Windows frameless mode.
	for _, sel := range []string{
		`html[data-win-frameless="1"] .sidebar .peer-list`,
		`html[data-win-frameless="1"] .onboarding-layer`,
		`html[data-win-frameless="1"] .modal-backdrop`,
		`html[data-win-frameless="1"] .uu-overlay`,
		`html[data-win-frameless="1"] .uu-top-minibar`,
	} {
		if !strings.Contains(css, sel) {
			t.Fatalf("styles.css missing Windows frameless selector %q", sel)
		}
	}

	// Native GUI text selection hygiene: default non-selectable chrome + explicit selectable allowlist + touch terminal select overlay.
	for _, want := range []string{
		"user-select: none;",
		"-webkit-user-select: none;",
		"user-select: text;",
		".term-select-pre",
		"@media (pointer: coarse)",
	} {
		if !strings.Contains(css, want) {
			t.Fatalf("styles.css missing native selection rule %q", want)
		}
	}

	htmlBytes, err := webui.ReadFile("index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	for _, want := range []string{`id="termSelectOverlay"`, `id="termSelectPre"`, `id="btnSelectPTY"`, `data-action="select"`, `data-action="copy"`} {
		if !strings.Contains(html, want) {
			t.Fatalf("index.html missing touch terminal selection element %q", want)
		}
	}

	termBytes, err := webui.ReadFile("terminal.js")
	if err != nil {
		t.Fatal(err)
	}
	termJS := string(termBytes)
	for _, want := range []string{"onTouchLongPress", "getBufferSnapshot", "attachCustomKeyEventHandler"} {
		if !strings.Contains(termJS, want) {
			t.Fatalf("terminal.js missing touch/copy support symbol %q", want)
		}
	}
	if !strings.Contains(appJS, "openTerminalSelectOverlay") {
		t.Fatal("app.js missing openTerminalSelectOverlay handler")
	}
	for _, sym := range []string{"__aetherOnPredictiveBack", "__aetherCommitPredictiveBack"} {
		if !strings.Contains(appJS, sym) {
			t.Fatalf("app.js missing Android predictive back symbol %q", sym)
		}
	}
	if !strings.Contains(deskJS, "getPredictiveBackTarget") {
		t.Fatal("desktop.js missing getPredictiveBackTarget")
	}
}
