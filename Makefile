.PHONY: all mac windows linux router gui gui-mac gui-windows build-hardened clean test

DIST := dist
GARBLE ?= $(if $(shell command -v garble 2>/dev/null),1,0)
HARDEN_FLAGS := -trimpath -ldflags="-s -w -buildid="

all: mac windows linux

gui: gui-mac gui-windows

gui-mac:
	@mkdir -p $(DIST)/darwin-arm64/AetherMesh.app/Contents/MacOS
	CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(DIST)/darwin-arm64/AetherMesh.app/Contents/MacOS/aethermesh-gui ./cmd/aethermesh-gui
	@printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>CFBundleExecutable</key><string>aethermesh-gui</string><key>CFBundleIdentifier</key><string>com.aethermesh.gui</string><key>CFBundleName</key><string>AetherMesh</string><key>CFBundlePackageType</key><string>APPL</string><key>CFBundleShortVersionString</key><string>1.0.0</string><key>CFBundleVersion</key><string>1</string><key>NSHighResolutionCapable</key><true/><key>NSScreenCaptureUsageDescription</key><string>AetherMesh 需要屏幕录制权限以提供端到端加密远程桌面画面共享。</string><key>NSAppleEventsUsageDescription</key><string>AetherMesh 需要自动化权限以支持远程桌面系统操作。</string></dict></plist>\n' > $(DIST)/darwin-arm64/AetherMesh.app/Contents/Info.plist

gui-windows:
	@mkdir -p $(DIST)/windows-amd64
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o $(DIST)/windows-amd64/aethermesh-gui.exe ./cmd/aethermesh-gui

mac:
	@mkdir -p $(DIST)/darwin-arm64
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(DIST)/darwin-arm64/aethermesh ./cmd/aethermesh

windows:
	@mkdir -p $(DIST)/windows-amd64
	@rm -f $(DIST)/windows-amd64/aethermesh-tray.exe $(DIST)/windows-amd64/aethermesh.exe
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o $(DIST)/windows-amd64/aethermesh.exe ./cmd/aethermesh

linux:
	@mkdir -p $(DIST)/linux-amd64
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(DIST)/linux-amd64/aethermesh ./cmd/aethermesh

router:
	@mkdir -p $(DIST)/linux-arm64 $(DIST)/linux-mipsle
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags router -trimpath -ldflags="-s -w" -o $(DIST)/linux-arm64/aethermesh-router ./cmd/aethermesh-router
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -tags router -trimpath -ldflags="-s -w" -o $(DIST)/linux-mipsle/aethermesh-router ./cmd/aethermesh-router

build-hardened:
	@mkdir -p $(DIST)/hardened
	@if [ "$(GARBLE)" = "1" ]; then \
		command -v garble >/dev/null 2>&1 || { echo "error: GARBLE=1 requested but garble is not installed" >&2; exit 1; }; \
		echo "[build-hardened] compiling with garble obfuscation + $(HARDEN_FLAGS)"; \
		CGO_ENABLED=0 garble -literals -tiny build $(HARDEN_FLAGS) -o $(DIST)/hardened/aethermesh ./cmd/aethermesh; \
		CGO_ENABLED=0 garble -literals -tiny build -tags router $(HARDEN_FLAGS) -o $(DIST)/hardened/aethermesh-router ./cmd/aethermesh-router; \
		garble -literals -tiny build $(HARDEN_FLAGS) -o $(DIST)/hardened/aethermesh-gui ./cmd/aethermesh-gui; \
	else \
		echo "[build-hardened] compiling with $(HARDEN_FLAGS) (install garble or set GARBLE=1 for symbol/literal obfuscation)"; \
		CGO_ENABLED=0 go build $(HARDEN_FLAGS) -o $(DIST)/hardened/aethermesh ./cmd/aethermesh; \
		CGO_ENABLED=0 go build -tags router $(HARDEN_FLAGS) -o $(DIST)/hardened/aethermesh-router ./cmd/aethermesh-router; \
		go build $(HARDEN_FLAGS) -o $(DIST)/hardened/aethermesh-gui ./cmd/aethermesh-gui; \
	fi

test:
	go test -v ./...

clean:
	rm -rf $(DIST)
