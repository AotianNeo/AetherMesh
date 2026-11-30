.PHONY: all mac windows linux router gui gui-mac gui-windows clean test

DIST := dist

all: mac windows linux

gui: gui-mac gui-windows

gui-mac:
	@mkdir -p $(DIST)/darwin-arm64/AetherMesh.app/Contents/MacOS
	CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(DIST)/darwin-arm64/AetherMesh.app/Contents/MacOS/aethermesh-gui ./cmd/aethermesh-gui
	@printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>CFBundleExecutable</key><string>aethermesh-gui</string><key>CFBundleIdentifier</key><string>com.aethermesh.gui</string><key>CFBundleName</key><string>AetherMesh</string><key>CFBundlePackageType</key><string>APPL</string><key>NSHighResolutionCapable</key><true/></dict></plist>\n' > $(DIST)/darwin-arm64/AetherMesh.app/Contents/Info.plist

gui-windows:
	@mkdir -p $(DIST)/windows-amd64
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o $(DIST)/windows-amd64/aethermesh-gui.exe ./cmd/aethermesh-gui

mac:
	@mkdir -p $(DIST)/darwin-arm64
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(DIST)/darwin-arm64/aethermesh ./cmd/winassist

windows:
	@mkdir -p $(DIST)/windows-amd64
	@rm -f $(DIST)/windows-amd64/winassist-tray.exe $(DIST)/windows-amd64/winassist.exe
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o $(DIST)/windows-amd64/aethermesh.exe ./cmd/winassist

linux:
	@mkdir -p $(DIST)/linux-amd64
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(DIST)/linux-amd64/aethermesh ./cmd/winassist

router:
	@mkdir -p $(DIST)/linux-arm64 $(DIST)/linux-mipsle
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags router -trimpath -ldflags="-s -w" -o $(DIST)/linux-arm64/aethermesh-router ./cmd/aethermesh-router
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -tags router -trimpath -ldflags="-s -w" -o $(DIST)/linux-mipsle/aethermesh-router ./cmd/aethermesh-router

test:
	go test -v ./...

clean:
	rm -rf $(DIST)
