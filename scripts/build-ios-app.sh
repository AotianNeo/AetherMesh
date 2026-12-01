#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
IOS_DIR="$ROOT_DIR/mobile/ios"
SIM_OUT="$ROOT_DIR/dist/ios-sim/AetherMesh.app"
DEV_OUT="$ROOT_DIR/dist/ios-device/AetherMesh.app"

SIM_SDK="$(xcrun --sdk iphonesimulator --show-sdk-path)"
DEV_SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
SIM_CC="$(xcrun --sdk iphonesimulator -f clang)"
DEV_CC="$(xcrun --sdk iphoneos -f clang)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aethermesh-ios.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT
mkdir -p "$WORK_DIR/sim" "$WORK_DIR/dev"

echo "[1/5] Building Go iOS Simulator static library (iphonesimulator/arm64)..."
(cd "$ROOT_DIR" && \
  CGO_ENABLED=1 GOOS=ios GOARCH=arm64 \
  CC="$SIM_CC" \
  CGO_CFLAGS="-isysroot $SIM_SDK -mios-simulator-version-min=16.0 -arch arm64" \
  CGO_LDFLAGS="-isysroot $SIM_SDK -mios-simulator-version-min=16.0 -arch arm64" \
  go build -trimpath -buildmode=c-archive -ldflags="-s -w" \
  -o "$WORK_DIR/sim/libaethermesh_ios.a" ./cmd/aethermesh-ios)

echo "[2/5] Compiling & packaging iOS Simulator app ($SIM_OUT)..."
mkdir -p "$SIM_OUT"
cp "$IOS_DIR/App/Info.plist" "$SIM_OUT/Info.plist"
xcrun --sdk iphonesimulator swiftc \
  -target arm64-apple-ios16.0-simulator \
  -sdk "$SIM_SDK" \
  -module-name AetherMesh \
  -import-objc-header "$WORK_DIR/sim/libaethermesh_ios.h" \
  -L"$WORK_DIR/sim" -laethermesh_ios \
  -framework UIKit \
  -framework WebKit \
  -framework NetworkExtension \
  -framework Security \
  -framework CoreFoundation \
  -framework SystemConfiguration \
  -lresolv \
  -O \
  -o "$SIM_OUT/AetherMesh" \
  "$IOS_DIR/App/AppMain.swift" \
  "$IOS_DIR/App/MainViewController.swift"
codesign --force --sign - "$SIM_OUT"

echo "[3/5] Building Go iOS Device static library (iphoneos/arm64)..."
(cd "$ROOT_DIR" && \
  CGO_ENABLED=1 GOOS=ios GOARCH=arm64 \
  CC="$DEV_CC" \
  CGO_CFLAGS="-isysroot $DEV_SDK -miphoneos-version-min=16.0 -arch arm64" \
  CGO_LDFLAGS="-isysroot $DEV_SDK -miphoneos-version-min=16.0 -arch arm64" \
  go build -trimpath -buildmode=c-archive -ldflags="-s -w" \
  -o "$WORK_DIR/dev/libaethermesh_ios.a" ./cmd/aethermesh-ios)

echo "[4/5] Compiling iOS Device PacketTunnel NetworkExtension (.appex)..."
APPEX_DIR="$DEV_OUT/PlugIns/PacketTunnel.appex"
mkdir -p "$APPEX_DIR"
cp "$IOS_DIR/PacketTunnel/Info.plist" "$APPEX_DIR/Info.plist"
xcrun --sdk iphoneos swiftc \
  -target arm64-apple-ios16.0 \
  -sdk "$DEV_SDK" \
  -application-extension \
  -parse-as-library \
  -module-name PacketTunnel \
  -import-objc-header "$WORK_DIR/dev/libaethermesh_ios.h" \
  -L"$WORK_DIR/dev" -laethermesh_ios \
  -framework Foundation \
  -framework NetworkExtension \
  -framework Security \
  -framework CoreFoundation \
  -framework SystemConfiguration \
  -lresolv \
  -Xlinker -e -Xlinker _NSExtensionMain \
  -O \
  -o "$APPEX_DIR/PacketTunnel" \
  "$IOS_DIR/PacketTunnel/PacketTunnelProvider.swift"

echo "[5/5] Compiling & packaging iOS Device App ($DEV_OUT)..."
cp "$IOS_DIR/App/Info.plist" "$DEV_OUT/Info.plist"
xcrun --sdk iphoneos swiftc \
  -target arm64-apple-ios16.0 \
  -sdk "$DEV_SDK" \
  -module-name AetherMesh \
  -import-objc-header "$WORK_DIR/dev/libaethermesh_ios.h" \
  -L"$WORK_DIR/dev" -laethermesh_ios \
  -framework UIKit \
  -framework WebKit \
  -framework NetworkExtension \
  -framework Security \
  -framework CoreFoundation \
  -framework SystemConfiguration \
  -lresolv \
  -O \
  -o "$DEV_OUT/AetherMesh" \
  "$IOS_DIR/App/AppMain.swift" \
  "$IOS_DIR/App/MainViewController.swift"

file "$SIM_OUT/AetherMesh"
file "$DEV_OUT/AetherMesh"
file "$APPEX_DIR/PacketTunnel"
ls -lh "$SIM_OUT/AetherMesh" "$DEV_OUT/AetherMesh" "$APPEX_DIR/PacketTunnel"
