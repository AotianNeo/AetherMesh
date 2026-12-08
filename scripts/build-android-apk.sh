#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ANDROID_DIR="$ROOT_DIR/mobile/android"
OUT_DIR="$ROOT_DIR/dist/android"
OUT_APK="$OUT_DIR/AetherMesh-arm64.apk"

SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [[ -z "$SDK_ROOT" ]]; then
  for cand in "/opt/homebrew/share/android-commandlinetools" "$HOME/Library/Android/sdk" "$HOME/Android/Sdk"; do
    if [[ -d "$cand" ]]; then
      SDK_ROOT="$cand"
      break
    fi
  done
fi
if [[ -z "$SDK_ROOT" || ! -d "$SDK_ROOT" ]]; then
  echo "ERROR: Android SDK not found. Set ANDROID_SDK_ROOT." >&2
  exit 1
fi

if [[ -d "/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home" ]]; then
  export JAVA_HOME="/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home"
elif [[ -d "/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home" ]]; then
  export JAVA_HOME="/opt/homebrew/opt/openjdk@21/libexec/openjdk.jdk/Contents/Home"
fi
export PATH="$JAVA_HOME/bin:$PATH"

BUILD_TOOLS=""
for ver in 35.0.0 34.0.0 36.0.0 37.0.0; do
  if [[ -x "$SDK_ROOT/build-tools/$ver/aapt2" ]]; then
    BUILD_TOOLS="$SDK_ROOT/build-tools/$ver"
    break
  fi
done
if [[ -z "$BUILD_TOOLS" ]]; then
  echo "ERROR: Android build-tools (aapt2/d8/apksigner) not found under $SDK_ROOT/build-tools" >&2
  exit 1
fi

ANDROID_JAR=""
for api in android-35 android-34 android-36 android-37.0; do
  if [[ -f "$SDK_ROOT/platforms/$api/android.jar" ]]; then
    ANDROID_JAR="$SDK_ROOT/platforms/$api/android.jar"
    break
  fi
done
if [[ -z "$ANDROID_JAR" ]]; then
  echo "ERROR: android.jar not found under $SDK_ROOT/platforms" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aethermesh-apk.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$OUT_DIR" "$WORK_DIR/res-compiled" "$WORK_DIR/gen" "$WORK_DIR/classes" "$WORK_DIR/dex" "$WORK_DIR/stage/lib/arm64-v8a"

BUILD_STAMP="$(date +%Y%m%d-%H%M%S)"
echo "[1/6] Building Go mobile engine (android/arm64 PIE binary, stamp=$BUILD_STAMP)..."
(cd "$ROOT_DIR" && CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -trimpath -ldflags="-s -w -X main.mobileBuildTag=$BUILD_STAMP" \
  -o "$WORK_DIR/stage/lib/arm64-v8a/libaethermesh_engine.so" ./cmd/aethermesh-mobile)

echo "[2/6] Compiling Android resources via aapt2..."
"$BUILD_TOOLS/aapt2" compile --dir "$ANDROID_DIR/res" -o "$WORK_DIR/res-compiled/res.zip"
"$BUILD_TOOLS/aapt2" link \
  -o "$WORK_DIR/base.apk" \
  -I "$ANDROID_JAR" \
  --manifest "$ANDROID_DIR/AndroidManifest.xml" \
  --java "$WORK_DIR/gen" \
  --auto-add-overlay \
  "$WORK_DIR/res-compiled/res.zip"

echo "[3/6] Compiling Java WebView & VpnService shell..."
javac --release 17 \
  -classpath "$ANDROID_JAR" \
  -d "$WORK_DIR/classes" \
  "$WORK_DIR/gen/net/aethermesh/mobile/R.java" \
  "$ANDROID_DIR"/src/net/aethermesh/mobile/*.java

echo "[4/6] Converting bytecode to DEX via d8..."
"$BUILD_TOOLS/d8" --min-api 26 --lib "$ANDROID_JAR" --output "$WORK_DIR/dex" \
  $(find "$WORK_DIR/classes" -name '*.class')

echo "[5/6] Packaging DEX and native Go engine into APK..."
cp "$WORK_DIR/base.apk" "$WORK_DIR/unaligned.apk"
cp "$WORK_DIR/dex/classes.dex" "$WORK_DIR/stage/classes.dex"
(cd "$WORK_DIR/stage" && zip -q -r "$WORK_DIR/unaligned.apk" classes.dex lib/arm64-v8a/libaethermesh_engine.so)
"$BUILD_TOOLS/zipalign" -p -f 4 "$WORK_DIR/unaligned.apk" "$WORK_DIR/aligned.apk"

KEYSTORE="$HOME/.android/debug.keystore"
if [[ ! -f "$KEYSTORE" ]]; then
  mkdir -p "$HOME/.android"
  keytool -genkeypair -v -keystore "$KEYSTORE" -storepass android -alias androiddebugkey \
    -keypass android -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
fi

echo "[6/6] Signing & verifying APK..."
"$BUILD_TOOLS/apksigner" sign \
  --ks "$KEYSTORE" \
  --ks-pass pass:android \
  --key-pass pass:android \
  --ks-key-alias androiddebugkey \
  --out "$OUT_APK" \
  "$WORK_DIR/aligned.apk"
"$BUILD_TOOLS/apksigner" verify "$OUT_APK"

mkdir -p "$HOME/.aethermesh/cache"
cp -f "$OUT_APK" "$HOME/.aethermesh/cache/AetherMesh-arm64.apk"

shasum -a 256 "$OUT_APK"
ls -lh "$OUT_APK"
