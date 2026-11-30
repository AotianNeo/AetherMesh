#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PAYLOAD_DIR="$ROOT/cmd/aethermesh-setup/payload"
EMBED_LOCAL=0

if [ "${1:-}" = "--embed-local-secrets" ]; then
  EMBED_LOCAL=1
  echo "[WARN] Embedding local keys from ~/.aethermesh/*.env into installer — DO NOT redistribute this binary!"
fi

cleanup() {
  rm -rf "$PAYLOAD_DIR"
}
trap cleanup EXIT

if [ "$EMBED_LOCAL" = "1" ]; then
  set -a
  source ~/.aethermesh/mesh.env
  source ~/.aethermesh/win-target.env
  source ~/.aethermesh/relay.env
  set +a
fi

if [ ! -f "$ROOT/dist/windows-amd64/aethermesh.exe" ] || [ ! -f "$ROOT/dist/windows-amd64/aethermesh-gui.exe" ]; then
  (cd "$ROOT" && make all gui)
fi

rm -rf "$PAYLOAD_DIR"
mkdir -p "$PAYLOAD_DIR"

gzip -9 -c "$ROOT/dist/windows-amd64/aethermesh.exe" > "$PAYLOAD_DIR/aethermesh.exe.gz"
gzip -9 -c "$ROOT/dist/windows-amd64/aethermesh-gui.exe" > "$PAYLOAD_DIR/aethermesh-gui.exe.gz"

python3 - "$PAYLOAD_DIR/seed.json" "$EMBED_LOCAL" <<'PY'
import json, os, sys
out = sys.argv[1]
embed = sys.argv[2] == "1"
if embed:
    seed = {
        "mesh_user_key": os.environ["AETHER_KEY"],
        "mesh_trusted_keys": {
            os.environ["WIN_TARGET_KEY"]: "control",
        },
        "trust_raw": os.environ["WIN_TARGET_KEY"] + ":control",
        "signal_urls": [
            "lan://multicast",
            "dht://mainline",
            "wt://tracker.openwebtorrent.com",
            "wt://tracker.webtorrent.dev",
        ],
        "turn_server": os.environ.get("AETHERMESH_TURN", ""),
        "turn_user": os.environ.get("AETHERMESH_TURN_USER", ""),
        "turn_pass": os.environ.get("AETHERMESH_TURN_PASS", ""),
        "agent_listen": "127.0.0.1:10808",
        "agent_exit": "",
    }
else:
    seed = {
        "signal_urls": [
            "lan://multicast",
            "dht://mainline",
            "wt://tracker.openwebtorrent.com",
            "wt://tracker.webtorrent.dev",
        ],
        "agent_listen": "127.0.0.1:10808",
    }
with open(out, "w") as f:
    json.dump(seed, f)
PY

(cd "$ROOT" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o "$ROOT/dist/AetherMesh-Setup.exe" ./cmd/aethermesh-setup)

cp "$ROOT/dist/AetherMesh-Setup.exe" /Users/admin/Desktop/AetherMesh-Setup.exe
chmod 600 "$ROOT/dist/AetherMesh-Setup.exe" /Users/admin/Desktop/AetherMesh-Setup.exe

ls -lh /Users/admin/Desktop/AetherMesh-Setup.exe
file /Users/admin/Desktop/AetherMesh-Setup.exe
