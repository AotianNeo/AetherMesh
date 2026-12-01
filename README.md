<p align="center">
  <img src="assets/hero.svg" alt="AetherMesh — Zero-Broker Layer-3 Mesh &amp; Remote Control" width="100%" />
</p>

# AetherMesh

**Sovereign remote control, crash-proof multi-device terminals, and a zero-broker Layer-3 mesh.**  
An open-source alternative to UU Remote, TeamViewer, and ZeroTier—written in Go, bound by cryptography, and free of central coordination servers.

```
  [ workstation ] ──( X25519 + AES-256-GCM )── [ home-router (2.9 MB) ]
         │                                               │
   10.24.0.0/16                                    *.mesh / LAN
         │                                               │
  [ laptop (WKWebView) ] ──( WebRTC / DHT )──── [ remote-host (pty-daemon) ]
```

---

## Architecture

- **Perfect Forward Secrecy & Anti-Replay**  
  Every peer session negotiates ephemeral `X25519` keys bound to your pre-shared `UserKey` via `HKDF-SHA256`, rotating automatically by age and byte volume. Payloads are sealed with `AES-256-GCM` and guarded by a 64-bit sliding anti-replay window. Relays and signaling peers see only ciphertext.

- **Zero-Broker Discovery & Private Room Isolation**  
  Peers locate one another without a central control plane:
  - **Local**: RFC 6762 mDNS (`224.0.0.251:5353`) paired with encrypted UDP unicast.
  - **Global**: BitTorrent Mainline DHT (pure decentralized UDP discovery).
  - **Isolated**: When `PrivateOnly` is active (the default), signaling rooms and tokens are derived via `HMAC-SHA256` from `UserKey`, rejecting unauthenticated announcements and dials.

- **Crash-Proof Multi-Tab PTY (`pty-daemon`)**  
  Interactive shells run inside detached daemon processes with a 256 KB ring buffer. Main process restarts, OTA upgrades, or transient link drops never kill a running shell. Multiple devices can attach, synchronize tabs, and co-control the same terminal simultaneously.

- **Non-Intrusive L3 Virtual NIC (`10.24.0.0/16`)**  
  Injects only the `10.24.0.0/16` mesh route—never hijacking your default gateway—and coexists cleanly with existing system VPNs. Reach any node directly by `<node-id>.mesh`.

- **Signed Store-and-Forward Mesh OTA**  
  Distribute and apply verified binary updates across peers over the mesh itself, using Ed25519 signature verification (`ota keygen` / `ota sign`), anti-downgrade checks, and atomic swap-and-restart semantics.

- **Native Light-Theme UI & 2.9 MB Router Binary**  
  - **Desktop**: Native OS webviews—`WKWebView` on macOS (`AetherMesh.app`) and `WebView2` on Windows (`AetherMesh-Setup.exe`)—backed by a loopback-only, session-token-authenticated localhost control plane with strict `RemoteAddr`, `Host`, `Origin`, and CSP enforcement.
  - **Embedded**: Conditionally compiled with `-tags router` (`linux/arm64`, `linux/mipsle`), packing down to **2.9 MB** with UPX for 16 MB-flash OpenWrt / ImmortalWrt routers.

---

## Trust & Encryption Boundaries

- **Private Room Isolation (`PrivateOnly` is on by default)**  
  Every node configured with a `UserKey` (at least 16 characters) derives an isolated `HMAC-SHA256` signaling room and token from that key by default, and derives a deterministic blinded `RouteID`. Passing `--trust` does **not** disable `PrivateOnly`. To collaborate across distinct `UserKey`s over the public relay room, explicitly pass `--shared-backbone` (or configure both peers with a shared `--code` room).
- **End-to-End & Forward Secrecy**  
  Peers authenticate each other with per-device Ed25519 identities and negotiate ephemeral `X25519` session keys via `HKDF-SHA256`, sealing payloads with `AES-256-GCM` and a 64-bit sliding anti-replay window. Signaling servers and third-party relays observe only ciphertext and blinded route IDs.
- **Scoped Cross-Key Trust (`--trust <PEER_KEY>:<scope>`)**  
  - `chat`: encrypted messaging only; TCP forwarding and all RPC execution are denied.
  - `tcp`: encrypted messaging and TCP forwarding; remote shell and file RPCs are denied.
  - `all`: full bidirectional peer access.
  - `control` (one-way delegated control): configured on the **controller** (`--key <CONTROLLER_KEY> --trust <TARGET_KEY>:control`), never on the target. The controller uses the target's key to discover and administer the target, while the target holds only its own key, cannot decrypt the controller's LeaseSet, and is denied reverse RPCs if it dials the controller.
- **Local Control Surfaces (Least Privilege by Default)**  
  - **SOCKS5 / HTTP Agent**: binds loopback (`127.0.0.1:10808`) by default; non-loopback listeners require explicit `--auth <user:pass>`.
  - **MCP Server (`aethermesh mcp`)**: read-only by default (`win_sysinfo`, `win_read_file`, `win_list_dir`); mutating/execution tools require explicit `--allow-write` and `--allow-exec`.
  - **Windows Setup (`AetherMesh-Setup.exe`)**: registers the logon tray task as a standard user (`/rl LIMITED`) by default; elevated (`HIGHEST`) task privileges require explicit `--elevated-task`.

---

## Build

```sh
# Run unit tests
go test ./...

# Build cross-platform CLI binaries (macOS, Windows, Linux)
make all

# Build native desktop apps (macOS .app + Windows GUI)
make gui

# Build minimal OpenWrt router binaries (-tags router)
make router

# Build single-file Windows installer
./scripts/build-win-setup.sh
```

---

## Quickstart

```sh
# Join the mesh (all nodes sharing UserKey discover and connect automatically)
aethermesh mesh join --key <YOUR_USER_KEY> --name workstation

# Join with the 10.24.0.0/16 Layer-3 virtual NIC enabled
aethermesh mesh join --key <YOUR_USER_KEY> --name workstation --tun

# Interactive remote shell, file transfer, and TCP port forwarding
aethermesh mesh shell --target <NODE_ID>
aethermesh mesh cp ./artifact.bin <NODE_ID>:/tmp/artifact.bin
aethermesh mesh forward --target <NODE_ID> -L 127.0.0.1:3389:127.0.0.1:3389

# Run the minimal daemon on an OpenWrt router
aethermesh-router mesh join --key <YOUR_USER_KEY> --name home-router

# One-way delegated control (controller accesses target without exposing controller's key)
# On the target host:
aethermesh mesh join --key <TARGET_KEY> --name target-host --shared-backbone
# On the controller:
aethermesh mesh join --key <CONTROLLER_KEY> --trust <TARGET_KEY>:control --shared-backbone

# Optional VPS relay node (automatically relays encrypted traffic for peers behind strict NATs)
aethermesh mesh join --relay-only --direct-listen :9528 --direct-addr <SERVER_IP>:9528 --user-key <AETHER_KEY>
```
