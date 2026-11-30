# AetherMesh Red-Team Hardening & Stealth Overlay Architecture

This document defines AetherMesh's defensive architecture against passive Deep Packet Inspection (DPI), active probing, replay attacks, peer enumeration, traffic correlation, and static binary reverse engineering.

---

## 1. GFW Red-Team Threat Model & Countermeasure Matrix

| Threat Vector | Adversary Capability | AetherMesh Countermeasure |
|---|---|---|
| **Passive DPI** | Deep packet inspection of signaling, handshakes, and transport headers for static magic bytes, plaintext IDs, or TLS/HTTP mismatches. | - Zero-plaintext signaling envelopes (AES-256-GCM with Argon2id-hardened room/token keys and neutral 32-char hex topics).<br>- WebTorrent signaling wrapped in RFC-compliant WebRTC SDP; mDNS beacons mimic standard `_companion-link._tcp.local` Bonjour records; DataChannel label set to `"data"`.<br>- `--stealth-link` replaces `AEM1` plaintext magic with a client-first HMAC-SHA256 + stream-cipher encrypted hello frame (`16B nonce || encrypted(ts, id, random 16..96B pad) || 32B MAC`).<br>- VisionTCP simulates stateful TCP segments with randomized initial sequence numbers and jittered keepalive intervals. |
| **Active Probing** | Connecting to exposed ports with HTTP, TLS ClientHello, malformed frames, or random payloads to elicit a protocol banner, error, or timing oracle. | - `--stealth-link` server speaks **zero bytes** until the client's HMAC-SHA256 tag, timestamp window (`±120s`), and replay nonce validate.<br>- Any invalid, malformed, oversized, or truncated probe incurs a cryptographically random `20..120ms` silent delay (`stealthRejectJitter`) before closing the socket with **0 bytes** transmitted, masking length/MAC/skew/replay timing differences.<br>- Inbound connection concurrency capped (`maxInboundHandshakes = 64`), per-IP rate limited (`maxInboundPerIPPerMin = 60` for non-loopback peers), and incremental frame reads (`64 KiB` chunks) block pre-auth memory exhaustion.<br>- `--hide-relay` binds zero inbound TCP/VisionTCP ports (`directSrv == nil`). |
| **Replay Probing** | Capturing a legitimate client's initial handshake or signaling packet and re-injecting it to detect an active responder or hijack a session. | - Transport layer maintains a bounded `nonceReplayCache` (`5m` TTL, `4096` entries) verified only after MAC authentication; replayed nonces fail silently with `0` bytes and `20..120ms` timing jitter.<br>- Signaling layer drops messages outside a `180s` window.<br>- Overlay layer enforces 3-step Ed25519-authenticated X25519 PFS (`init -> resp -> fin`) with per-peer half-open staging, 64-bit monotonic AEAD counters, and a 64-packet sliding anti-replay window. |
| **Malicious Client Enumeration** | Joining public signaling rooms or querying neighbors to harvest peer IPs, hostnames, OS metadata, and network topology. | - Private room isolation (`PrivateOnly: true`, default unless `--shared-backbone` is set) derives isolated signaling rooms/tokens via Argon2id (`DerivePrivateSignalRoom`) and drops unauthenticated `announce` / direct dial attempts.<br>- Blinded overlay `RouteID`s (`n-<12hex>`) hide hostnames inside encrypted `LeaseSet`s verified with Ed25519 device identities (`aepk-<base64url>`).<br>- `--hide-relay` strips `OS`, `Arch`, `IsAdmin`, and `DirectAddrs`, sets `Hidden: true`, and excludes itself from peer discovery listings. |
| **Traffic Correlation** | Correlating fixed-interval beacons, multi-hop `Via` paths, or direct socket endpoints across domestic and cross-border hops. | - `announceLoop` uses crypto-random jitter (`10..15s`) instead of fixed periodic ticks.<br>- VisionTCP keepalives and mDNS discovery pulses use randomized intervals.<br>- `--hide-relay` never appends its `RouteID` to forwarded `pkt.Via` headers, and endpoints redact intermediate relay hops as `"hidden-relay"`.<br>- `--guard-peers` pins multi-hop entry routes through designated trusted guards rather than arbitrary transient peers. |

---

## 2. Domestic I2P-Style Anonymous Overlay Deployment

For pure-domestic peer-to-peer overlays where participants must remain invisible to third-party scanners and unauthenticated participants:

1. **Key & Identity Isolation**: Generate or specify a strong `UserKey` (`>= 16` chars). Private room isolation (`PrivateOnly: true`) is active by default; pass `--private` / omit `--shared-backbone` so outer signaling never touches the global room, and exchange `aepk-<base64url>:<scope>` Ed25519 public keys instead of sharing master `UserKey`s across trust boundaries.
2. **Zero-Plaintext Direct Links (`--stealth-link`)**: Derives a 32-byte `LinkKey = SHA-256("aethermesh-link-v2:" || e2eKey)` for every direct TCP/VisionTCP link so passive sniffers and active probers observe indistinguishable random bytes.
3. **Stealth Intermediate Relays (`--hide-relay`)**: Enables relay-only forwarding with zero inbound listening ports, stripped system metadata, and `Via` path redaction.

Example hidden domestic relay invocation (use `--private` when supported or default private isolation without `--shared-backbone`):

```bash
# Hidden relay peer (outbound-only links, zero inbound listening ports, zero metadata)
aethermesh mesh join \
  --key "$AETHER_KEY" \
  --hide-relay \
  --stealth-link \
  --no-bt
```

Example domestic endpoint pinning a private guard peer:

```bash
aethermesh mesh join \
  --key "$AETHER_KEY" \
  --stealth-link \
  --guard-peers "n-guard1routeid,n-guard2routeid"
```

---

## 3. Public-to-Airport Relay-Chain Architecture

To decouple client source IPs from overseas exit endpoints without exposing the intermediate bridge's physical IP to either side, deploy a 4-stage relay chain:

```text
Client  <──[1: Stealth Link]──>  Public Entry Guard  <──[2: Outbound Only]──>  Hidden Relay (--hide-relay)  <──[3: Outbound Only]──>  Overseas Exit
```

### Why Neither Side Sees the Hidden Relay's Physical IP

1. **Zero Inbound Socket Surface**: Running `--hide-relay` skips `transport.Listen(...)` entirely (`directSrv == nil`) and returns `nil, 0` from `collectAdvertisedDirectAddrs()`. There is no listening port on the Hidden Relay for either the Client or the Overseas Exit to probe or discover.
2. **Outbound-Initiated Asymmetric Connections**: The Hidden Relay initiates outbound `--stealth-link` connections to the Public Entry Guard and the Overseas Exit (or joins via encrypted private signaling). The Public Entry Guard only sees the incoming NAT/ISP edge of the Hidden Relay, while the Client never sees the Hidden Relay's IP at all.
3. **Overlay Metadata & `Via` Redaction**:
   - The Hidden Relay sets `Hidden: true`, strips `OS`, `Arch`, `IsAdmin`, and `DirectAddrs`, and enforces `RelayOnly: true` (refusing all local `exec`/file/desktop/PTY RPCs).
   - When forwarding `EventMeshPacket` frames, the Hidden Relay omits its own `RouteID` from `pkt.Via` and deduplicates loops via a `60s` `PacketID` cache.
   - Both endpoints filter `rec.hidden && rec.canRelay` from `Peers()` and replace any hidden hop in `PeerInfo.NextHop` / `PeerInfo.Route` with `"hidden-relay"`.
4. **End-to-End Cryptographic Isolation**: Inner application RPCs, L3 TUN packets, and TCP streams are sealed end-to-end between Client and Overseas Exit using 3-step Ed25519-authenticated X25519 PFS. Intermediate relays (Entry Guard and Hidden Relay) forward opaque ciphertexts without access to plaintext payloads.

### Deployment Commands

```bash
# 1. Overseas Exit (accepts stealth-link inbound, no BT traffic)
aethermesh-router mesh join \
  --name overseas-exit \
  --key "$AETHER_KEY" \
  --stealth-link \
  --no-bt \
  --direct-listen ":19443" \
  --direct-addr "EXIT_PUBLIC_IP:19443"

# 2. Public Entry Guard (domestic/edge relay with stealth-link anti-probe defense)
aethermesh-router mesh join \
  --name entry-guard \
  --key "$AETHER_KEY" \
  --relay-only \
  --stealth-link \
  --no-bt \
  --direct-listen ":18443" \
  --direct-addr "GUARD_PUBLIC_IP:18443"

# 3. Hidden Relay (bridges Entry Guard <-> Overseas Exit; zero inbound ports, hidden identity)
aethermesh-router mesh join \
  --key "$AETHER_KEY" \
  --hide-relay \
  --stealth-link \
  --no-bt \
  --guard-peers "<ENTRY_GUARD_ROUTE_ID>,<OVERSEAS_EXIT_ROUTE_ID>"

# 4. Client (pins Entry Guard, communicates end-to-end with Overseas Exit under 3-step PFS)
aethermesh mesh join \
  --name client-workstation \
  --key "$AETHER_KEY" \
  --stealth-link \
  --no-bt \
  --guard-peers "<ENTRY_GUARD_ROUTE_ID>"
```

---

## 4. Anti-Reversing Build Hardening

Production artifacts should strip symbol tables, debug paths, and build identifiers, and optionally apply control-flow/literal obfuscation via `garble` to resist static string extraction and binary fingerprinting.

### Standard Hardened Build Flags

Use `-trimpath` and `-ldflags="-s -w -buildid="` on all `go build` invocations:

- `-trimpath`: Removes local `$GOPATH`, workspace paths, and build machine usernames from stack traces and DWARF metadata.
- `-s -w`: Strips the symbol table, string table, and DWARF debugging sections.
- `-buildid=`: Erases the deterministic Go build ID embedded in ELF/Mach-O/PE notes.

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o dist/aethermesh ./cmd/aethermesh
CGO_ENABLED=0 go build -tags router -trimpath -ldflags="-s -w -buildid=" -o dist/aethermesh-router ./cmd/aethermesh-router
```

### Obfuscated Build with `garble`

When `garble` (`mvdan.cc/garble`) is installed, package paths, exported/unexported symbol names, type reflection metadata, and string literals are obfuscated at compile time:

```bash
# Install garble matching the active Go toolchain
go install mvdan.cc/garble@latest

# Build hardened artifacts via Makefile (automatically prefers garble when GARBLE=1)
GARBLE=1 make build-hardened

# Or invoke garble directly for a specific target
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  garble -literals -tiny -seed=random build \
  -tags router -trimpath -ldflags="-s -w -buildid=" \
  -o dist/linux-amd64/aethermesh-router ./cmd/aethermesh-router
```

> **Router Memory Note**: Avoid aggressive UPX packing on targets with tight RAM budgets (e.g., 128 MiB embedded routers) if decompressed in-memory sections increase RSS pressure; prefer `-trimpath -ldflags="-s -w -buildid="` or `garble -tiny` without runtime unpackers.
