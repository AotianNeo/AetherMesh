# AetherMesh Cloudflare Edge Edition (Go WASM + Durable Objects)

Serverless AetherMesh Peer and zero-knowledge signaling broker compiled directly from the Go core (`-tags cloudflare` / `GOOS=js GOARCH=wasm`) and running on Cloudflare Workers + SQLite Durable Objects.

## Endpoints

- `GET /signal?topic=<topic_hash>` (`Upgrade: websocket`): Zero-knowledge WebSocket Hibernation broadcast of AES-256-GCM encrypted `WirePacket` envelopes.
- `GET /mesh?topic=<topic_hash>` (`Upgrade: websocket`): Real `internal/mesh.Node` compiled to WebAssembly (`aethermesh.wasm`), providing multi-hop packet forwarding, topology gossip, `ping`/`sysinfo`, Stealth HMAC-SHA256 handshakes, and SSRF-protected outbound TCP exit via `cloudflare:sockets`.
- `POST /ice` (`Authorization: Bearer <ICE_API_TOKEN>`): Mints short-lived Cloudflare Realtime TURN credentials (1 TB/month global Anycast quota).
- All other paths return a plain `404 Not Found` with zero protocol headers or fingerprints.

## Build WASM Binary

```bash
GOOS=js GOARCH=wasm go build -tags cloudflare -trimpath -ldflags="-s -w" \
  -o workers/aethermesh-edge/src/aethermesh.wasm ./cmd/aethermesh-cf-wasm
```

## Client Usage with Preferred Edge IP (Anti-DNS-Poisoning SNI Dial)

```bash
aethermesh mesh join --room my-room --token my-token \
  --signal "wss://<worker>.workers.dev/signal?edge_ip=104.16.132.229" \
  --edge-relay "wss://<worker>.workers.dev/mesh?edge_ip=104.16.132.229"
```
