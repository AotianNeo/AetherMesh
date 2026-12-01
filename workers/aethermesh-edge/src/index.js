import { DurableObject } from "cloudflare:workers";
import { ensureGoWasmReady } from "./wasm_runtime.js";

const MAX_SIGNAL_BYTES = 256 * 1024;
const MAX_ROOM_PEERS = 64;

function parseEnvBool(v, fallback = false) {
  if (v === undefined || v === null || v === "") return fallback;
  const s = String(v).trim().toLowerCase();
  return s === "1" || s === "true" || s === "yes";
}

function timingSafeEqualStr(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export class AetherMeshEdgeDO extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx = ctx;
    this.env = env;
    this.meshInitialized = false;
    this.meshSockets = new Map(); // connId -> WebSocket
    this.activeConns = new Set(); // connIds registered in live WASM isolate
    this.initPromise = null;
  }

  async ensureMeshNode(wasm, searchParams) {
    if (this.meshInitialized) return;
    if (!this.initPromise) {
      this.initPromise = (async () => {
        globalThis.__cfWSSend = (connId, uint8Arr) => {
          const ws = this.meshSockets.get(connId);
          if (!ws) return;
          try {
            ws.send(uint8Arr);
          } catch {
            this.meshSockets.delete(connId);
            this.activeConns.delete(connId);
          }
        };
        globalThis.__cfWSClose = (connId) => {
          const ws = this.meshSockets.get(connId);
          this.meshSockets.delete(connId);
          this.activeConns.delete(connId);
          if (ws) {
            try {
              ws.close(1000, "");
            } catch {}
          }
        };
        globalThis.__cfOnAuthed = (connId, remoteId) => {
          const ws = this.meshSockets.get(connId);
          if (!ws) return;
          try {
            ws.serializeAttachment({ kind: "mesh", connId, authed: true, remoteId });
          } catch {}
        };

        const cfg = {
          node_id: this.env.EDGE_ROUTE_ID || "cf-edge",
          user_key: this.env.EDGE_USER_KEY || "",
          room: this.env.EDGE_ROOM || searchParams.get("room") || "cf-edge-mesh",
          token: this.env.EDGE_TOKEN || "cf-edge-token",
          hide_relay: parseEnvBool(this.env.EDGE_HIDE_RELAY, false),
          stealth_link: parseEnvBool(this.env.EDGE_STEALTH_LINK, false),
          relay_only: parseEnvBool(this.env.EDGE_RELAY_ONLY, false),
        };
        const rawRes = wasm.init(JSON.stringify(cfg));
        const res = JSON.parse(rawRes);
        if (!res.ok) {
          throw new Error(res.error || "mesh.Node wasm init failed");
        }
        this.meshInitialized = true;
      })();
    }
    return this.initPromise;
  }

  async fetch(request) {
    const url = new URL(request.url);
    const upgrade = (request.headers.get("Upgrade") || "").toLowerCase();
    if (upgrade !== "websocket") {
      return new Response("Not Found", { status: 404 });
    }

    const mode = url.pathname === "/mesh" ? "mesh" : url.pathname === "/signal" ? "signal" : "";
    if (!mode) {
      return new Response("Not Found", { status: 404 });
    }

    const currentSockets = this.ctx.getWebSockets(mode);
    if (currentSockets.length >= MAX_ROOM_PEERS) {
      return new Response("Service Unavailable", { status: 503 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const connId = crypto.randomUUID();

    this.ctx.acceptWebSocket(server, [mode]);
    server.serializeAttachment({ kind: mode, connId, authed: false });

    if (mode === "mesh") {
      const wasm = await ensureGoWasmReady();
      await this.ensureMeshNode(wasm, url.searchParams);
      this.meshSockets.set(connId, server);
      this.activeConns.add(connId);
      wasm.onConnect(connId);
    }

    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    const meta = ws.deserializeAttachment() || {};
    if (meta.kind === "signal") {
      if (typeof message === "string" && message.length > MAX_SIGNAL_BYTES) {
        return;
      }
      if (message instanceof ArrayBuffer && message.byteLength > MAX_SIGNAL_BYTES) {
        return;
      }
      for (const peer of this.ctx.getWebSockets("signal")) {
        if (peer === ws) continue;
        try {
          peer.send(message);
        } catch {}
      }
      return;
    }

    if (meta.kind === "mesh") {
      let bytes;
      if (message instanceof ArrayBuffer) {
        bytes = new Uint8Array(message);
      } else if (ArrayBuffer.isView(message)) {
        bytes = new Uint8Array(message.buffer, message.byteOffset, message.byteLength);
      } else {
        // Active HTTP/text probe on binary Mesh socket -> silent close with 0 bytes sent.
        try {
          ws.close(1008, "");
        } catch {}
        return;
      }

      const wasm = await ensureGoWasmReady();
      await this.ensureMeshNode(wasm, new URLSearchParams());
      const connId = meta.connId;
      if (!connId) {
        try {
          ws.close(1008, "");
        } catch {}
        return;
      }

      this.meshSockets.set(connId, ws);
      if (!this.activeConns.has(connId)) {
        if (meta.authed) {
          // Isolate woke from hibernation: close silently so client re-handshakes cleanly.
          this.meshSockets.delete(connId);
          try {
            ws.close(1012, "");
          } catch {}
          return;
        }
        this.activeConns.add(connId);
        wasm.onConnect(connId);
      }
      wasm.onMessage(connId, bytes);
    }
  }

  async webSocketClose(ws) {
    const meta = ws.deserializeAttachment() || {};
    if (meta.kind === "mesh" && meta.connId) {
      this.meshSockets.delete(meta.connId);
      this.activeConns.delete(meta.connId);
      if (globalThis.aethermeshWasm) {
        globalThis.aethermeshWasm.onDisconnect(meta.connId);
      }
    }
  }

  async webSocketError(ws) {
    await this.webSocketClose(ws);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const upgrade = (request.headers.get("Upgrade") || "").toLowerCase();

    if ((url.pathname === "/signal" || url.pathname === "/mesh") && upgrade === "websocket") {
      const topic = url.searchParams.get("topic") || "";
      if (!topic || topic.length > 128) {
        return new Response("Bad Request", { status: 400 });
      }
      const prefix = url.pathname === "/mesh" ? "mesh:" : "sig:";
      const stub = env.MESH_ROOM.getByName(prefix + topic);
      return stub.fetch(request);
    }

    if (url.pathname === "/ice" && request.method === "POST") {
      const expected = env.ICE_API_TOKEN || "";
      const auth = request.headers.get("Authorization") || "";
      const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
      if (!expected || !timingSafeEqualStr(token, expected)) {
        return new Response("Not Found", { status: 404 });
      }
      if (!env.TURN_KEY_ID || !env.TURN_API_TOKEN) {
        return Response.json({ error: "turn_not_configured" }, { status: 503 });
      }
      const turnResp = await fetch(
        `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(env.TURN_KEY_ID)}/credentials/generate-ice-servers`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${env.TURN_API_TOKEN}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ ttl: 86400 }),
        }
      );
      const data = await turnResp.text();
      return new Response(data, {
        status: turnResp.status,
        headers: { "Content-Type": "application/json" },
      });
    }

    // Active-probe defense: return plain 404 with zero AetherMesh headers or body hints.
    return new Response("Not Found", { status: 404 });
  },
};
