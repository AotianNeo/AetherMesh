import "./wasm_exec.js";
import wasmModule from "./aethermesh.wasm";
import { connect } from "cloudflare:sockets";

let bootPromise = null;
const tcpSockets = new Map();

function ensureBridges() {
  if (!globalThis.__cfTCPConnect) {
    globalThis.__cfTCPConnect = async (socketId, host, port) => {
      const sock = connect({ hostname: host, port });
      const writer = sock.writable.getWriter();
      tcpSockets.set(socketId, { sock, writer });

      (async () => {
        const reader = sock.readable.getReader();
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) {
              if (typeof globalThis.__cfOnTCPClose === "function") {
                globalThis.__cfOnTCPClose(socketId, "EOF");
              }
              break;
            }
            if (value && value.byteLength > 0 && typeof globalThis.__cfOnTCPData === "function") {
              globalThis.__cfOnTCPData(socketId, value);
            }
          }
        } catch (err) {
          if (typeof globalThis.__cfOnTCPClose === "function") {
            globalThis.__cfOnTCPClose(socketId, err?.message || "read error");
          }
        } finally {
          tcpSockets.delete(socketId);
          try {
            reader.releaseLock();
          } catch {}
        }
      })();
    };
  }

  if (!globalThis.__cfTCPWrite) {
    globalThis.__cfTCPWrite = (socketId, uint8Arr) => {
      const entry = tcpSockets.get(socketId);
      if (!entry) return "socket closed";
      entry.writer.write(uint8Arr.slice()).catch((err) => {
        if (typeof globalThis.__cfOnTCPClose === "function") {
          globalThis.__cfOnTCPClose(socketId, err?.message || "write error");
        }
        tcpSockets.delete(socketId);
      });
      return "";
    };
  }

  if (!globalThis.__cfTCPClose) {
    globalThis.__cfTCPClose = (socketId) => {
      const entry = tcpSockets.get(socketId);
      if (!entry) return;
      tcpSockets.delete(socketId);
      try {
        entry.writer.close().catch(() => {});
      } catch {}
      try {
        entry.sock.close().catch(() => {});
      } catch {}
    };
  }
}

export async function ensureGoWasmReady() {
  if (globalThis.aethermeshWasm) {
    return globalThis.aethermeshWasm;
  }
  if (!bootPromise) {
    bootPromise = (async () => {
      ensureBridges();
      const go = new globalThis.Go();
      const instance = await WebAssembly.instantiate(wasmModule, go.importObject);
      // Go's main() blocks on `select {}`, so do not await go.run(instance).
      go.run(instance).catch((err) => {
        console.error("aethermesh wasm exited:", err);
        bootPromise = null;
      });
      for (let i = 0; i < 100; i++) {
        if (globalThis.aethermeshWasm) {
          return globalThis.aethermeshWasm;
        }
        await new Promise((r) => setTimeout(r, 10));
      }
      throw new Error("aethermeshWasm bridge did not initialize in time");
    })();
  }
  return bootPromise;
}
