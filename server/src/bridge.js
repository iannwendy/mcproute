import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { scrubSecretValues } from "./audit.js";
import { summarizeText } from "./catalog.js";
import { expandHome } from "./config.js";
import { getDefaultDaemonPaths, probeUnixSocket } from "./daemon.js";
import { jsonSchemaToZodShape } from "./pinning.js";
import { META_TOOL_DEFS } from "./schemas.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const daemonEntryPath = path.join(__dirname, "daemon-entry.js");
const MAX_CLIENT_BUFFER_BYTES = 8 * 1024 * 1024;

function jsonResult(data, isError = false) {
  return {
    content: [{ type: "text", text: JSON.stringify(data) }],
    ...(isError ? { isError: true } : {}),
  };
}

export async function ensureDaemonRunning({
  socketPath,
  registryPath,
  cachePath,
  auditPath,
  dashboard = false,
  dashboardPort = 4319,
  waitMs = 5000,
} = {}) {
  const targetSock = expandHome(socketPath || getDefaultDaemonPaths().socketPath);
  if (await probeUnixSocket(targetSock)) {
    return { started: false, socketPath: targetSock };
  }

  const env = {
    ...process.env,
    MCP_ROUTER_SOCKET: targetSock,
    ...(registryPath ? { MCP_ROUTER_REGISTRY: registryPath } : {}),
    ...(cachePath ? { MCP_ROUTER_CACHE: cachePath } : {}),
    ...(auditPath ? { MCP_ROUTER_AUDIT: auditPath } : {}),
    ...(dashboard ? { MCP_ROUTER_DASHBOARD: "1", MCP_ROUTER_DASHBOARD_PORT: String(dashboardPort) } : {}),
  };

  const child = spawn(process.execPath, [daemonEntryPath], {
    detached: true,
    stdio: "ignore",
    env,
  });

  let exitedEarly = false;
  let exitCode = null;
  child.once("exit", (code) => {
    exitedEarly = true;
    exitCode = code;
  });
  child.unref();

  const deadline = Date.now() + waitMs;
  while (Date.now() < deadline) {
    if (await probeUnixSocket(targetSock, 300)) {
      let realPid = child.pid;
      try {
        const metaPath = path.join(path.dirname(targetSock), "mcprouted.json");
        if (fs.existsSync(metaPath)) {
          const meta = JSON.parse(fs.readFileSync(metaPath, "utf8"));
          if (meta?.pid) realPid = meta.pid;
        }
      } catch {
        // fallback to spawned pid
      }
      return { started: true, pid: realPid, socketPath: targetSock };
    }
    if (exitedEarly) {
      // Re-probe once in case a concurrent sibling won the lock and bound the socket!
      if (await probeUnixSocket(targetSock, 400)) {
        return { started: false, socketPath: targetSock };
      }
      throw new Error(`mcprouted exited prematurely (code ${exitCode}) before listening on ${targetSock}`);
    }
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error(`Timed out waiting for mcprouted to listen on ${targetSock}`);
}

export class DaemonIpcClient {
  constructor({ socketPath, adminToken = null, onNotification = null, ensureAlive = null, onReconnect = null } = {}) {
    this.socketPath = expandHome(socketPath || getDefaultDaemonPaths().socketPath);
    this.adminToken = adminToken;
    this.onNotification = onNotification;
    this.ensureAlive = ensureAlive;
    this.onReconnect = onReconnect;
    this._socket = null;
    this._connectPromise = null;
    this._decoder = new StringDecoder("utf8");
    this._buffer = "";
    this._bufferBytes = 0;
    this._nextId = 1;
    this._pending = new Map();
    this._closed = false;
    this._hasConnectedOnce = false;
    this._reconnectTimer = null;
    this._reconnectDelayMs = 250;
  }

  _scheduleReconnect() {
    if (this._closed || this._reconnectTimer || !this.onReconnect) return;
    const delay = this._reconnectDelayMs;
    this._reconnectDelayMs = Math.min(5000, this._reconnectDelayMs * 2);
    this._reconnectTimer = setTimeout(async () => {
      this._reconnectTimer = null;
      if (this._closed) return;
      try {
        // Passive reconnect ONLY: do NOT revive a daemon intentionally stopped via `mcproute daemon stop`!
        await this.connect({ allowRevive: false });
      } catch {
        this._scheduleReconnect();
      }
    }, delay);
    this._reconnectTimer.unref?.();
  }

  async connect({ timeoutMs = 5000, allowRevive = true } = {}) {
    if (this._closed) throw new Error("DaemonIpcClient is closed.");
    if (this._socket && !this._socket.destroyed) return;
    if (this._connectPromise) return this._connectPromise;

    const doDial = () =>
      new Promise((resolve, reject) => {
        const sock = net.createConnection(this.socketPath);
        let settled = false;
        const timer = setTimeout(() => {
          if (settled) return;
          settled = true;
          sock.destroy();
          reject(new Error(`Connect to mcprouted timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        timer.unref?.();

        const onErr = (err) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          sock.destroy();
          reject(err);
        };
        sock.once("error", onErr);
        sock.once("connect", () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          sock.off("error", onErr);
          this._socket = sock;
          this._buffer = "";
          this._bufferBytes = 0;
          this._decoder = new StringDecoder("utf8");
          this._reconnectDelayMs = 250;
          this._attachListeners(sock);
          resolve();
        });
      });

    this._connectPromise = (async () => {
      try {
        await doDial();
      } catch (err) {
        if (allowRevive && this.ensureAlive && (err?.code === "ENOENT" || err?.code === "ECONNREFUSED")) {
          await this.ensureAlive();
          await doDial();
        } else {
          throw err;
        }
      }
      const wasReconnect = this._hasConnectedOnce;
      this._hasConnectedOnce = true;
      if (wasReconnect && this.onReconnect) {
        Promise.resolve(this.onReconnect()).catch(() => {});
      }
    })().finally(() => {
      this._connectPromise = null;
    });

    return this._connectPromise;
  }

  _attachListeners(sock) {
    sock.on("data", (chunk) => {
      if (this._socket !== sock) return;
      this._bufferBytes += chunk.length;
      if (this._bufferBytes > MAX_CLIENT_BUFFER_BYTES) {
        sock.destroy(new Error("IPC response frame exceeded max buffer size"));
        return;
      }
      this._buffer += this._decoder.write(chunk);

      let nl = this._buffer.indexOf("\n");
      while (nl !== -1) {
        const line = this._buffer.slice(0, nl).trim();
        this._buffer = this._buffer.slice(nl + 1);
        this._bufferBytes = Buffer.byteLength(this._buffer, "utf8");
        nl = this._buffer.indexOf("\n");
        if (!line) continue;
        try {
          const msg = JSON.parse(line);
          if (msg.notification) {
            this.onNotification?.(msg);
            continue;
          }
          const waiter = this._pending.get(msg.id);
          if (!waiter) continue;
          clearTimeout(waiter.timer);
          this._pending.delete(msg.id);
          if (msg.error) {
            waiter.reject(new Error(msg.error.message || "IPC error"));
          } else {
            waiter.resolve(msg.result);
          }
        } catch {
          // ignore malformed frame
        }
      }
    });

    const failAll = (reason) => {
      if (this._socket !== sock) return;
      this._socket = null;
      this._buffer = "";
      this._bufferBytes = 0;
      this._decoder = new StringDecoder("utf8");
      for (const [id, waiter] of this._pending.entries()) {
        clearTimeout(waiter.timer);
        waiter.reject(new Error(reason));
        this._pending.delete(id);
      }
      if (!this._closed) {
        this._scheduleReconnect();
      }
    };
    sock.on("close", () => failAll("Disconnected from mcprouted daemon"));
    sock.on("error", (err) => failAll(err?.message || "Daemon socket error"));
  }

  async call(method, params = {}, { timeoutMs = 120_000, useAdminToken = false } = {}) {
    if (this._closed) throw new Error("DaemonIpcClient is closed.");
    if (!this._socket || this._socket.destroyed) {
      await this.connect();
    }
    const id = this._nextId;
    this._nextId += 1;

    let tokenToSend = undefined;
    if (useAdminToken) {
      if (this.adminToken) {
        tokenToSend = this.adminToken;
      } else {
        const tokenPath = path.join(path.dirname(this.socketPath), "mcprouted.token");
        if (fs.existsSync(tokenPath)) {
          tokenToSend = fs.readFileSync(tokenPath, "utf8").trim();
        }
      }
    }

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this._pending.delete(id);
        reject(new Error(`Daemon IPC call "${method}" timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref?.();

      this._pending.set(id, { resolve, reject, timer });
      try {
        const frame = JSON.stringify({
          id,
          method,
          params,
          ...(tokenToSend ? { adminToken: tokenToSend } : {}),
        });
        this._socket.write(`${frame}\n`);
      } catch (err) {
        clearTimeout(timer);
        this._pending.delete(id);
        reject(err);
      }
    });
  }

  close() {
    this._closed = true;
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    const sock = this._socket;
    this._socket = null;
    for (const [id, waiter] of this._pending.entries()) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error("DaemonIpcClient closed"));
      this._pending.delete(id);
    }
    if (sock) {
      sock.destroy();
    }
  }
}

/**
 * Thin MCP Server Bridge: connects any AI client (Antigravity, Claude Code, Codex, Cursor)
 * to the single shared `mcprouted` daemon using shared META_TOOL_DEFS, auto-reconnecting
 * and re-syncing live pinned tools on daemon restart.
 */
export async function createBridgeServer({ socketPath, ensureAlive = null }) {
  const server = new McpServer({
    name: "mcp-router-bridge",
    version: "2.0.0",
  });

  const mirroredPins = new Map(); // exposedName -> { server, tool, signature, handle }

  let ipc;
  function syncMirroredPins(pinList = []) {
    const desired = new Map(pinList.map((p) => [p.exposedName, p]));
    for (const [exposedName, entry] of [...mirroredPins.entries()]) {
      const next = desired.get(exposedName);
      const nextSig = next ? JSON.stringify({ d: next.description, s: next.inputSchema, a: next.annotations }) : null;
      if (!next || nextSig !== entry.signature) {
        try {
          entry.handle.remove();
        } catch {
          // ignore
        }
        mirroredPins.delete(exposedName);
      }
    }
    for (const [exposedName, p] of desired.entries()) {
      if (mirroredPins.has(exposedName)) continue;
      try {
        const sig = JSON.stringify({ d: p.description, s: p.inputSchema, a: p.annotations });
        const zodShape = jsonSchemaToZodShape(p.inputSchema);
        const handle = server.registerTool(
          exposedName,
          {
            description: `[Pinned ${p.server}/${p.tool}] ${summarizeText(p.description || "", 200)}`,
            inputSchema: z.object(zodShape).passthrough(),
            ...(p.annotations ? { annotations: p.annotations } : {}),
          },
          async (args) => {
            try {
              return await ipc.call("call_tool", { server: p.server, tool: p.tool, arguments: args || {} });
            } catch (err) {
              return jsonResult(
                { error: "DAEMON_IPC_ERROR", message: scrubSecretValues(err?.message || String(err)) },
                true
              );
            }
          }
        );
        mirroredPins.set(exposedName, { server: p.server, tool: p.tool, signature: sig, handle });
      } catch {
        // Isolate malformed pin schemas so remaining pins still sync
      }
    }
  }

  ipc = new DaemonIpcClient({
    socketPath,
    ensureAlive,
    onNotification: (msg) => {
      if (msg.notification === "pins_changed" && Array.isArray(msg.pinned)) {
        syncMirroredPins(msg.pinned);
      }
    },
    onReconnect: async () => {
      const latest = await ipc.call("list_pinned");
      syncMirroredPins(latest?.pinned || []);
    },
  });

  const safeJsonRpc = async (method, params) => {
    try {
      const res = await ipc.call(method, params);
      if (res?._isError) {
        const { _isError, ...clean } = res;
        return jsonResult(clean, true);
      }
      return jsonResult(res, Boolean(res?.error));
    } catch (err) {
      return jsonResult(
        {
          error: "DAEMON_IPC_ERROR",
          message: scrubSecretValues(err?.message || String(err)),
          hint: "Check `mcproute daemon status` or restart `mcprouted`.",
        },
        true
      );
    }
  };

  server.registerTool("router_list_servers", META_TOOL_DEFS.router_list_servers, (params) =>
    safeJsonRpc("list_servers", params)
  );
  server.registerTool("router_search_tools", META_TOOL_DEFS.router_search_tools, (params) =>
    safeJsonRpc("search_tools", params)
  );
  server.registerTool("router_describe_tool", META_TOOL_DEFS.router_describe_tool, (params) =>
    safeJsonRpc("describe_tools", params)
  );
  server.registerTool("router_call_tool", META_TOOL_DEFS.router_call_tool, async (params) => {
    try {
      return await ipc.call("call_tool", params);
    } catch (err) {
      return jsonResult({ error: "DAEMON_IPC_ERROR", message: scrubSecretValues(err?.message || String(err)) }, true);
    }
  });
  server.registerTool("router_batch_call", META_TOOL_DEFS.router_batch_call, async (params) => {
    try {
      // daemon `batch_call` returns a Context-Firewalled MCP CallToolResult directly!
      return await ipc.call("batch_call", params);
    } catch (err) {
      return jsonResult({ error: "DAEMON_IPC_ERROR", message: scrubSecretValues(err?.message || String(err)) }, true);
    }
  });
  server.registerTool("router_manage_server", META_TOOL_DEFS.router_manage_server, (params) =>
    safeJsonRpc("manage_server", params)
  );
  server.registerTool("router_register_server", META_TOOL_DEFS.router_register_server, (params) =>
    safeJsonRpc("register_server", params)
  );
  server.registerTool("router_search_skills", META_TOOL_DEFS.router_search_skills, (params) =>
    safeJsonRpc("search_skills", params)
  );

  await ipc.connect();
  const initialPins = await ipc.call("list_pinned");
  syncMirroredPins(initialPins?.pinned || []);

  return {
    server,
    ipc,
    async shutdown() {
      ipc.close();
      await server.close();
    },
  };
}
