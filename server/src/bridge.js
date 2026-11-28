import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { summarizeText } from "./catalog.js";
import { getDefaultDaemonPaths, probeUnixSocket } from "./daemon.js";
import { jsonSchemaToZodShape } from "./pinning.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const daemonEntryPath = path.join(__dirname, "daemon-entry.js");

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
  const targetSock = socketPath || getDefaultDaemonPaths().socketPath;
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
  child.unref();

  const deadline = Date.now() + waitMs;
  while (Date.now() < deadline) {
    if (await probeUnixSocket(targetSock, 300)) {
      return { started: true, pid: child.pid, socketPath: targetSock };
    }
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error(`Timed out waiting for mcprouted to listen on ${targetSock}`);
}

export class DaemonIpcClient {
  constructor({ socketPath, adminToken = null, onNotification = null } = {}) {
    this.socketPath = socketPath || getDefaultDaemonPaths().socketPath;
    this.adminToken = adminToken;
    this.onNotification = onNotification;
    this._socket = null;
    this._buffer = "";
    this._nextId = 1;
    this._pending = new Map();
    this._closed = false;
  }

  async connect() {
    if (this._socket && !this._socket.destroyed) return;
    await new Promise((resolve, reject) => {
      const sock = net.createConnection(this.socketPath);
      const onErr = (err) => {
        sock.destroy();
        reject(err);
      };
      sock.once("error", onErr);
      sock.once("connect", () => {
        sock.off("error", onErr);
        this._socket = sock;
        this._attachListeners(sock);
        resolve();
      });
    });
  }

  _attachListeners(sock) {
    sock.on("data", (chunk) => {
      this._buffer += chunk.toString("utf8");
      let nl = this._buffer.indexOf("\n");
      while (nl !== -1) {
        const line = this._buffer.slice(0, nl).trim();
        this._buffer = this._buffer.slice(nl + 1);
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
      this._socket = null;
      for (const [id, waiter] of this._pending.entries()) {
        clearTimeout(waiter.timer);
        waiter.reject(new Error(reason));
        this._pending.delete(id);
      }
    };
    sock.on("close", () => failAll("Disconnected from mcprouted daemon"));
    sock.on("error", (err) => failAll(err?.message || "Daemon socket error"));
  }

  async call(method, params = {}, { timeoutMs = 120_000, useAdminToken = false } = {}) {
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
      const frame = JSON.stringify({
        id,
        method,
        params,
        ...(tokenToSend ? { adminToken: tokenToSend } : {}),
      });
      this._socket.write(`${frame}\n`);
    });
  }

  close() {
    this._closed = true;
    if (this._socket) {
      this._socket.destroy();
      this._socket = null;
    }
  }
}

/**
 * Thin MCP Server Bridge: connects any AI client (Antigravity, Claude Code, Codex, Cursor)
 * to the single shared `mcprouted` daemon, mirroring the 8 meta-tools AND dynamically
 * mirroring live pinned tools pushed from the daemon!
 */
export async function createBridgeServer({ socketPath }) {
  const server = new McpServer({
    name: "mcp-router-bridge",
    version: "2.0.0",
  });

  const mirroredPins = new Map(); // exposedName -> { server, tool, handle }

  const ipc = new DaemonIpcClient({
    socketPath,
    onNotification: (msg) => {
      if (msg.notification === "pins_changed" && Array.isArray(msg.pinned)) {
        syncMirroredPins(msg.pinned);
      }
    },
  });

  function syncMirroredPins(pinList = []) {
    const desired = new Map(pinList.map((p) => [p.exposedName, p]));
    for (const [exposedName, entry] of [...mirroredPins.entries()]) {
      if (!desired.has(exposedName)) {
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
      const zodShape = jsonSchemaToZodShape(p.inputSchema);
      const handle = server.registerTool(
        exposedName,
        {
          description: `[Pinned ${p.server}/${p.tool}] ${summarizeText(p.description || "", 200)}`,
          inputSchema: z.object(zodShape).passthrough(),
          ...(p.annotations ? { annotations: p.annotations } : {}),
        },
        async (args) => ipc.call("call_tool", { server: p.server, tool: p.tool, arguments: args || {} })
      );
      mirroredPins.set(exposedName, { server: p.server, tool: p.tool, handle });
    }
  }

  // Register the exact same 8 meta-tools proxied to mcprouted
  server.registerTool(
    "router_list_servers",
    {
      description: "List backend MCP servers, states, active profile, pinned tools, and token savings (via shared daemon).",
      inputSchema: { includeDisabled: z.boolean().optional() },
    },
    async (params) => jsonResult(await ipc.call("list_servers", params))
  );

  server.registerTool(
    "router_search_tools",
    {
      description: "Search backend MCP tools using hybrid BM25 + EN/VI synonyms + semantic ranking (via shared daemon).",
      inputSchema: {
        query: z.string().optional(),
        server: z.string().optional(),
        limit: z.number().int().min(1).max(25).optional(),
        includeSchema: z.boolean().optional(),
        topSchemas: z.number().int().min(1).max(5).optional(),
        includeSkills: z.boolean().optional(),
        autoProbe: z.boolean().optional(),
        mode: z.enum(["hybrid", "bm25"]).optional(),
      },
    },
    async (params) => jsonResult(await ipc.call("search_tools", params))
  );

  server.registerTool(
    "router_describe_tool",
    {
      description: "Fetch full inputSchema and annotations for 1-5 backend tools (via shared daemon).",
      inputSchema: {
        tools: z.array(z.object({ server: z.string(), tool: z.string() })).min(1).max(5),
        wakeIfMissing: z.boolean().optional(),
      },
    },
    async (params) => {
      const res = await ipc.call("describe_tools", params);
      if (res?._isError) {
        const { _isError, ...clean } = res;
        return jsonResult(clean, true);
      }
      return jsonResult(res);
    }
  );

  server.registerTool(
    "router_call_tool",
    {
      description: "Invoke a backend MCP tool through the shared daemon (Guardrails 2.0, validation, firewall, audit).",
      inputSchema: {
        server: z.string(),
        tool: z.string(),
        arguments: z.record(z.any()).optional(),
        rawOutput: z.boolean().optional(),
        maxOutputChars: z.number().int().min(500).max(200000).optional(),
        bypassCache: z.boolean().optional(),
      },
    },
    async (params) => ipc.call("call_tool", params)
  );

  server.registerTool(
    "router_batch_call",
    {
      description: "Execute parallel/sequential batch calls or named workflow macros (via shared daemon).",
      inputSchema: {
        macro: z.string().optional(),
        inputs: z.record(z.any()).optional(),
        mode: z.enum(["parallel", "sequential"]).optional(),
        stopOnError: z.boolean().optional(),
        steps: z
          .array(
            z.object({
              id: z.string().optional(),
              server: z.string(),
              tool: z.string(),
              arguments: z.record(z.any()).optional(),
              rawOutput: z.boolean().optional(),
              maxOutputChars: z.number().int().min(500).max(200000).optional(),
              bypassCache: z.boolean().optional(),
            })
          )
          .min(1)
          .max(20)
          .optional(),
      },
    },
    async (params) => {
      const res = await ipc.call("batch_call", params);
      return jsonResult(res, Boolean(res?.error || res?.hasErrors));
    }
  );

  server.registerTool(
    "router_manage_server",
    {
      description: "Control backend lifecycle, profiles, pins, resources, prompts, and metrics (via shared daemon).",
      inputSchema: {
        action: z.enum([
          "status",
          "wake",
          "sleep",
          "refresh_catalog",
          "sync_discovered",
          "probe_missing",
          "unregister",
          "set_profile",
          "list_profiles",
          "pin_tool",
          "unpin_tool",
          "list_resources",
          "read_resource",
          "list_prompts",
          "get_prompt",
          "metrics",
          "clear_cache",
          "stderr_tail",
        ]),
        server: z.string().optional(),
        live: z.boolean().optional(),
        profile: z.string().optional(),
        prewarm: z.boolean().optional(),
        persist: z.boolean().optional(),
        tool: z.string().optional(),
        uri: z.string().optional(),
        promptName: z.string().optional(),
        promptArgs: z.record(z.string()).optional(),
      },
    },
    async (params) => {
      try {
        const res = await ipc.call("manage_server", params);
        if (res?._isError) {
          const { _isError, ...clean } = res;
          return jsonResult(clean, true);
        }
        return jsonResult(res);
      } catch (err) {
        return jsonResult({ error: err?.message || String(err) }, true);
      }
    }
  );

  server.registerTool(
    "router_register_server",
    {
      description: "Register or update a backend MCP server in the shared daemon.",
      inputSchema: {
        id: z.string().regex(/^[a-z0-9][a-z0-9_-]{0,63}$/),
        transport: z.enum(["stdio", "http", "sse"]),
        command: z.string().optional(),
        args: z.array(z.string()).optional(),
        cwd: z.string().optional(),
        env: z.record(z.string()).optional(),
        url: z.string().optional(),
        headers: z.record(z.string()).optional(),
        enabled: z.boolean().optional(),
        idleTimeoutSec: z.number().min(0).max(86400).optional(),
        memoizeTtlSec: z.number().min(0).max(3600).optional(),
        description: z.string(),
        tags: z.array(z.string()).optional(),
        policy: z.record(z.any()).optional(),
        probeAndSleep: z.boolean().optional(),
      },
    },
    async (params) => {
      try {
        const res = await ipc.call("register_server", params);
        if (res?._isError) {
          const { _isError, ...clean } = res;
          return jsonResult(clean, true);
        }
        return jsonResult(res);
      } catch (err) {
        return jsonResult({ error: err?.message || String(err) }, true);
      }
    }
  );

  server.registerTool(
    "router_search_skills",
    {
      description: "Search SKILL.md runbooks or read a specific section/TOC (via shared daemon).",
      inputSchema: {
        query: z.string().optional(),
        filter: z.enum(["all", "disabled-plugins", "plugins", "library"]).optional(),
        limit: z.number().int().min(1).max(25).optional(),
        refresh: z.boolean().optional(),
        includeToc: z.boolean().optional(),
        readSkill: z.string().optional(),
        section: z.string().optional(),
        tocOnly: z.boolean().optional(),
      },
    },
    async (params) => {
      const res = await ipc.call("search_skills", params);
      return jsonResult(res, Boolean(res?.error));
    }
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
