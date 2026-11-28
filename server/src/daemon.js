import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { scrubSecretValues } from "./audit.js";
import { expandHome } from "./config.js";
import { createRouterRuntime } from "./server.js";

const MAX_IPC_LINE_BYTES = 4 * 1024 * 1024; // 4MB per JSON-RPC line cap

export function getDefaultDaemonPaths() {
  const baseDir = expandHome(process.env.MCP_ROUTER_HOME || path.join(os.homedir(), ".mcproute"));
  return {
    baseDir,
    socketPath: process.env.MCP_ROUTER_SOCKET || path.join(baseDir, "mcprouted.sock"),
    metaPath: path.join(baseDir, "mcprouted.json"),
    tokenPath: path.join(baseDir, "mcprouted.token"),
  };
}

function ensurePrivateDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(dirPath);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error(`Unsafe daemon directory "${dirPath}": must be a real directory.`);
  }
  try {
    fs.chmodSync(dirPath, 0o700);
  } catch {
    // ignore on platforms without POSIX chmod
  }
}

export function probeUnixSocket(socketPath, timeoutMs = 800) {
  return new Promise((resolve) => {
    if (!fs.existsSync(socketPath)) return resolve(false);
    const sock = net.createConnection(socketPath);
    let settled = false;
    const done = (alive) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      resolve(alive);
    };
    const timer = setTimeout(() => done(false), timeoutMs);
    timer.unref?.();
    sock.once("connect", () => {
      clearTimeout(timer);
      done(true);
    });
    sock.once("error", () => {
      clearTimeout(timer);
      done(false);
    });
  });
}

function timingSafeTokenEqual(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string" || !provided || !expected) return false;
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Shared Local Daemon Hub (`mcprouted`):
 * Runs ONE shared router runtime (pool, catalog, audit, profiles, pins, approvals)
 * over a 0600 Unix domain socket so Antigravity, Claude Code, Codex, Cursor, and CLI
 * share warm backends with zero duplicate RAM/port collisions.
 */
export async function startDaemon({
  socketPath,
  metaPath,
  tokenPath,
  registryPath,
  cachePath,
  auditPath,
  autoSyncOnBoot = true,
  workspaceDir = null,
  approvalHandler = null,
  onStartDashboard = null,
} = {}) {
  const defaults = getDefaultDaemonPaths();
  const sockPath = expandHome(socketPath || defaults.socketPath);
  const infoPath = expandHome(metaPath || path.join(path.dirname(sockPath), "mcprouted.json"));
  const adminTokenPath = expandHome(tokenPath || path.join(path.dirname(sockPath), "mcprouted.token"));

  ensurePrivateDir(path.dirname(sockPath));

  // Stale socket check & cleanup
  if (fs.existsSync(sockPath)) {
    const alive = await probeUnixSocket(sockPath);
    if (alive) {
      throw new Error(`mcprouted is already running on ${sockPath}`);
    }
    try {
      fs.unlinkSync(sockPath);
    } catch {
      // ignore race
    }
  }

  const adminToken = crypto.randomBytes(24).toString("hex");
  fs.writeFileSync(adminTokenPath, `${adminToken}\n`, { mode: 0o600 });
  try {
    fs.chmodSync(adminTokenPath, 0o600);
  } catch {
    // ignore
  }

  const runtime = createRouterRuntime({
    registryPath,
    cachePath,
    auditPath,
    autoSyncOnBoot,
    workspaceDir,
    approvalHandler,
  });

  const startedAt = Date.now();
  const sockets = new Set();
  let dashboardInfo = null;
  let closed = false;

  const getDetailedPins = () =>
    runtime.pinManager.listPinned().map((p) => {
      const meta = runtime.catalog.getTool(p.server, p.tool);
      return {
        ...p,
        description: meta?.description || "",
        inputSchema: meta?.inputSchema || { type: "object", properties: {} },
        ...(meta?.annotations ? { annotations: meta.annotations } : {}),
      };
    });

  const broadcast = (payload) => {
    const line = `${JSON.stringify(payload)}\n`;
    for (const sock of sockets) {
      if (!sock.destroyed && sock.writable) {
        sock.write(line);
      }
    }
  };

  const unsubPins = runtime.pinManager.subscribe(() => {
    broadcast({ notification: "pins_changed", pinned: getDetailedPins() });
  });

  async function handleRpc(req) {
    const method = req?.method;
    const params = req?.params && typeof req.params === "object" ? req.params : {};
    const isAdmin = timingSafeTokenEqual(req?.adminToken, adminToken);

    switch (method) {
      case "ping":
        return {
          ok: true,
          version: "2.0.0",
          pid: process.pid,
          socketPath: sockPath,
          uptimeSec: Math.round((Date.now() - startedAt) / 1000),
          connectedClients: sockets.size,
          activeProfile: runtime.profiles.getActiveProfile().name,
          dashboardUrl: dashboardInfo?.url || null,
        };
      case "list_servers":
        return runtime.actions.listServers(params);
      case "search_tools":
        return runtime.actions.searchTools(params);
      case "describe_tools":
        return runtime.actions.describeTools(params);
      case "call_tool":
        return runtime.invokeTool(params);
      case "batch_call":
        return runtime.actions.batchCall(params);
      case "manage_server":
        return runtime.actions.manageServer(params, { trustedCaller: isAdmin });
      case "register_server":
        return runtime.actions.registerServer(params, { trustedCaller: isAdmin });
      case "search_skills":
        return runtime.actions.searchSkills(params);
      case "list_pinned":
        return { pinned: getDetailedPins() };
      case "list_approvals":
        if (!isAdmin) throw new Error("UNAUTHORIZED: adminToken required for list_approvals");
        return { pending: runtime.approvals.listPending() };
      case "resolve_approval":
        if (!isAdmin) throw new Error("UNAUTHORIZED: adminToken required for resolve_approval");
        return {
          resolved: runtime.approvals.resolve(params.id, Boolean(params.approved), params.decidedBy || "cli"),
        };
      case "shutdown":
        if (!isAdmin) throw new Error("UNAUTHORIZED: adminToken required for shutdown");
        setImmediate(() => stop().catch(() => {}));
        return { shuttingDown: true };
      default:
        throw new Error(`Unknown IPC method "${method}"`);
    }
  }

  const netServer = net.createServer((socket) => {
    sockets.add(socket);
    let buffer = "";

    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      if (Buffer.byteLength(buffer, "utf8") > MAX_IPC_LINE_BYTES) {
        socket.write(`${JSON.stringify({ id: null, error: { code: -32600, message: "IPC payload limit exceeded" } })}\n`);
        socket.destroy();
        return;
      }

      let newlineIdx = buffer.indexOf("\n");
      while (newlineIdx !== -1) {
        const line = buffer.slice(0, newlineIdx).trim();
        buffer = buffer.slice(newlineIdx + 1);
        newlineIdx = buffer.indexOf("\n");
        if (!line) continue;

        let req;
        try {
          req = JSON.parse(line);
        } catch {
          socket.write(`${JSON.stringify({ id: null, error: { code: -32700, message: "Parse error" } })}\n`);
          continue;
        }

        const reqId = req?.id ?? null;
        handleRpc(req)
          .then((result) => {
            if (!socket.destroyed && socket.writable) {
              socket.write(`${JSON.stringify({ id: reqId, result })}\n`);
            }
          })
          .catch((err) => {
            if (!socket.destroyed && socket.writable) {
              socket.write(
                `${JSON.stringify({
                  id: reqId,
                  error: { code: -32000, message: scrubSecretValues(err?.message || String(err)) },
                })}\n`
              );
            }
          });
      }
    });

    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => sockets.delete(socket));
  });

  await new Promise((resolve, reject) => {
    netServer.once("error", reject);
    netServer.listen(sockPath, () => {
      netServer.off("error", reject);
      resolve();
    });
  });

  // Restrict socket access strictly to current user (0600)
  try {
    fs.chmodSync(sockPath, 0o600);
  } catch {
    // ignore
  }

  if (typeof onStartDashboard === "function") {
    dashboardInfo = await onStartDashboard(runtime, adminToken);
  }

  const writeMeta = () => {
    const meta = {
      pid: process.pid,
      version: "2.0.0",
      socketPath: sockPath,
      registryPath: runtime.registryStore.registryPath,
      startedAt: new Date(startedAt).toISOString(),
      dashboardUrl: dashboardInfo?.url || null,
    };
    fs.writeFileSync(infoPath, `${JSON.stringify(meta, null, 2)}\n`, { mode: 0o600 });
  };
  writeMeta();

  async function stop() {
    if (closed) return;
    closed = true;
    unsubPins();
    for (const sock of sockets) {
      sock.destroy();
    }
    sockets.clear();
    if (dashboardInfo?.close) {
      await dashboardInfo.close().catch(() => {});
    }
    await new Promise((resolve) => netServer.close(() => resolve()));
    await runtime.shutdown();
    for (const p of [sockPath, infoPath]) {
      try {
        if (fs.existsSync(p)) fs.unlinkSync(p);
      } catch {
        // ignore
      }
    }
  }

  return {
    socketPath: sockPath,
    metaPath: infoPath,
    tokenPath: adminTokenPath,
    adminToken,
    runtime,
    dashboardInfo,
    stop,
  };
}
