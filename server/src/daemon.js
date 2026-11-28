import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { scrubSecretValues } from "./audit.js";
import { expandHome } from "./config.js";
import { auditDirectMcps } from "./onboarding.js";
import { createRouterRuntime } from "./server.js";

const MAX_IPC_LINE_BYTES = 4 * 1024 * 1024;
const MAX_IPC_CLIENTS = 64;
const MAX_INFLIGHT_PER_SOCKET = 32;
const MAX_SOCKET_BACKPRESSURE_BYTES = 2 * 1024 * 1024;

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
  if (typeof process.getuid === "function" && stat.uid !== process.getuid()) {
    throw new Error(`Unsafe daemon directory "${dirPath}": not owned by current user.`);
  }
  try {
    fs.chmodSync(dirPath, 0o700);
  } catch {
    // checked below
  }
  const checked = fs.lstatSync(dirPath);
  if (process.platform !== "win32" && (checked.mode & 0o077) !== 0) {
    throw new Error(`Unsafe daemon directory "${dirPath}": must not be group/world accessible.`);
  }
}

function atomicWritePrivate(filePath, content) {
  const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, content, { mode: 0o600, flag: "wx" });
  fs.renameSync(tmp, filePath);
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // ignore
  }
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function acquireDaemonLock(lockPath) {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const fd = fs.openSync(lockPath, "wx", 0o600);
      fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, ts: Date.now() }));
      fs.closeSync(fd);
      return true;
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
      try {
        const existing = JSON.parse(fs.readFileSync(lockPath, "utf8"));
        if (isPidAlive(existing?.pid)) {
          return false;
        }
      } catch {
        // Corrupt lockfile -> treat as stale if older than 5s
        try {
          const stat = fs.lstatSync(lockPath);
          if (Date.now() - stat.mtimeMs < 5000) return false;
        } catch {
          continue;
        }
      }
      try {
        fs.unlinkSync(lockPath);
      } catch {
        // retry race
      }
    }
  }
  return false;
}

export function probeUnixSocket(socketPath, timeoutMs = 800) {
  return new Promise((resolve) => {
    const resolved = expandHome(socketPath);
    if (!fs.existsSync(resolved)) return resolve(false);
    const sock = net.createConnection(resolved);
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
 * - Exclusive atomic lockfile preventing dual-spawn token clobber races
 * - 0600 Unix domain socket inside 0700 user-owned directory
 * - Strict privilege separation (untrusted `ping` NEVER leaks admin/dashboard tokens)
 * - Decoupled Dashboard auth token & dynamic `start_dashboard` / `create_dashboard_login` admin RPCs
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
  onStopped = null,
} = {}) {
  const defaults = getDefaultDaemonPaths();
  const sockPath = expandHome(socketPath || defaults.socketPath);
  const infoPath = expandHome(metaPath || path.join(path.dirname(sockPath), "mcprouted.json"));
  const adminTokenPath = expandHome(tokenPath || path.join(path.dirname(sockPath), "mcprouted.token"));
  const lockPath = `${sockPath}.lock`;

  ensurePrivateDir(path.dirname(sockPath));
  ensurePrivateDir(path.dirname(infoPath));
  ensurePrivateDir(path.dirname(adminTokenPath));

  if (!acquireDaemonLock(lockPath)) {
    throw new Error(`mcprouted startup lock is held or daemon is already running on ${sockPath}`);
  }

  let runtime = null;
  let netServer = null;
  let unsubPins = null;
  let dashboardInfo = null;
  let dashboardStartPromise = null;
  let closed = false;
  let ownsSocket = false;
  let ownsToken = false;
  let ownsMeta = false;
  const sockets = new Set();
  const adminToken = crypto.randomBytes(24).toString("hex");

  const cleanupOwnedFiles = () => {
    if (ownsSocket) {
      try {
        const st = fs.lstatSync(sockPath);
        if (!st.isSymbolicLink()) fs.unlinkSync(sockPath);
      } catch {
        // ignore
      }
      ownsSocket = false;
    }
    if (ownsMeta) {
      try {
        fs.unlinkSync(infoPath);
      } catch {
        // ignore
      }
      ownsMeta = false;
    }
    if (ownsToken) {
      try {
        fs.unlinkSync(adminTokenPath);
      } catch {
        // ignore
      }
      ownsToken = false;
    }
    try {
      fs.unlinkSync(lockPath);
    } catch {
      // ignore
    }
  };

  async function stop() {
    if (closed) return;
    closed = true;
    unsubPins?.();
    for (const sock of sockets) {
      try {
        sock.end();
      } catch {
        // ignore
      }
    }
    await new Promise((r) => setTimeout(r, 40));
    for (const sock of sockets) {
      sock.destroy();
    }
    sockets.clear();
    if (dashboardInfo?.close) {
      await dashboardInfo.close().catch(() => {});
      dashboardInfo = null;
    }
    if (netServer) {
      await new Promise((resolve) => netServer.close(() => resolve()));
      netServer = null;
    }
    if (runtime) {
      await runtime.shutdown().catch(() => {});
      runtime = null;
    }
    cleanupOwnedFiles();
    onStopped?.();
  }

  try {
    // Check stale socket using lstat (NEVER unlink symlinks or live sockets or non-socket files!)
    let sockStat = null;
    try {
      sockStat = fs.lstatSync(sockPath);
    } catch {
      sockStat = null;
    }
    if (sockStat) {
      if (sockStat.isSymbolicLink()) {
        throw new Error(`Refusing to unlink symlink at socket path "${sockPath}".`);
      }
      if (!sockStat.isSocket()) {
        throw new Error(`Refusing to overwrite non-socket file at "${sockPath}".`);
      }
      if (await probeUnixSocket(sockPath)) {
        throw new Error(`mcprouted is already running on ${sockPath}`);
      }
      fs.unlinkSync(sockPath);
    }

    runtime = createRouterRuntime({
      registryPath,
      cachePath,
      auditPath,
      autoSyncOnBoot,
      workspaceDir,
      approvalHandler,
    });

    const startedAt = Date.now();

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
        if (sock.destroyed || !sock.writable) continue;
        if (sock.writableLength > MAX_SOCKET_BACKPRESSURE_BYTES) {
          sock.destroy();
          sockets.delete(sock);
          continue;
        }
        sock.write(line);
      }
    };

    unsubPins = runtime.pinManager.subscribe(() => {
      broadcast({ notification: "pins_changed", pinned: getDetailedPins() });
    });

    const writeMeta = () => {
      // NEVER write tokenized URLs to mcprouted.json!
      const meta = {
        pid: process.pid,
        version: "2.0.0",
        socketPath: sockPath,
        registryPath: runtime.registryStore.registryPath,
        startedAt: new Date(startedAt).toISOString(),
        dashboardBaseUrl: dashboardInfo?.baseUrl || null,
      };
      atomicWritePrivate(infoPath, `${JSON.stringify(meta, null, 2)}\n`);
      ownsMeta = true;
    };

    async function ensureDashboardStarted(port = 4319) {
      if (dashboardInfo) return dashboardInfo;
      if (dashboardStartPromise) return dashboardStartPromise;
      dashboardStartPromise = (async () => {
        const { startDashboard } = await import("./dashboard.js");
        dashboardInfo = await startDashboard({
          runtime,
          port,
          migrationAuditFn: () =>
            auditDirectMcps({ schemaCacheRoot: runtime.registryStore.getData().autoSync?.schemaCacheRoot }),
        });
        writeMeta();
        return dashboardInfo;
      })().finally(() => {
        dashboardStartPromise = null;
      });
      return dashboardStartPromise;
    }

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
            registryPath: runtime.registryStore.registryPath,
            uptimeSec: Math.round((Date.now() - startedAt) / 1000),
            connectedClients: sockets.size,
            activeProfile: runtime.profiles.getActiveProfile().name,
            // Safe base URL only — NEVER leaks bearer or admin tokens!
            dashboardBaseUrl: dashboardInfo?.baseUrl || null,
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
          return runtime.invokeBatch(params);
        case "manage_server":
          return runtime.actions.manageServer(params, { trustedCaller: isAdmin });
        case "register_server":
          return runtime.actions.registerServer(params, { trustedCaller: isAdmin });
        case "search_skills":
          return runtime.actions.searchSkills(params);
        case "list_pinned":
          return { pinned: getDetailedPins() };
        case "start_dashboard": {
          if (!isAdmin) throw new Error("UNAUTHORIZED: adminToken required for start_dashboard");
          const port = Number.isInteger(params.port) && params.port >= 0 && params.port <= 65535 ? params.port : 4319;
          const dash = await ensureDashboardStarted(port);
          const login = dash.mintLoginCode();
          return { baseUrl: dash.baseUrl, port: dash.port, loginUrl: login.loginUrl, expiresInSec: login.expiresInSec };
        }
        case "create_dashboard_login": {
          if (!isAdmin) throw new Error("UNAUTHORIZED: adminToken required for create_dashboard_login");
          if (!dashboardInfo) throw new Error("Dashboard is not running on this daemon.");
          const login = dashboardInfo.mintLoginCode();
          return { baseUrl: dashboardInfo.baseUrl, port: dashboardInfo.port, loginUrl: login.loginUrl, expiresInSec: login.expiresInSec };
        }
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
          setTimeout(() => stop().catch(() => {}), 30);
          return { shuttingDown: true };
        default:
          throw new Error(`Unknown IPC method "${method}"`);
      }
    }

    netServer = net.createServer((socket) => {
      if (sockets.size >= MAX_IPC_CLIENTS) {
        socket.end(`${JSON.stringify({ id: null, error: { code: -32001, message: "Max IPC clients reached" } })}\n`);
        return;
      }
      sockets.add(socket);
      const decoder = new StringDecoder("utf8");
      let buffer = "";
      let bufferBytes = 0;
      let inFlight = 0;

      socket.on("data", (chunk) => {
        bufferBytes += chunk.length;
        if (bufferBytes > MAX_IPC_LINE_BYTES) {
          socket.end(`${JSON.stringify({ id: null, error: { code: -32600, message: "IPC payload limit exceeded" } })}\n`);
          return;
        }
        buffer += decoder.write(chunk);

        let newlineIdx = buffer.indexOf("\n");
        while (newlineIdx !== -1) {
          const line = buffer.slice(0, newlineIdx).trim();
          buffer = buffer.slice(newlineIdx + 1);
          bufferBytes = Buffer.byteLength(buffer, "utf8");
          newlineIdx = buffer.indexOf("\n");
          if (!line) continue;

          let req;
          try {
            req = JSON.parse(line);
          } catch {
            if (!socket.destroyed && socket.writable) {
              socket.write(`${JSON.stringify({ id: null, error: { code: -32700, message: "Parse error" } })}\n`);
            }
            continue;
          }

          const reqId = req?.id ?? null;
          if (inFlight >= MAX_INFLIGHT_PER_SOCKET) {
            if (!socket.destroyed && socket.writable) {
              socket.write(
                `${JSON.stringify({ id: reqId, error: { code: -32002, message: "Too many concurrent IPC requests" } })}\n`
              );
            }
            continue;
          }

          inFlight += 1;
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
            })
            .finally(() => {
              inFlight = Math.max(0, inFlight - 1);
            });
        }
      });

      socket.on("close", () => sockets.delete(socket));
      socket.on("error", () => sockets.delete(socket));
    });

    // Lock is already exclusively held: write adminToken, start optional dashboard, and write meta
    // BEFORE accepting IPC connections so clients never hit UNAUTHORIZED or EADDRINUSE races!
    atomicWritePrivate(adminTokenPath, `${adminToken}\n`);
    ownsToken = true;

    if (typeof onStartDashboard === "function") {
      dashboardStartPromise = Promise.resolve(onStartDashboard(runtime)).then((info) => {
        dashboardInfo = info;
        return info;
      });
      try {
        await dashboardStartPromise;
      } finally {
        dashboardStartPromise = null;
      }
    }
    writeMeta();

    await new Promise((resolve, reject) => {
      netServer.once("error", reject);
      netServer.listen(sockPath, () => {
        netServer.off("error", reject);
        ownsSocket = true;
        resolve();
      });
    });

    try {
      fs.chmodSync(sockPath, 0o600);
    } catch {
      // ignore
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
  } catch (err) {
    await stop();
    throw err;
  }
}
