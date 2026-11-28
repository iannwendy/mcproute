import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { scrubSecretValues } from "./audit.js";
import { buildChildEnv, interpolateEnv, resolveEnvMap } from "./config.js";
import { isToolReadOnly, matchesAny } from "./policy.js";

const MAX_MEMO_ENTRY_BYTES = 256 * 1024;
const MAX_MEMO_TOTAL_BYTES = 16 * 1024 * 1024;
const MAX_STDERR_BUFFER_CHARS = 16384;
const MAX_STDERR_LINES = 40;
const MAX_STDERR_LINE_LEN = 500;
const MAX_MCP_PAGES = 20;

function execFileAsync(bin, args, timeoutMs = 1500) {
  return new Promise((resolve) => {
    execFile(bin, args, { encoding: "utf8", timeout: timeoutMs }, (err, stdout) => {
      if (err) return resolve(null);
      resolve(stdout || "");
    });
  });
}

function withAbortTimeout(fn, ms, label) {
  const ac = new AbortController();
  if (!ms || ms <= 0) {
    return fn(ac.signal);
  }
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      ac.abort(new Error(`${label} timed out after ${ms}ms`));
      reject(new Error(`${label} timed out after ${ms}ms`));
    }, ms);
    timer.unref?.();
  });
  return Promise.race([Promise.resolve().then(() => fn(ac.signal)), timeoutPromise]).finally(() => {
    clearTimeout(timer);
  });
}

function stableStringify(val, seen = new WeakSet(), depth = 0) {
  if (depth > 8) return '"[MaxDepth]"';
  if (val === null || val === undefined || typeof val !== "object") {
    return JSON.stringify(val);
  }
  if (seen.has(val)) return '"[Circular]"';
  seen.add(val);
  try {
    if (Array.isArray(val)) {
      return `[${val.map((v) => stableStringify(v, seen, depth + 1)).join(",")}]`;
    }
    const keys = Object.keys(val).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(val[k], seen, depth + 1)}`).join(",")}}`;
  } finally {
    seen.delete(val);
  }
}

function hashServerTransportConfig(cfg) {
  if (!cfg) return "";
  const key = JSON.stringify({
    transport: cfg.transport,
    command: cfg.command,
    args: cfg.args,
    cwd: cfg.cwd,
    env: cfg.env,
    url: cfg.url,
    headers: cfg.headers,
  });
  return crypto.createHash("sha256").update(key).digest("hex").slice(0, 16);
}

async function collectDescendantPids(rootPid, maxDepth = 5) {
  if (!rootPid || !Number.isInteger(rootPid) || rootPid <= 1 || process.platform === "win32") {
    return [];
  }
  const pgrepBin = process.platform === "darwin" ? "/usr/bin/pgrep" : "pgrep";
  const found = new Set();
  const queue = [{ pid: rootPid, depth: 0 }];
  while (queue.length > 0) {
    const { pid, depth } = queue.shift();
    if (depth >= maxDepth) continue;
    const out = await execFileAsync(pgrepBin, ["-P", String(pid)], 1000);
    if (!out) continue;
    for (const line of out.split(/\r?\n/)) {
      const child = Number(line.trim());
      if (Number.isInteger(child) && child > 1 && child !== process.pid && !found.has(child)) {
        found.add(child);
        queue.push({ pid: child, depth: depth + 1 });
      }
    }
  }
  return [...found];
}

function isPidAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function cleanupDescendantPids(pids) {
  if (!pids || pids.length === 0) return;
  const alive = pids.filter((p) => isPidAlive(p));
  if (alive.length === 0) return;
  for (const p of alive) {
    try {
      process.kill(p, "SIGTERM");
    } catch {
      // ignore
    }
  }
  // Do NOT unref: ensure SIGKILL escalation finishes cleanly during shutdown
  await new Promise((r) => setTimeout(r, 150));
  for (const p of alive) {
    if (isPidAlive(p)) {
      try {
        process.kill(p, "SIGKILL");
      } catch {
        // ignore
      }
    }
  }
}

function isTransientTransportError(err) {
  const msg = String(err?.message || err || "").toLowerCase();
  return (
    msg.includes("closed") ||
    msg.includes("not connected") ||
    msg.includes("epipe") ||
    msg.includes("econnreset") ||
    msg.includes("eof") ||
    msg.includes("broken pipe") ||
    msg.includes("connection closed") ||
    msg.includes("transport")
  );
}

export async function getProcessMetricsAsync(pid) {
  if (!pid || !Number.isInteger(pid) || pid <= 1 || process.platform === "win32") return null;
  const psBin = process.platform === "darwin" ? "/bin/ps" : "ps";
  const out = await execFileAsync(psBin, ["-o", "rss=,pcpu=", "-p", String(pid)], 1000);
  if (!out || !out.trim()) return null;
  const [rssKbStr, cpuStr] = out.trim().split(/\s+/);
  const rssKb = Number(rssKbStr);
  const cpuPercent = Number(cpuStr);
  return {
    rssMb: Number.isFinite(rssKb) ? Number((rssKb / 1024).toFixed(1)) : null,
    cpuPercent: Number.isFinite(cpuPercent) ? cpuPercent : null,
  };
}

async function listAllPaginated(fetchPage, listKey) {
  const all = [];
  let cursor = undefined;
  for (let page = 0; page < MAX_MCP_PAGES; page += 1) {
    const res = await fetchPage(cursor);
    if (Array.isArray(res?.[listKey])) {
      all.push(...res[listKey]);
    }
    if (!res?.nextCursor) break;
    cursor = res.nextCursor;
  }
  return { [listKey]: all };
}

export class BackendPool {
  constructor({ registryStore, catalog, audit, maxMemoEntries = 250, onToolsUpdated = null }) {
    this.registryStore = registryStore;
    this.catalog = catalog;
    this.audit = audit;
    this.maxMemoEntries = maxMemoEntries;
    this.onToolsUpdated = onToolsUpdated;
    this._configResolver = null;
    this.entries = new Map(); // serverId -> live entry
    this.callCounts = new Map(); // serverId -> total session calls (including reserved/failed)
    this.errorCounts = new Map(); // serverId -> total session errors
    this.cacheHits = new Map(); // serverId -> cache hit counts
    this.latencies = new Map(); // serverId -> ring array of recent durationMs
    this.circuits = new Map(); // serverId -> { failures, openUntil, lastError, halfOpenInFlight }
    this.memoCache = new Map(); // cacheKey -> { serverId, expiresAt, value, bytes }
    this._memoBytes = 0;
    this._listeners = new Set();
    this._pinnedServers = new Set();
    this._capMutex = Promise.resolve();
  }

  setConfigResolver(fn) {
    this._configResolver = typeof fn === "function" ? fn : null;
  }

  _getServerConfig(serverId) {
    const raw = this.registryStore.getServer(serverId);
    if (!raw) return null;
    return this._configResolver ? this._configResolver(raw) : raw;
  }

  subscribe(listener) {
    this._listeners.add(listener);
    return () => this._listeners.delete(listener);
  }

  _emitState(serverId, event, extra = {}) {
    for (const listener of this._listeners) {
      try {
        listener({ type: event, server: serverId, ...extra });
      } catch {
        // isolate listeners
      }
    }
  }

  setPinnedServers(serverIds = []) {
    this._pinnedServers = new Set(serverIds);
  }

  getCallCount(serverId) {
    return this.callCounts.get(serverId) || 0;
  }

  incrementCallCount(serverId) {
    this.callCounts.set(serverId, this.getCallCount(serverId) + 1);
  }

  /**
   * Synchronously check & reserve a session call budget slot BEFORE awaiting I/O.
   * Eliminates parallel batch TOCTOU budget bypass and ensures failed calls consume budget.
   */
  reserveCallSlot(serverId, maxCalls) {
    const current = this.getCallCount(serverId);
    if (maxCalls > 0 && current >= maxCalls) {
      return { ok: false, current, maxCalls };
    }
    this.callCounts.set(serverId, current + 1);
    return { ok: true, current: current + 1, maxCalls };
  }

  _recordLatency(serverId, durationMs) {
    let arr = this.latencies.get(serverId);
    if (!arr) {
      arr = [];
      this.latencies.set(serverId, arr);
    }
    arr.push(durationMs);
    if (arr.length > 100) arr.shift();
  }

  _getPercentiles(serverId) {
    const arr = this.latencies.get(serverId);
    if (!arr || arr.length === 0) return { p50Ms: 0, p95Ms: 0 };
    const sorted = [...arr].sort((a, b) => a - b);
    return {
      p50Ms: Math.round(sorted[Math.floor(sorted.length * 0.5)]),
      p95Ms: Math.round(sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))]),
    };
  }

  _getCircuit(serverId) {
    let c = this.circuits.get(serverId);
    if (!c) {
      c = { failures: 0, openUntil: 0, lastError: null, halfOpenInFlight: false };
      this.circuits.set(serverId, c);
    }
    return c;
  }

  getCircuitState(serverId) {
    const c = this.circuits.get(serverId);
    if (!c || c.openUntil === 0) {
      return { state: "closed", failures: c?.failures || 0, lastError: c?.lastError || null };
    }
    const now = Date.now();
    if (now < c.openUntil) {
      return {
        state: "open",
        failures: c.failures,
        retryAfterMs: c.openUntil - now,
        lastError: c.lastError,
      };
    }
    return {
      state: "half-open",
      failures: c.failures,
      halfOpenInFlight: Boolean(c.halfOpenInFlight),
      lastError: c.lastError,
    };
  }

  resetCircuit(serverId) {
    this.circuits.delete(serverId);
  }

  _recordFailure(serverId, errMsg) {
    const data = this.registryStore.getData();
    const threshold = data.defaults?.circuitBreakerThreshold ?? 3;
    const cooldownMs = data.defaults?.circuitBreakerCooldownMs ?? 30000;
    const c = this._getCircuit(serverId);
    c.failures += 1;
    c.halfOpenInFlight = false;
    c.lastError = scrubSecretValues(String(errMsg || "unknown error"));
    if (threshold > 0 && c.failures >= threshold) {
      c.openUntil = Date.now() + cooldownMs;
      this.audit.log("circuit_opened", { server: serverId, failures: c.failures, cooldownMs, lastError: c.lastError });
      this._emitState(serverId, "circuit_opened", { failures: c.failures, cooldownMs });
      // Also close any stuck HTTP/SSE entry when circuit trips open so it cannot bypass the breaker
      const active = this.entries.get(serverId);
      if (active && active.inFlight === 0) {
        this.sleepEntry(serverId, active, "circuit_opened").catch(() => {});
      }
    }
  }

  _recordSuccess(serverId) {
    const c = this.circuits.get(serverId);
    if (c && (c.failures > 0 || c.openUntil > 0 || c.halfOpenInFlight)) {
      this.circuits.delete(serverId);
    }
  }

  clearMemoCache(serverId = null) {
    if (!serverId) {
      const n = this.memoCache.size;
      this.memoCache.clear();
      this._memoBytes = 0;
      return n;
    }
    let cleared = 0;
    for (const [key, item] of this.memoCache.entries()) {
      if (item.serverId === serverId) {
        this._memoBytes = Math.max(0, this._memoBytes - (item.bytes || 0));
        this.memoCache.delete(key);
        cleared += 1;
      }
    }
    return cleared;
  }

  _getMemo(cacheKey) {
    const item = this.memoCache.get(cacheKey);
    if (!item) return null;
    if (Date.now() > item.expiresAt) {
      this._memoBytes = Math.max(0, this._memoBytes - (item.bytes || 0));
      this.memoCache.delete(cacheKey);
      return null;
    }
    this.memoCache.delete(cacheKey);
    this.memoCache.set(cacheKey, item);
    return structuredClone(item.value);
  }

  _setMemo(cacheKey, serverId, value, ttlSec) {
    if (!ttlSec || ttlSec <= 0) return;
    let bytes = 0;
    try {
      bytes = Buffer.byteLength(JSON.stringify(value), "utf8");
    } catch {
      return;
    }
    if (bytes > MAX_MEMO_ENTRY_BYTES) return; // Refuse oversized entries (OOM defense)

    const existing = this.memoCache.get(cacheKey);
    if (existing) {
      this._memoBytes = Math.max(0, this._memoBytes - (existing.bytes || 0));
      this.memoCache.delete(cacheKey);
    }

    while (this.memoCache.size >= this.maxMemoEntries || this._memoBytes + bytes > MAX_MEMO_TOTAL_BYTES) {
      const oldestKey = this.memoCache.keys().next().value;
      if (oldestKey === undefined) break;
      const old = this.memoCache.get(oldestKey);
      this._memoBytes = Math.max(0, this._memoBytes - (old?.bytes || 0));
      this.memoCache.delete(oldestKey);
    }

    this.memoCache.set(cacheKey, {
      serverId,
      expiresAt: Date.now() + ttlSec * 1000,
      value: structuredClone(value),
      bytes,
    });
    this._memoBytes += bytes;
  }

  _shouldMemoize(serverConfig, toolName, readOnly) {
    if (!readOnly) return 0;
    const ttl = serverConfig?.memoizeTtlSec || 0;
    if (ttl <= 0) return 0;
    const patterns = serverConfig?.memoizeTools || [];
    if (patterns.length > 0 && !matchesAny(toolName, patterns)) return 0;
    return ttl;
  }

  _clearIdleTimer(entry) {
    if (entry?.idleTimer) {
      clearTimeout(entry.idleTimer);
      entry.idleTimer = null;
    }
  }

  _scheduleIdleSleep(serverId, entry, serverConfig) {
    this._clearIdleTimer(entry);
    const timeoutSec = serverConfig.idleTimeoutSec;
    if (!timeoutSec || timeoutSec <= 0) return;

    const timeoutMs = Math.max(50, Math.round(timeoutSec * 1000));
    entry.idleExpiresAt = Date.now() + timeoutMs;
    entry.idleTimer = setTimeout(() => {
      if (this.entries.get(serverId) !== entry) return;
      if (entry.inFlight > 0) {
        this._scheduleIdleSleep(serverId, entry, serverConfig);
        return;
      }
      this.sleepEntry(serverId, entry, "idle_timeout").catch(() => {});
    }, timeoutMs);
    entry.idleTimer.unref?.();
  }

  _runCapLocked(fn) {
    const next = this._capMutex.then(fn, fn);
    this._capMutex = next.then(() => {}, () => {});
    return next;
  }

  async _enforceMaxRunningCap(excludeServerId) {
    return this._runCapLocked(async () => {
      const data = this.registryStore.getData();
      const cap = data.defaults?.maxRunningServers ?? 6;
      if (!cap || cap <= 0) return;

      const active = [...this.entries.values()].filter(
        (e) => e.id !== excludeServerId && (e.state === "running" || e.state === "starting")
      );
      if (active.length < cap) return;

      const evictable = active
        .filter((e) => {
          if (e.state !== "running" || e.inFlight > 0) return false;
          const cfg = this._getServerConfig(e.id);
          if (cfg?.pinned || this._pinnedServers.has(e.id)) return false;
          return true;
        })
        .sort((a, b) => (a.lastUsedAt || 0) - (b.lastUsedAt || 0));

      const toEvictCount = active.length - cap + 1;
      const victims = evictable.slice(0, toEvictCount);
      if (victims.length > 0) {
        await Promise.all(victims.map((v) => this.sleepEntry(v.id, v, "lru_eviction")));
      }
    });
  }

  async _closeTransportAndPids(entry, client, transport) {
    const pid = entry?.pid || transport?.pid || null;
    const childPids = pid ? await collectDescendantPids(pid) : [];
    try {
      await transport?.terminateSession?.().catch?.(() => {});
    } catch {
      // ignore
    }
    try {
      if (client) {
        await client.close();
      } else if (transport) {
        await transport.close();
      }
    } catch {
      // ignore cleanup failure
    }
    const toKill = pid && isPidAlive(pid) ? [...childPids, pid] : childPids;
    await cleanupDescendantPids(toKill);
  }

  _updateStderr(entry, chunk) {
    entry.stderrBuffer = `${entry.stderrBuffer}${String(chunk)}`;
    if (entry.stderrBuffer.length > MAX_STDERR_BUFFER_CHARS) {
      entry.stderrBuffer = entry.stderrBuffer.slice(-MAX_STDERR_BUFFER_CHARS);
    }
    const scrubbed = scrubSecretValues(entry.stderrBuffer);
    const lines = scrubbed
      .split(/\r?\n/)
      .map((l) => l.trim().slice(0, MAX_STDERR_LINE_LEN))
      .filter(Boolean);
    entry.stderrTail = lines.slice(-MAX_STDERR_LINES);
  }

  async ensureConnected(serverId, { bypassCircuit = false, resetCircuitOnConnect = false } = {}) {
    const serverConfig = this._getServerConfig(serverId);
    if (!serverConfig) {
      throw new Error(`Unknown backend server "${serverId}".`);
    }
    if (!serverConfig.enabled) {
      throw new Error(`Backend server "${serverId}" is disabled in registry.json or active profile.`);
    }

    // Check circuit breaker AT THE VERY TOP (before returning existing HTTP/SSE entries!)
    let acquiredHalfOpen = false;
    const existing = this.entries.get(serverId);
    if (!bypassCircuit) {
      const circuit = this.getCircuitState(serverId);
      if (circuit.state === "open") {
        throw new Error(
          `Circuit breaker OPEN for "${serverId}" (${circuit.failures} failures; retry in ${Math.ceil(circuit.retryAfterMs / 1000)}s; last error: ${circuit.lastError}). Use router_manage_server(action="wake") to force reset.`
        );
      }
      if (circuit.state === "half-open" && !(existing?.state === "running" && existing.client)) {
        const c = this._getCircuit(serverId);
        if (c.halfOpenInFlight) {
          throw new Error(`Circuit breaker HALF-OPEN probe already in flight for "${serverId}". Retry shortly.`);
        }
        c.halfOpenInFlight = true;
        acquiredHalfOpen = true;
      }
    }

    if (existing?.state === "running" && existing.client) {
      return existing;
    }
    if (existing?.connectPromise) {
      if (acquiredHalfOpen) {
        const c = this.circuits.get(serverId);
        if (c) c.halfOpenInFlight = false;
      }
      return existing.connectPromise;
    }

    // Synchronously insert placeholder entry into this.entries BEFORE any await
    // so parallel wakes share single-flight and count toward maxRunningServers immediately!
    const entry = {
      id: serverId,
      state: "starting",
      client: null,
      transport: null,
      pid: null,
      configHash: hashServerTransportConfig(serverConfig),
      startedAt: null,
      lastUsedAt: Date.now(),
      idleExpiresAt: null,
      idleTimer: null,
      inFlight: 0,
      stderrBuffer: "",
      stderrTail: [],
      connectPromise: null,
    };
    this.entries.set(serverId, entry);
    this._emitState(serverId, "server_starting");

    const connectTask = (async () => {
      let client = null;
      let transport = null;

      try {
        await this._enforceMaxRunningCap(serverId);

        if (entry.state === "closing" || this.entries.get(serverId) !== entry) {
          throw new Error(`Server "${serverId}" was closed while starting.`);
        }

        client = new Client(
          { name: "mcp-router-client", version: "2.0.0" },
          {
            capabilities: {},
            listChanged: {
              tools: {
                autoRefresh: false,
                debounceMs: 250,
                onChanged: () => {
                  if (this.entries.get(serverId) !== entry || entry.state !== "running") return;
                  listAllPaginated(
                    (cursor) => client.listTools(cursor ? { cursor } : undefined, { timeout: serverConfig.connectTimeoutMs }),
                    "tools"
                  )
                    .then((listed) => {
                      if (this.entries.get(serverId) !== entry || entry.state !== "running") return;
                      if (Array.isArray(listed?.tools)) {
                        this.catalog.updateServerTools(serverId, listed.tools, "live");
                        this.onToolsUpdated?.(serverId, listed.tools);
                      }
                    })
                    .catch(() => {});
                },
              },
            },
          }
        );

        if (serverConfig.transport === "http") {
          if (!serverConfig.url) {
            throw new Error(`Server "${serverId}" uses http transport but has no url.`);
          }
          const resolvedUrl = interpolateEnv(serverConfig.url);
          const headers = resolveEnvMap(serverConfig.headers || {});
          const opts = Object.keys(headers).length > 0 ? { requestInit: { headers } } : undefined;
          transport = new StreamableHTTPClientTransport(new URL(resolvedUrl), opts);
        } else if (serverConfig.transport === "sse") {
          if (!serverConfig.url) {
            throw new Error(`Server "${serverId}" uses sse transport but has no url.`);
          }
          const resolvedUrl = interpolateEnv(serverConfig.url);
          const headers = resolveEnvMap(serverConfig.headers || {});
          const opts =
            Object.keys(headers).length > 0
              ? { requestInit: { headers }, eventSourceInit: { headers } }
              : undefined;
          transport = new SSEClientTransport(new URL(resolvedUrl), opts);
        } else {
          if (!serverConfig.command) {
            throw new Error(`Server "${serverId}" uses stdio transport but has no command.`);
          }
          transport = new StdioClientTransport({
            command: serverConfig.command,
            args: serverConfig.args || [],
            cwd: serverConfig.cwd,
            env: buildChildEnv(serverConfig.env || {}, { inheritFullEnv: serverConfig.inheritFullEnv }),
            stderr: "pipe",
          });

          if (transport.stderr) {
            transport.stderr.on("data", (chunk) => this._updateStderr(entry, chunk));
          }
        }

        // Attach references BEFORE connect() so sleep()/closeAll() during startup can tear them down!
        entry.client = client;
        entry.transport = transport;

        transport.onclose = () => {
          if (this.entries.get(serverId) === entry && entry.state !== "closing") {
            this._clearIdleTimer(entry);
            this.entries.delete(serverId);
            this.audit.log("server_closed_unexpectedly", {
              server: serverId,
              stderrTail: entry.stderrTail.slice(-5),
            });
            this._emitState(serverId, "server_closed_unexpectedly");
          }
        };

        transport.onerror = (err) => {
          this.audit.log("server_transport_error", {
            server: serverId,
            error: scrubSecretValues(err?.message || String(err)),
          });
        };

        await withAbortTimeout(
          () => client.connect(transport),
          serverConfig.connectTimeoutMs,
          `Connect to MCP server "${serverId}"`
        );

        entry.pid = transport.pid ?? null;

        // Verify we weren't superseded or closed during connect()!
        if (entry.state === "closing" || this.entries.get(serverId) !== entry) {
          await this._closeTransportAndPids(entry, client, transport);
          throw new Error(`Server "${serverId}" was closed during connect handshake.`);
        }

        // Keep state === "starting" while populating live catalog (supports MCP pagination!)
        try {
          const listed = await withAbortTimeout(
            (signal) =>
              listAllPaginated(
                (cursor) =>
                  client.listTools(cursor ? { cursor } : undefined, {
                    timeout: serverConfig.connectTimeoutMs,
                    signal,
                  }),
                "tools"
              ),
            serverConfig.connectTimeoutMs,
            `listTools on "${serverId}"`
          );
          if (Array.isArray(listed?.tools)) {
            this.catalog.updateServerTools(serverId, listed.tools, "live");
            this.onToolsUpdated?.(serverId, listed.tools);
          }
        } catch (listErr) {
          this.audit.log("catalog_refresh_failed", {
            server: serverId,
            error: scrubSecretValues(listErr?.message || String(listErr)),
          });
        }

        if (entry.state === "closing" || this.entries.get(serverId) !== entry) {
          await this._closeTransportAndPids(entry, client, transport);
          throw new Error(`Server "${serverId}" was closed during catalog refresh.`);
        }

        entry.state = "running";
        entry.startedAt = Date.now();
        entry.lastUsedAt = Date.now();
        entry.connectPromise = null;
        if (resetCircuitOnConnect || acquiredHalfOpen) {
          this._recordSuccess(serverId);
        }

        this._scheduleIdleSleep(serverId, entry, serverConfig);
        this.audit.log("server_woken", {
          server: serverId,
          transport: serverConfig.transport,
          pid: entry.pid,
          toolCount: this.catalog.getToolCount(serverId),
        });
        this._emitState(serverId, "server_woken", { pid: entry.pid });
        return entry;
      } catch (err) {
        this._clearIdleTimer(entry);
        if (this.entries.get(serverId) === entry) {
          this.entries.delete(serverId);
        }
        await this._closeTransportAndPids(entry, client, transport);
        const tail = scrubSecretValues(entry.stderrTail.slice(-5).join(" | "));
        const suffix = tail ? ` (stderr: ${tail})` : "";
        const errMsg = `Failed to wake "${serverId}": ${scrubSecretValues(err?.message || String(err))}${suffix}`;
        if (entry.state !== "closing") {
          this._recordFailure(serverId, errMsg);
        } else if (acquiredHalfOpen) {
          const c = this.circuits.get(serverId);
          if (c) c.halfOpenInFlight = false;
        }
        throw new Error(errMsg);
      }
    })();

    entry.connectPromise = connectTask;
    return connectTask;
  }

  async wake(serverId) {
    this.resetCircuit(serverId);
    const entry = await this.ensureConnected(serverId, { bypassCircuit: true, resetCircuitOnConnect: true });
    return this.getServerStatus(serverId, entry);
  }

  async _withLease(serverId, fn) {
    const serverConfig = this._getServerConfig(serverId);
    if (!serverConfig) throw new Error(`Unknown backend server "${serverId}".`);
    const entry = await this.ensureConnected(serverId);
    entry.inFlight += 1;
    entry.lastUsedAt = Date.now();
    this._clearIdleTimer(entry);
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      entry.inFlight = Math.max(0, entry.inFlight - 1);
      entry.lastUsedAt = Date.now();
      if (this.entries.get(serverId) === entry && entry.state === "running") {
        const freshCfg = this._getServerConfig(serverId) || serverConfig;
        this._scheduleIdleSleep(serverId, entry, freshCfg);
      }
    };
    try {
      return await fn(entry, serverConfig, release);
    } finally {
      release();
    }
  }

  async callTool(serverId, toolName, args = {}, options = {}) {
    const serverConfig = this._getServerConfig(serverId);
    if (!serverConfig) throw new Error(`Unknown backend server "${serverId}".`);
    const data = this.registryStore.getData();
    const toolMeta = this.catalog.getTool(serverId, toolName);
    const readOnly = options.readOnly !== undefined ? Boolean(options.readOnly) : isToolReadOnly(toolName, toolMeta);

    const memoTtl = options.bypassCache ? 0 : this._shouldMemoize(serverConfig, toolName, readOnly);
    const cacheKey = memoTtl > 0 ? `${serverId}\0${toolName}\0${stableStringify(args || {})}` : null;
    if (cacheKey) {
      const cached = this._getMemo(cacheKey);
      if (cached) {
        if (!options.slotReserved) this.incrementCallCount(serverId);
        this.cacheHits.set(serverId, (this.cacheHits.get(serverId) || 0) + 1);
        this.audit.log("tool_call_cached", {
          server: serverId,
          tool: toolName,
          args,
          durationMs: 0,
        });
        return { ...cached, _mcprouteCached: true };
      }
    }

    const maxRetries = readOnly ? (data.defaults?.retryReadOnly ?? 1) : 0;
    let attempt = 0;

    while (true) {
      attempt += 1;
      const started = Date.now();
      let activeEntry = null;
      try {
        const result = await this._withLease(serverId, async (entry, cfg) => {
          activeEntry = entry;
          return withAbortTimeout(
            (signal) =>
              entry.client.callTool(
                { name: toolName, arguments: args || {} },
                undefined,
                { timeout: cfg.callTimeoutMs, signal }
              ),
            cfg.callTimeoutMs,
            `Tool "${serverId}/${toolName}"`
          );
        });

        const durationMs = Date.now() - started;
        if (!options.slotReserved) this.incrementCallCount(serverId);
        this._recordLatency(serverId, durationMs);
        this._recordSuccess(serverId);

        if (!readOnly) {
          this.clearMemoCache(serverId);
        } else if (cacheKey && !result?.isError) {
          this._setMemo(cacheKey, serverId, result, memoTtl);
        }

        this.audit.log("tool_call", {
          server: serverId,
          tool: toolName,
          args,
          durationMs,
          isError: Boolean(result?.isError),
          ...(attempt > 1 ? { retried: attempt - 1 } : {}),
        });
        return result;
      } catch (err) {
        const durationMs = Date.now() - started;
        const canRetry = attempt <= maxRetries && isTransientTransportError(err);
        if (canRetry) {
          this.audit.log("tool_call_retry", {
            server: serverId,
            tool: toolName,
            attempt,
            error: scrubSecretValues(err?.message || String(err)),
          });
          // Only sleep the exact failed entry AND only if no sibling calls are still running on it
          if (activeEntry && this.entries.get(serverId) === activeEntry && activeEntry.inFlight === 0) {
            await this.sleepEntry(serverId, activeEntry, "crash_retry");
          }
          continue;
        }
        this.errorCounts.set(serverId, (this.errorCounts.get(serverId) || 0) + 1);
        if (isTransientTransportError(err)) {
          this._recordFailure(serverId, err?.message || String(err));
        }
        this.audit.log("tool_call_error", {
          server: serverId,
          tool: toolName,
          args,
          durationMs,
          error: scrubSecretValues(err?.message || String(err)),
        });
        throw err;
      }
    }
  }

  async listResources(serverId) {
    try {
      return await this._withLease(serverId, async (entry, cfg) => {
        const caps = entry.client.getServerCapabilities?.();
        if (caps && !caps.resources) {
          return { resources: [], unsupported: true };
        }
        const res = await withAbortTimeout(
          (signal) =>
            listAllPaginated(
              (cursor) =>
                entry.client.listResources(cursor ? { cursor } : undefined, {
                  timeout: cfg.callTimeoutMs,
                  signal,
                }),
              "resources"
            ),
          cfg.callTimeoutMs,
          `listResources on "${serverId}"`
        );
        this.audit.log("resources_listed", { server: serverId, count: res?.resources?.length || 0 });
        return res;
      });
    } catch (err) {
      this.errorCounts.set(serverId, (this.errorCounts.get(serverId) || 0) + 1);
      this.audit.log("resources_error", { server: serverId, error: scrubSecretValues(err?.message || String(err)) });
      throw err;
    }
  }

  async readResource(serverId, uri) {
    try {
      return await this._withLease(serverId, async (entry, cfg) => {
        const res = await withAbortTimeout(
          (signal) => entry.client.readResource({ uri }, { timeout: cfg.callTimeoutMs, signal }),
          cfg.callTimeoutMs,
          `readResource "${uri}" on "${serverId}"`
        );
        this.audit.log("resource_read", { server: serverId, uri });
        return res;
      });
    } catch (err) {
      this.errorCounts.set(serverId, (this.errorCounts.get(serverId) || 0) + 1);
      this.audit.log("resource_read_error", { server: serverId, uri, error: scrubSecretValues(err?.message || String(err)) });
      throw err;
    }
  }

  async listPrompts(serverId) {
    try {
      return await this._withLease(serverId, async (entry, cfg) => {
        const caps = entry.client.getServerCapabilities?.();
        if (caps && !caps.prompts) {
          return { prompts: [], unsupported: true };
        }
        const res = await withAbortTimeout(
          (signal) =>
            listAllPaginated(
              (cursor) =>
                entry.client.listPrompts(cursor ? { cursor } : undefined, {
                  timeout: cfg.callTimeoutMs,
                  signal,
                }),
              "prompts"
            ),
          cfg.callTimeoutMs,
          `listPrompts on "${serverId}"`
        );
        this.audit.log("prompts_listed", { server: serverId, count: res?.prompts?.length || 0 });
        return res;
      });
    } catch (err) {
      this.errorCounts.set(serverId, (this.errorCounts.get(serverId) || 0) + 1);
      this.audit.log("prompts_error", { server: serverId, error: scrubSecretValues(err?.message || String(err)) });
      throw err;
    }
  }

  async getPrompt(serverId, name, args = {}) {
    try {
      return await this._withLease(serverId, async (entry, cfg) => {
        const res = await withAbortTimeout(
          (signal) => entry.client.getPrompt({ name, arguments: args || {} }, { timeout: cfg.callTimeoutMs, signal }),
          cfg.callTimeoutMs,
          `getPrompt "${name}" on "${serverId}"`
        );
        this.audit.log("prompt_fetched", { server: serverId, name, args });
        return res;
      });
    } catch (err) {
      this.errorCounts.set(serverId, (this.errorCounts.get(serverId) || 0) + 1);
      this.audit.log("prompt_error", { server: serverId, name, error: scrubSecretValues(err?.message || String(err)) });
      throw err;
    }
  }

  async sleepEntry(serverId, expectedEntry, reason = "manual") {
    const current = this.entries.get(serverId);
    if (!current || (expectedEntry && current !== expectedEntry)) return false;

    current.state = "closing";
    this._clearIdleTimer(current);
    this.entries.delete(serverId);

    await this._closeTransportAndPids(current, current.client, current.transport);
    this.audit.log("server_slept", { server: serverId, reason });
    this._emitState(serverId, "server_slept", { reason });
    return true;
  }

  async sleep(serverId, reason = "manual") {
    if (serverId === "all") {
      const ids = [...this.entries.keys()];
      await Promise.all(ids.map((id) => this.sleep(id, reason)));
      return ids;
    }
    const entry = this.entries.get(serverId);
    if (!entry) return false;
    return this.sleepEntry(serverId, entry, reason);
  }

  async closeAll() {
    await this.sleep("all", "shutdown");
  }

  async reconcileWithRegistry() {
    const toSleep = [];
    for (const [serverId, entry] of this.entries.entries()) {
      const cfg = this._getServerConfig(serverId);
      if (!cfg || !cfg.enabled) {
        toSleep.push({ id: serverId, reason: "registry_disabled_or_removed" });
      } else if (entry.configHash && hashServerTransportConfig(cfg) !== entry.configHash) {
        toSleep.push({ id: serverId, reason: "registry_config_changed" });
      }
    }
    if (toSleep.length > 0) {
      await Promise.all(toSleep.map(({ id, reason }) => this.sleep(id, reason)));
    }
    return toSleep.map((x) => x.id);
  }

  getStderrTail(serverId) {
    const entry = this.entries.get(serverId);
    if (!entry) return [];
    return scrubSecretValues(entry.stderrTail.join("\n"))
      .split("\n")
      .filter(Boolean);
  }

  getServerStatus(serverId, explicitEntry = null) {
    const cfg = this._getServerConfig(serverId);
    const entry = explicitEntry || this.entries.get(serverId);
    const catMeta = this.catalog.getServerMeta(serverId);
    const circuit = this.getCircuitState(serverId);
    const now = Date.now();
    const state = !cfg?.enabled
      ? "disabled"
      : entry
        ? entry.state
        : circuit.state === "open"
          ? "circuit_open"
          : "sleeping";
    const idleRemainingSec =
      state === "running" && entry?.idleExpiresAt
        ? Math.max(0, Math.round((entry.idleExpiresAt - now) / 1000))
        : null;
    const pid = state === "running" ? entry?.pid ?? null : null;
    const perf = this._getPercentiles(serverId);

    return {
      id: serverId,
      enabled: Boolean(cfg?.enabled),
      transport: cfg?.transport || "stdio",
      state,
      pid,
      description: cfg?.description || "",
      tags: cfg?.tags || [],
      cachedToolCount: catMeta.count,
      catalogSource: catMeta.source,
      idleTimeoutSec: cfg?.idleTimeoutSec ?? 300,
      idleRemainingSec,
      inFlight: entry?.inFlight || 0,
      sessionCalls: this.getCallCount(serverId),
      sessionErrors: this.errorCounts.get(serverId) || 0,
      cacheHits: this.cacheHits.get(serverId) || 0,
      p50Ms: perf.p50Ms,
      p95Ms: perf.p95Ms,
      circuit,
      memoizeTtlSec: cfg?.memoizeTtlSec || 0,
      pinned: Boolean(cfg?.pinned || this._pinnedServers.has(serverId)),
      policy: {
        readOnly: Boolean(cfg?.policy?.readOnly),
        allowTools: cfg?.policy?.allowTools || [],
        denyTools: cfg?.policy?.denyTools || [],
        askTools: cfg?.policy?.askTools || [],
        maxCallsPerSession: cfg?.policy?.maxCallsPerSession ?? 300,
      },
    };
  }

  listStatuses() {
    const data = this.registryStore.getData();
    return Object.keys(data.servers).map((id) => this.getServerStatus(id));
  }
}
