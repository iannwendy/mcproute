import { execFileSync } from "node:child_process";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { scrubSecretValues } from "./audit.js";
import { buildChildEnv, resolveEnvMap } from "./config.js";
import { isToolReadOnly, matchesAny } from "./policy.js";

function withTimeout(promise, ms, label) {
  if (!ms || ms <= 0) return promise;
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(new Error(`${label} timed out after ${ms}ms`));
    }, ms);
    timer.unref?.();
  });
  return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
}

function stableStringify(val) {
  if (val === null || val === undefined || typeof val !== "object") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map((v) => stableStringify(v)).join(",")}]`;
  }
  const keys = Object.keys(val).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(val[k])}`).join(",")}}`;
}

function collectDescendantPids(rootPid, maxDepth = 5) {
  if (!rootPid || !Number.isInteger(rootPid) || rootPid <= 1 || process.platform === "win32") {
    return [];
  }
  const found = new Set();
  const queue = [{ pid: rootPid, depth: 0 }];
  while (queue.length > 0) {
    const { pid, depth } = queue.shift();
    if (depth >= maxDepth) continue;
    try {
      const out = execFileSync("pgrep", ["-P", String(pid)], {
        encoding: "utf8",
        timeout: 1000,
        stdio: ["ignore", "pipe", "ignore"],
      });
      for (const line of out.split(/\r?\n/)) {
        const child = Number(line.trim());
        if (Number.isInteger(child) && child > 1 && child !== process.pid && !found.has(child)) {
          found.add(child);
          queue.push({ pid: child, depth: depth + 1 });
        }
      }
    } catch {
      // pgrep exits 1 when no children exist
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
  await new Promise((r) => setTimeout(r, 150).unref?.() || setTimeout(r, 150));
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

export function getProcessMetrics(pid) {
  if (!pid || !Number.isInteger(pid) || pid <= 1 || process.platform === "win32") return null;
  try {
    const out = execFileSync("ps", ["-o", "rss=,pcpu=", "-p", String(pid)], {
      encoding: "utf8",
      timeout: 1000,
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (!out) return null;
    const [rssKbStr, cpuStr] = out.split(/\s+/);
    const rssKb = Number(rssKbStr);
    const cpuPercent = Number(cpuStr);
    return {
      rssMb: Number.isFinite(rssKb) ? Number((rssKb / 1024).toFixed(1)) : null,
      cpuPercent: Number.isFinite(cpuPercent) ? cpuPercent : null,
    };
  } catch {
    return null;
  }
}

export class BackendPool {
  constructor({ registryStore, catalog, audit, maxMemoEntries = 250 }) {
    this.registryStore = registryStore;
    this.catalog = catalog;
    this.audit = audit;
    this.maxMemoEntries = maxMemoEntries;
    this.entries = new Map(); // serverId -> live entry
    this.callCounts = new Map(); // serverId -> total session calls
    this.errorCounts = new Map(); // serverId -> total session errors
    this.cacheHits = new Map(); // serverId -> cache hit counts
    this.latencies = new Map(); // serverId -> ring array of recent durationMs
    this.circuits = new Map(); // serverId -> { failures, openUntil, lastError }
    this.memoCache = new Map(); // cacheKey -> { serverId, expiresAt, value }
    this._listeners = new Set();
    this._pinnedServers = new Set();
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
      c = { failures: 0, openUntil: 0, lastError: null };
      this.circuits.set(serverId, c);
    }
    return c;
  }

  getCircuitState(serverId) {
    const c = this.circuits.get(serverId);
    if (!c || c.openUntil === 0) return { state: "closed", failures: c?.failures || 0, lastError: c?.lastError || null };
    const now = Date.now();
    if (now < c.openUntil) {
      return {
        state: "open",
        failures: c.failures,
        retryAfterMs: c.openUntil - now,
        lastError: c.lastError,
      };
    }
    return { state: "half-open", failures: c.failures, lastError: c.lastError };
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
    c.lastError = scrubSecretValues(String(errMsg || "unknown error"));
    if (threshold > 0 && c.failures >= threshold) {
      c.openUntil = Date.now() + cooldownMs;
      this.audit.log("circuit_opened", { server: serverId, failures: c.failures, cooldownMs, lastError: c.lastError });
      this._emitState(serverId, "circuit_opened", { failures: c.failures, cooldownMs });
    }
  }

  _recordSuccess(serverId) {
    const c = this.circuits.get(serverId);
    if (c && (c.failures > 0 || c.openUntil > 0)) {
      this.circuits.delete(serverId);
    }
  }

  clearMemoCache(serverId = null) {
    if (!serverId) {
      const n = this.memoCache.size;
      this.memoCache.clear();
      return n;
    }
    let cleared = 0;
    for (const [key, item] of this.memoCache.entries()) {
      if (item.serverId === serverId) {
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
      this.memoCache.delete(cacheKey);
      return null;
    }
    // Refresh LRU position
    this.memoCache.delete(cacheKey);
    this.memoCache.set(cacheKey, item);
    return structuredClone(item.value);
  }

  _setMemo(cacheKey, serverId, value, ttlSec) {
    if (!ttlSec || ttlSec <= 0) return;
    if (this.memoCache.size >= this.maxMemoEntries) {
      const oldestKey = this.memoCache.keys().next().value;
      if (oldestKey !== undefined) this.memoCache.delete(oldestKey);
    }
    this.memoCache.set(cacheKey, {
      serverId,
      expiresAt: Date.now() + ttlSec * 1000,
      value: structuredClone(value),
    });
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
      if (entry.inFlight > 0) {
        this._scheduleIdleSleep(serverId, entry, serverConfig);
        return;
      }
      this.sleep(serverId, "idle_timeout").catch(() => {});
    }, timeoutMs);
    entry.idleTimer.unref?.();
  }

  async _enforceMaxRunningCap(excludeServerId) {
    const data = this.registryStore.getData();
    const cap = data.defaults?.maxRunningServers ?? 6;
    if (!cap || cap <= 0) return;

    const active = [...this.entries.values()].filter(
      (e) => e.id !== excludeServerId && (e.state === "running" || e.state === "starting")
    );
    if (active.length < cap) return;

    // Pick least-recently-used idle, non-pinned running servers to evict
    const evictable = active
      .filter((e) => {
        if (e.state !== "running" || e.inFlight > 0) return false;
        const cfg = data.servers[e.id];
        if (cfg?.pinned || this._pinnedServers.has(e.id)) return false;
        return true;
      })
      .sort((a, b) => (a.lastUsedAt || 0) - (b.lastUsedAt || 0));

    const toEvictCount = active.length - cap + 1;
    const victims = evictable.slice(0, toEvictCount);
    if (victims.length > 0) {
      await Promise.all(victims.map((v) => this.sleep(v.id, "lru_eviction")));
    }
  }

  async ensureConnected(serverId, { bypassCircuit = false } = {}) {
    const serverConfig = this.registryStore.getServer(serverId);
    if (!serverConfig) {
      throw new Error(`Unknown backend server "${serverId}".`);
    }
    if (!serverConfig.enabled) {
      throw new Error(`Backend server "${serverId}" is disabled in registry.json.`);
    }

    const existing = this.entries.get(serverId);
    if (existing?.state === "running" && existing.client) {
      return existing;
    }
    if (existing?.connectPromise) {
      return existing.connectPromise;
    }

    if (!bypassCircuit) {
      const circuit = this.getCircuitState(serverId);
      if (circuit.state === "open") {
        throw new Error(
          `Circuit breaker OPEN for "${serverId}" (${circuit.failures} failures; retry in ${Math.ceil(circuit.retryAfterMs / 1000)}s; last error: ${circuit.lastError}). Use router_manage_server(action="wake") to force reset.`
        );
      }
    }

    await this._enforceMaxRunningCap(serverId);

    // Re-check after async eviction in case another call raced to connect
    const afterEvict = this.entries.get(serverId);
    if (afterEvict?.state === "running" && afterEvict.client) return afterEvict;
    if (afterEvict?.connectPromise) return afterEvict.connectPromise;

    const entry = {
      id: serverId,
      state: "starting",
      client: null,
      transport: null,
      pid: null,
      startedAt: null,
      lastUsedAt: Date.now(),
      idleExpiresAt: null,
      idleTimer: null,
      inFlight: 0,
      stderrTail: [],
      connectPromise: null,
    };
    this.entries.set(serverId, entry);
    this._emitState(serverId, "server_starting");

    const connectTask = (async () => {
      const client = new Client(
        { name: "mcp-router-client", version: "2.0.0" },
        { capabilities: {} }
      );
      let transport;

      if (serverConfig.transport === "http") {
        if (!serverConfig.url) {
          throw new Error(`Server "${serverId}" uses http transport but has no url.`);
        }
        const headers = resolveEnvMap(serverConfig.headers || {});
        const opts = Object.keys(headers).length > 0 ? { requestInit: { headers } } : undefined;
        transport = new StreamableHTTPClientTransport(new URL(serverConfig.url), opts);
      } else if (serverConfig.transport === "sse") {
        if (!serverConfig.url) {
          throw new Error(`Server "${serverId}" uses sse transport but has no url.`);
        }
        const headers = resolveEnvMap(serverConfig.headers || {});
        const opts =
          Object.keys(headers).length > 0
            ? { requestInit: { headers }, eventSourceInit: { headers } }
            : undefined;
        transport = new SSEClientTransport(new URL(serverConfig.url), opts);
      } else {
        if (!serverConfig.command) {
          throw new Error(`Server "${serverId}" uses stdio transport but has no command.`);
        }
        transport = new StdioClientTransport({
          command: serverConfig.command,
          args: serverConfig.args || [],
          cwd: serverConfig.cwd,
          env: buildChildEnv(serverConfig.env || {}),
          stderr: "pipe",
        });

        if (transport.stderr) {
          transport.stderr.on("data", (chunk) => {
            const lines = String(chunk)
              .split(/\r?\n/)
              .map((l) => scrubSecretValues(l.trim()))
              .filter(Boolean);
            for (const line of lines) {
              entry.stderrTail.push(line);
              if (entry.stderrTail.length > 40) entry.stderrTail.shift();
            }
          });
        }
      }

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

      try {
        await withTimeout(
          client.connect(transport),
          serverConfig.connectTimeoutMs,
          `Connect to MCP server "${serverId}"`
        );

        entry.client = client;
        entry.transport = transport;
        entry.pid = transport.pid ?? null;
        entry.state = "running";
        entry.startedAt = Date.now();
        entry.lastUsedAt = Date.now();
        entry.connectPromise = null;
        this._recordSuccess(serverId);

        try {
          const listed = await withTimeout(
            client.listTools(),
            serverConfig.connectTimeoutMs,
            `listTools on "${serverId}"`
          );
          if (Array.isArray(listed?.tools)) {
            this.catalog.updateServerTools(serverId, listed.tools, "live");
          }
        } catch (listErr) {
          this.audit.log("catalog_refresh_failed", {
            server: serverId,
            error: listErr?.message || String(listErr),
          });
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
        this.entries.delete(serverId);
        const childPids = entry.pid ? collectDescendantPids(entry.pid) : [];
        try {
          await client.close();
        } catch {
          // ignore cleanup failure
        }
        await cleanupDescendantPids(childPids);
        const tail = entry.stderrTail.slice(-5).join(" | ");
        const suffix = tail ? ` (stderr: ${tail})` : "";
        const errMsg = `Failed to wake "${serverId}": ${scrubSecretValues(err?.message || String(err))}${suffix}`;
        this._recordFailure(serverId, errMsg);
        throw new Error(errMsg);
      }
    })();

    entry.connectPromise = connectTask;
    return connectTask;
  }

  async wake(serverId) {
    this.resetCircuit(serverId);
    const entry = await this.ensureConnected(serverId, { bypassCircuit: true });
    return this.getServerStatus(serverId, entry);
  }

  async callTool(serverId, toolName, args = {}, options = {}) {
    const serverConfig = this.registryStore.getServer(serverId);
    const data = this.registryStore.getData();
    const toolMeta = this.catalog.getTool(serverId, toolName);
    const readOnly = options.readOnly !== undefined ? Boolean(options.readOnly) : isToolReadOnly(toolName, toolMeta);

    // Check read-only TTL memoization cache
    const memoTtl = options.bypassCache ? 0 : this._shouldMemoize(serverConfig, toolName, readOnly);
    const cacheKey = memoTtl > 0 ? `${serverId}\0${toolName}\0${stableStringify(args || {})}` : null;
    if (cacheKey) {
      const cached = this._getMemo(cacheKey);
      if (cached) {
        this.incrementCallCount(serverId);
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
      const entry = await this.ensureConnected(serverId);
      entry.inFlight += 1;
      entry.lastUsedAt = Date.now();
      this._clearIdleTimer(entry);

      const started = Date.now();
      try {
        const result = await withTimeout(
          entry.client.callTool({ name: toolName, arguments: args || {} }),
          serverConfig.callTimeoutMs,
          `Tool "${serverId}/${toolName}"`
        );
        const durationMs = Date.now() - started;
        this.incrementCallCount(serverId);
        this._recordLatency(serverId, durationMs);
        this._recordSuccess(serverId);

        if (!readOnly) {
          // Mutating call invalidates memoized reads on this server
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
            error: err?.message || String(err),
          });
          entry.inFlight = Math.max(0, entry.inFlight - 1);
          await this.sleep(serverId, "crash_retry");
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
          error: err?.message || String(err),
        });
        throw err;
      } finally {
        if (this.entries.get(serverId) === entry) {
          entry.inFlight = Math.max(0, entry.inFlight - 1);
          entry.lastUsedAt = Date.now();
          if (entry.state === "running") {
            this._scheduleIdleSleep(serverId, entry, serverConfig);
          }
        }
      }
    }
  }

  // MCP Resources forwarding
  async listResources(serverId) {
    const serverConfig = this.registryStore.getServer(serverId);
    const entry = await this.ensureConnected(serverId);
    entry.inFlight += 1;
    this._clearIdleTimer(entry);
    try {
      const res = await withTimeout(
        entry.client.listResources(),
        serverConfig.callTimeoutMs,
        `listResources on "${serverId}"`
      );
      this.audit.log("resources_listed", { server: serverId, count: res?.resources?.length || 0 });
      return res;
    } finally {
      entry.inFlight = Math.max(0, entry.inFlight - 1);
      entry.lastUsedAt = Date.now();
      if (this.entries.get(serverId) === entry && entry.state === "running") {
        this._scheduleIdleSleep(serverId, entry, serverConfig);
      }
    }
  }

  async readResource(serverId, uri) {
    const serverConfig = this.registryStore.getServer(serverId);
    const entry = await this.ensureConnected(serverId);
    entry.inFlight += 1;
    this._clearIdleTimer(entry);
    try {
      const res = await withTimeout(
        entry.client.readResource({ uri }),
        serverConfig.callTimeoutMs,
        `readResource "${uri}" on "${serverId}"`
      );
      this.audit.log("resource_read", { server: serverId, uri });
      return res;
    } finally {
      entry.inFlight = Math.max(0, entry.inFlight - 1);
      entry.lastUsedAt = Date.now();
      if (this.entries.get(serverId) === entry && entry.state === "running") {
        this._scheduleIdleSleep(serverId, entry, serverConfig);
      }
    }
  }

  // MCP Prompts forwarding
  async listPrompts(serverId) {
    const serverConfig = this.registryStore.getServer(serverId);
    const entry = await this.ensureConnected(serverId);
    entry.inFlight += 1;
    this._clearIdleTimer(entry);
    try {
      const res = await withTimeout(
        entry.client.listPrompts(),
        serverConfig.callTimeoutMs,
        `listPrompts on "${serverId}"`
      );
      this.audit.log("prompts_listed", { server: serverId, count: res?.prompts?.length || 0 });
      return res;
    } finally {
      entry.inFlight = Math.max(0, entry.inFlight - 1);
      entry.lastUsedAt = Date.now();
      if (this.entries.get(serverId) === entry && entry.state === "running") {
        this._scheduleIdleSleep(serverId, entry, serverConfig);
      }
    }
  }

  async getPrompt(serverId, name, args = {}) {
    const serverConfig = this.registryStore.getServer(serverId);
    const entry = await this.ensureConnected(serverId);
    entry.inFlight += 1;
    this._clearIdleTimer(entry);
    try {
      const res = await withTimeout(
        entry.client.getPrompt({ name, arguments: args || {} }),
        serverConfig.callTimeoutMs,
        `getPrompt "${name}" on "${serverId}"`
      );
      this.audit.log("prompt_fetched", { server: serverId, name, args });
      return res;
    } finally {
      entry.inFlight = Math.max(0, entry.inFlight - 1);
      entry.lastUsedAt = Date.now();
      if (this.entries.get(serverId) === entry && entry.state === "running") {
        this._scheduleIdleSleep(serverId, entry, serverConfig);
      }
    }
  }

  async sleep(serverId, reason = "manual") {
    if (serverId === "all") {
      const ids = [...this.entries.keys()];
      await Promise.all(ids.map((id) => this.sleep(id, reason)));
      return ids;
    }
    const entry = this.entries.get(serverId);
    if (!entry) return false;

    entry.state = "closing";
    this._clearIdleTimer(entry);
    this.entries.delete(serverId);

    const pid = entry.pid || entry.transport?.pid || null;
    const childPids = pid ? collectDescendantPids(pid) : [];

    try {
      if (entry.client) {
        await entry.client.close();
      } else if (entry.transport) {
        await entry.transport.close();
      }
    } catch {
      // Best-effort close
    }
    await cleanupDescendantPids(childPids);
    this.audit.log("server_slept", { server: serverId, reason });
    this._emitState(serverId, "server_slept", { reason });
    return true;
  }

  async closeAll() {
    await this.sleep("all", "shutdown");
  }

  async reconcileWithRegistry() {
    const data = this.registryStore.getData();
    const toSleep = [];
    for (const serverId of this.entries.keys()) {
      const cfg = data.servers[serverId];
      if (!cfg || !cfg.enabled) {
        toSleep.push(serverId);
      }
    }
    if (toSleep.length > 0) {
      await Promise.all(toSleep.map((id) => this.sleep(id, "registry_disabled_or_removed")));
    }
    return toSleep;
  }

  getStderrTail(serverId) {
    return this.entries.get(serverId)?.stderrTail || [];
  }

  getServerStatus(serverId, explicitEntry = null, { includeProcessMetrics = false } = {}) {
    const cfg = this.registryStore.getServer(serverId);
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
      ...(includeProcessMetrics && pid ? { processMetrics: getProcessMetrics(pid) } : {}),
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

  listStatuses(options = {}) {
    const data = this.registryStore.getData();
    return Object.keys(data.servers).map((id) => this.getServerStatus(id, null, options));
  }
}
