import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { buildChildEnv, resolveEnvMap } from "./config.js";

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

export class BackendPool {
  constructor({ registryStore, catalog, audit }) {
    this.registryStore = registryStore;
    this.catalog = catalog;
    this.audit = audit;
    this.entries = new Map(); // serverId -> live entry
    this.callCounts = new Map(); // serverId -> total session calls
  }

  getCallCount(serverId) {
    return this.callCounts.get(serverId) || 0;
  }

  incrementCallCount(serverId) {
    this.callCounts.set(serverId, this.getCallCount(serverId) + 1);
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

  async ensureConnected(serverId) {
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

    const entry = {
      id: serverId,
      state: "starting",
      client: null,
      transport: null,
      startedAt: null,
      lastUsedAt: Date.now(),
      idleExpiresAt: null,
      idleTimer: null,
      inFlight: 0,
      stderrTail: [],
      connectPromise: null,
    };
    this.entries.set(serverId, entry);

    const connectTask = (async () => {
      const client = new Client(
        { name: "mcp-router-client", version: "1.0.0" },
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
              .map((l) => l.trim())
              .filter(Boolean);
            for (const line of lines) {
              entry.stderrTail.push(line);
              if (entry.stderrTail.length > 25) entry.stderrTail.shift();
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
        }
      };

      transport.onerror = (err) => {
        this.audit.log("server_transport_error", {
          server: serverId,
          error: err?.message || String(err),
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
        entry.state = "running";
        entry.startedAt = Date.now();
        entry.lastUsedAt = Date.now();
        entry.connectPromise = null;

        // Refresh catalog from live server tools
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
          toolCount: this.catalog.getToolCount(serverId),
        });
        return entry;
      } catch (err) {
        this._clearIdleTimer(entry);
        this.entries.delete(serverId);
        try {
          await client.close();
        } catch {
          // ignore cleanup failure
        }
        const tail = entry.stderrTail.slice(-5).join(" | ");
        const suffix = tail ? ` (stderr: ${tail})` : "";
        throw new Error(`Failed to wake "${serverId}": ${err?.message || String(err)}${suffix}`);
      }
    })();

    entry.connectPromise = connectTask;
    return connectTask;
  }

  async wake(serverId) {
    const entry = await this.ensureConnected(serverId);
    return this.getServerStatus(serverId, entry);
  }

  async callTool(serverId, toolName, args = {}) {
    const serverConfig = this.registryStore.getServer(serverId);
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
      this.incrementCallCount(serverId);
      this.audit.log("tool_call", {
        server: serverId,
        tool: toolName,
        args,
        durationMs: Date.now() - started,
        isError: Boolean(result?.isError),
      });
      return result;
    } catch (err) {
      this.audit.log("tool_call_error", {
        server: serverId,
        tool: toolName,
        args,
        durationMs: Date.now() - started,
        error: err?.message || String(err),
      });
      throw err;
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

    try {
      if (entry.client) {
        await entry.client.close();
      } else if (entry.transport) {
        await entry.transport.close();
      }
    } catch {
      // Best-effort close
    }
    this.audit.log("server_slept", { server: serverId, reason });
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

  getServerStatus(serverId, explicitEntry = null) {
    const cfg = this.registryStore.getServer(serverId);
    const entry = explicitEntry || this.entries.get(serverId);
    const catMeta = this.catalog.getServerMeta(serverId);
    const now = Date.now();
    const state = !cfg?.enabled ? "disabled" : entry ? entry.state : "sleeping";
    const idleRemainingSec =
      state === "running" && entry?.idleExpiresAt
        ? Math.max(0, Math.round((entry.idleExpiresAt - now) / 1000))
        : null;

    return {
      id: serverId,
      enabled: Boolean(cfg?.enabled),
      transport: cfg?.transport || "stdio",
      state,
      description: cfg?.description || "",
      tags: cfg?.tags || [],
      cachedToolCount: catMeta.count,
      catalogSource: catMeta.source,
      idleTimeoutSec: cfg?.idleTimeoutSec ?? 300,
      idleRemainingSec,
      inFlight: entry?.inFlight || 0,
      sessionCalls: this.getCallCount(serverId),
      policy: {
        readOnly: Boolean(cfg?.policy?.readOnly),
        allowTools: cfg?.policy?.allowTools || [],
        denyTools: cfg?.policy?.denyTools || [],
        maxCallsPerSession: cfg?.policy?.maxCallsPerSession ?? 300,
      },
    };
  }

  listStatuses() {
    const data = this.registryStore.getData();
    return Object.keys(data.servers).map((id) => this.getServerStatus(id));
  }
}
