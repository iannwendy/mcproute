import fs from "node:fs";
import path from "node:path";
import { expandHome, parseJsonc, readHostPluginStates } from "./config.js";

const RESERVED_SERVER_IDS = new Set(["all", "__proto__", "constructor", "prototype"]);

function sanitizeServerId(raw) {
  let clean = String(raw || "")
    .replace(/[^A-Za-z0-9_-]+/g, "_")
    .replace(/^[_-]+|[_-]+$/g, "")
    .slice(0, 64);
  if (!clean || !/^[A-Za-z0-9]/.test(clean) || RESERVED_SERVER_IDS.has(clean.toLowerCase())) {
    clean = `srv_${clean || "unnamed"}`.slice(0, 64);
  }
  return clean;
}

function fingerprintEntry(cfg, fallbackCwd = "") {
  if (!cfg) return "";
  if (cfg.url || cfg.serverUrl) {
    return `http:${String(cfg.url || cfg.serverUrl).trim().toLowerCase()}`;
  }
  const cmd = path.basename(String(cfg.command || ""));
  const args = (cfg.args || []).map((a) => String(a)).join(" ");
  const cwd = cfg.cwd ? path.resolve(expandHome(cfg.cwd)) : fallbackCwd ? path.resolve(fallbackCwd) : "";
  return `stdio:${cmd}|${args}|${cwd}`;
}

function detectTransport(entry) {
  const url = entry.url || entry.serverUrl;
  if (entry.transport === "sse" || (typeof url === "string" && /\/sse(\?|$)/i.test(url))) {
    return "sse";
  }
  return url ? "http" : "stdio";
}

function isValidMcpEntry(entry) {
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) return false;
  return Boolean(entry.command || entry.url || entry.serverUrl);
}

export function syncDiscoveredSources({ registryStore, catalog, audit }) {
  const data = registryStore.getData();
  const autoSync = data.autoSync;
  if (!autoSync?.enabled) {
    return { added: [], skipped: [], totalServers: Object.keys(data.servers).length };
  }

  const raw = registryStore.getRaw();
  raw.servers = raw.servers || {};

  const existingFingerprints = new Set();
  for (const cfg of Object.values(data.servers)) {
    const fp = fingerprintEntry(cfg);
    if (fp) existingFingerprints.add(fp);
  }

  const added = [];
  const skipped = [];
  let dirty = false;

  const tryIngest = ({ id: rawId, entry, sourceRef, fallbackCwd, description, tags, defaultEnabled }) => {
    if (!isValidMcpEntry(entry)) return;
    const id = sanitizeServerId(rawId);
    if (Object.prototype.hasOwnProperty.call(raw.servers, id)) {
      skipped.push({ id, reason: "already_registered" });
      return;
    }
    const fp = fingerprintEntry(entry, fallbackCwd);
    if (fp && existingFingerprints.has(fp)) {
      skipped.push({ id, reason: "duplicate_backend_target" });
      return;
    }

    const requiresHostOAuth = Boolean(entry.authProviderType);
    const seedCandidate = path.join(autoSync.schemaCacheRoot, id);
    const seedSchemaDir = fs.existsSync(seedCandidate) ? seedCandidate : undefined;

    const spec = {
      enabled: requiresHostOAuth ? false : defaultEnabled,
      autoDiscovered: true,
      sourceRef,
      transport: detectTransport(entry),
      idleTimeoutSec: data.defaults.idleTimeoutSec,
      ...(seedSchemaDir ? { seedSchemaDir } : {}),
      description: requiresHostOAuth
        ? `${description} (Requires Antigravity built-in OAuth: enable parent plugin directly when needed.)`
        : description,
      tags,
      policy: {
        readOnly: false,
        allowTools: [],
        denyTools: [],
      },
    };

    raw.servers[id] = spec;
    if (fp) existingFingerprints.add(fp);
    added.push({ id, enabled: spec.enabled, source: sourceRef.kind, requiresHostOAuth });
    dirty = true;
  };

  // 1. Scan global mcp_config.json for disabled servers (ingested via sourceRef — zero secret copy!)
  const mcpCfgPath = expandHome(autoSync.mcpConfigPath);
  if (fs.existsSync(mcpCfgPath)) {
    try {
      const parsed = parseJsonc(fs.readFileSync(mcpCfgPath, "utf8"));
      const serversMap = parsed.mcpServers || parsed;
      for (const [key, entry] of Object.entries(serversMap || {})) {
        if (!isValidMcpEntry(entry)) continue;
        if (entry.disabled !== true) continue;
        tryIngest({
          id: key,
          entry,
          sourceRef: { kind: "mcp_config", path: mcpCfgPath, key },
          fallbackCwd: "",
          description: `Auto-synced from disabled global mcp_config.json server "${key}".`,
          tags: [key, "auto-synced"],
          defaultEnabled: true,
        });
      }
    } catch (err) {
      audit?.log("sync_error", { source: mcpCfgPath, error: err?.message || String(err) });
    }
  }

  // 2. Scan disabled plugins in ~/.gemini/config/plugins/*/mcp_config.json
  const pluginsDir = expandHome(autoSync.pluginsDir);
  if (fs.existsSync(pluginsDir)) {
    const hostStates = readHostPluginStates(autoSync.hostConfigPath);
    let pluginDirs = [];
    try {
      pluginDirs = fs.readdirSync(pluginsDir, { withFileTypes: true });
    } catch {
      pluginDirs = [];
    }

    for (const ent of pluginDirs) {
      if (!ent.isDirectory() && !ent.isSymbolicLink()) continue;
      const pluginDirName = ent.name;
      if (pluginDirName === "mcp-router") continue;

      const pluginPath = path.join(pluginsDir, pluginDirName);
      const pluginMcpPath = path.join(pluginPath, "mcp_config.json");
      if (!fs.existsSync(pluginMcpPath)) continue;

      let pluginJson = {};
      const pJsonPath = path.join(pluginPath, "plugin.json");
      if (fs.existsSync(pJsonPath)) {
        try {
          pluginJson = parseJsonc(fs.readFileSync(pJsonPath, "utf8"));
        } catch {
          // ignore
        }
      }

      const hostEntry = hostStates[pluginDirName];
      let hostEnabled = pluginJson.disabled ? false : true;
      if (hostEntry && typeof hostEntry.enabled === "boolean") {
        hostEnabled = hostEntry.enabled;
      }
      if (hostEnabled) continue;

      try {
        const parsed = parseJsonc(fs.readFileSync(pluginMcpPath, "utf8"));
        const serversMap = parsed.mcpServers || parsed;
        for (const [key, entry] of Object.entries(serversMap || {})) {
          if (!isValidMcpEntry(entry)) continue;
          const serverId = key.startsWith(pluginDirName) ? key : `${pluginDirName}_${key}`;
          tryIngest({
            id: serverId,
            entry,
            sourceRef: { kind: "plugin_mcp", plugin: pluginDirName, path: pluginMcpPath, key },
            fallbackCwd: pluginPath,
            description: `Auto-synced from disabled plugin "${pluginJson.displayName || pluginDirName}" (${key}).`,
            tags: [pluginDirName, key, "plugin", "auto-synced"],
            defaultEnabled: true,
          });
        }
      } catch (err) {
        audit?.log("sync_error", { source: pluginMcpPath, error: err?.message || String(err) });
      }
    }
  }

  let latestData = data;
  if (dirty) {
    latestData = registryStore.saveRaw(raw);
    catalog?.loadFromDisk(latestData);
    audit?.log("auto_sync_completed", { added });
  }

  return {
    added,
    skipped,
    totalServers: Object.keys(latestData.servers).length,
  };
}

/**
 * Wake enabled servers that currently have 0 cached tools, cache their live schemas,
 * then sleep ONLY servers that were previously sleeping (never kills active/in-flight/pinned servers).
 */
export async function probeMissingServers({
  registryStore,
  pool,
  catalog,
  audit,
  serverIds = null,
  effectiveConfigResolver = null,
  respectCircuit = false,
} = {}) {
  const data = registryStore.getData();
  const candidates = Object.values(data.servers)
    .map((cfg) => (effectiveConfigResolver ? effectiveConfigResolver(cfg) : cfg))
    .filter((cfg) => {
      if (!cfg?.enabled) return false;
      if (Array.isArray(serverIds) && serverIds.length > 0 && !serverIds.includes(cfg.id)) return false;
      return catalog.getToolCount(cfg.id) === 0;
    });

  const probed = [];
  const failed = [];
  for (const cfg of candidates) {
    const wasRunning = pool.entries.get(cfg.id)?.state === "running";
    try {
      if (respectCircuit) {
        await pool.ensureConnected(cfg.id, { bypassCircuit: false });
      } else {
        await pool.wake(cfg.id);
      }
      const count = catalog.getToolCount(cfg.id);
      probed.push({ id: cfg.id, cachedTools: count });
    } catch (err) {
      failed.push({ id: cfg.id, error: err?.message || String(err) });
    } finally {
      const liveEntry = pool.entries.get(cfg.id);
      const isPinned = Boolean(cfg.pinned || pool._pinnedServers?.has(cfg.id));
      if (!wasRunning && !isPinned && liveEntry && liveEntry.inFlight === 0) {
        await pool.sleepEntry(cfg.id, liveEntry, "probe_missing");
      }
    }
  }
  audit?.log("probe_missing_completed", { probedCount: probed.length, failedCount: failed.length });
  return { probed, failed, totalAttempted: candidates.length };
}
