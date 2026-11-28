import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { expandHome } from "./config.js";

function parseJsonc(raw) {
  const withoutBlock = raw.replace(/\/\*[\s\S]*?\*\//g, "");
  const withoutLine = withoutBlock.replace(/(^|[^:\\])\/\/.*$/gm, "$1");
  const withoutTrailingComma = withoutLine.replace(/,\s*([}\]])/g, "$1");
  return JSON.parse(withoutTrailingComma);
}

function readHostPluginStates() {
  const cfgPath = path.join(os.homedir(), ".gemini", "config", "config.json");
  try {
    if (!fs.existsSync(cfgPath)) return {};
    const parsed = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
    return parsed.plugins || {};
  } catch {
    return {};
  }
}

function fingerprintEntry(cfg) {
  if (!cfg) return "";
  if (cfg.url || cfg.serverUrl) {
    return `http:${String(cfg.url || cfg.serverUrl).trim().toLowerCase()}`;
  }
  const cmd = path.basename(String(cfg.command || ""));
  const args = (cfg.args || []).map((a) => String(a)).join(" ");
  return `stdio:${cmd}|${args}`;
}

function detectTransport(entry) {
  const url = entry.url || entry.serverUrl;
  if (entry.transport === "sse" || (typeof url === "string" && /\/sse(\?|$)/i.test(url))) {
    return "sse";
  }
  return url ? "http" : "stdio";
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

  const tryIngest = ({ id, entry, sourceRef, description, tags, defaultEnabled }) => {
    if (raw.servers[id]) {
      skipped.push({ id, reason: "already_registered" });
      return;
    }
    const fp = fingerprintEntry(entry);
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
      const parsed = JSON.parse(fs.readFileSync(mcpCfgPath, "utf8"));
      const serversMap = parsed.mcpServers || parsed;
      for (const [key, entry] of Object.entries(serversMap || {})) {
        if (!entry || typeof entry !== "object") continue;
        if (entry.disabled !== true) continue;
        tryIngest({
          id: key,
          entry,
          sourceRef: { kind: "mcp_config", path: mcpCfgPath, key },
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
    const hostStates = readHostPluginStates();
    let pluginDirs = [];
    try {
      pluginDirs = fs.readdirSync(pluginsDir, { withFileTypes: true });
    } catch {
      pluginDirs = [];
    }

    for (const ent of pluginDirs) {
      if (!ent.isDirectory()) continue;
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
        const parsed = JSON.parse(fs.readFileSync(pluginMcpPath, "utf8"));
        const serversMap = parsed.mcpServers || parsed;
        for (const [key, entry] of Object.entries(serversMap || {})) {
          if (!entry || typeof entry !== "object") continue;
          const serverId = key.startsWith(pluginDirName) ? key : `${pluginDirName}_${key}`;
          tryIngest({
            id: serverId,
            entry,
            sourceRef: { kind: "plugin_mcp", plugin: pluginDirName, path: pluginMcpPath, key },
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
 * Wake every enabled server that currently has 0 cached tools, cache its live schemas,
 * then immediately sleep it so offline search has zero blindspots.
 */
export async function probeMissingServers({ registryStore, pool, catalog, audit, serverIds = null } = {}) {
  const data = registryStore.getData();
  const candidates = Object.values(data.servers).filter((cfg) => {
    if (!cfg.enabled) return false;
    if (Array.isArray(serverIds) && serverIds.length > 0 && !serverIds.includes(cfg.id)) return false;
    return catalog.getToolCount(cfg.id) === 0;
  });

  const probed = [];
  const failed = [];
  for (const cfg of candidates) {
    try {
      await pool.wake(cfg.id);
      const count = catalog.getToolCount(cfg.id);
      probed.push({ id: cfg.id, cachedTools: count });
    } catch (err) {
      failed.push({ id: cfg.id, error: err?.message || String(err) });
    } finally {
      await pool.sleep(cfg.id, "probe_missing");
    }
  }
  audit?.log("probe_missing_completed", { probedCount: probed.length, failedCount: failed.length });
  return { probed, failed, totalAttempted: candidates.length };
}
