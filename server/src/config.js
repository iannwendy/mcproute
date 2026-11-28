import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { interpolateSecretString } from "./secrets.js";

const DEFAULT_PATH_SEGMENTS = [
  path.dirname(process.execPath),
  "/opt/homebrew/bin",
  "/usr/local/bin",
  "/usr/bin",
  "/bin",
  "/usr/sbin",
  "/sbin",
];

export function expandHome(inputPath) {
  if (!inputPath || typeof inputPath !== "string") return inputPath;
  if (inputPath === "~") return os.homedir();
  if (inputPath.startsWith("~/")) {
    return path.join(os.homedir(), inputPath.slice(2));
  }
  return inputPath;
}

export function interpolateEnv(value, env = process.env, options = {}) {
  if (typeof value !== "string") return value;
  return interpolateSecretString(value, env, options);
}

export function resolveEnvMap(obj, env = process.env, options = {}) {
  if (!obj || typeof obj !== "object") return {};
  const resolved = {};
  for (const [k, v] of Object.entries(obj)) {
    resolved[k] = typeof v === "string" ? interpolateEnv(v, env, options) : String(v);
  }
  return resolved;
}

export function buildChildEnv(extraEnv = {}, options = {}) {
  const basePath = process.env.PATH || "";
  const existing = basePath.split(":").filter(Boolean);
  const merged = [...new Set([...DEFAULT_PATH_SEGMENTS, ...existing])].join(":");
  return {
    ...process.env,
    PATH: merged,
    ...resolveEnvMap(extraEnv, process.env, options),
  };
}

export function resolveSourceRef(sourceRef) {
  if (!sourceRef || !sourceRef.path || !sourceRef.key) return null;
  const filePath = expandHome(sourceRef.path);
  if (!fs.existsSync(filePath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    const map = parsed.mcpServers || parsed;
    const entry = map?.[sourceRef.key];
    if (!entry || typeof entry !== "object") return null;
    const baseDir = path.dirname(filePath);
    const url = entry.url || entry.serverUrl;
    const transport =
      entry.transport === "sse" || (typeof url === "string" && /\/sse(\?|$)/i.test(url))
        ? "sse"
        : url
          ? "http"
          : "stdio";
    return {
      transport,
      command: entry.command ? expandHome(entry.command) : undefined,
      args: Array.isArray(entry.args) ? entry.args.map((a) => String(a)) : [],
      cwd: entry.cwd ? expandHome(entry.cwd) : sourceRef.kind === "plugin_mcp" ? baseDir : undefined,
      env: entry.env || {},
      url: url ? interpolateEnv(url) : undefined,
      headers: entry.headers || {},
      authProviderType: entry.authProviderType || null,
    };
  } catch {
    return null;
  }
}

export class RegistryStore {
  constructor(registryPath) {
    this.registryPath = expandHome(registryPath);
    this._fingerprint = "";
    this._sourceRefPaths = new Set();
    this._raw = null;
    this._data = null;
  }

  _computeFingerprint() {
    const stat = fs.statSync(this.registryPath);
    const parts = [`reg:${stat.mtimeMs}:${stat.size}`];
    for (const refPath of [...this._sourceRefPaths].sort()) {
      try {
        if (fs.existsSync(refPath)) {
          const s = fs.statSync(refPath);
          parts.push(`ref:${refPath}:${s.mtimeMs}:${s.size}`);
        } else {
          parts.push(`ref:${refPath}:missing`);
        }
      } catch {
        parts.push(`ref:${refPath}:err`);
      }
    }
    return parts.join("|");
  }

  _normalize(parsed) {
    const defaults = {
      idleTimeoutSec: 300,
      connectTimeoutMs: 25000,
      callTimeoutMs: 90000,
      maxCallsPerSession: 300,
      maxRunningServers: 6,
      memoizeTtlSec: 0,
      circuitBreakerThreshold: 3,
      circuitBreakerCooldownMs: 30000,
      retryReadOnly: 1,
      ...(parsed.defaults || {}),
    };

    const outputGuard = {
      enabled: parsed.outputGuard?.enabled !== false,
      maxChars: parsed.outputGuard?.maxChars ?? 16000,
      maxLines: parsed.outputGuard?.maxLines ?? 300,
      previewHeadChars: parsed.outputGuard?.previewHeadChars ?? 4000,
      previewTailChars: parsed.outputGuard?.previewTailChars ?? 1500,
      spillDir: expandHome(parsed.outputGuard?.spillDir || "~/.mcproute/spill"),
      maxSpillFiles: parsed.outputGuard?.maxSpillFiles ?? 100,
    };

    const search = {
      synonyms: parsed.search?.synonyms || {},
      telemetryBoost: parsed.search?.telemetryBoost !== false,
      semantic: {
        enabled: parsed.search?.semantic?.enabled !== false,
        provider: parsed.search?.semantic?.provider || "local-ngram",
        ollamaUrl: parsed.search?.semantic?.ollamaUrl || "http://127.0.0.1:11434",
        ollamaModel: parsed.search?.semantic?.ollamaModel || "nomic-embed-text",
      },
    };

    const approval = {
      mode: parsed.approval?.mode || "queue",
      timeoutMs: parsed.approval?.timeoutMs ?? 60000,
    };

    const refPaths = new Set();
    const servers = {};
    for (const [id, rawCfg] of Object.entries(parsed.servers || {})) {
      if (rawCfg.sourceRef?.path) {
        refPaths.add(expandHome(rawCfg.sourceRef.path));
      }
      const refData = rawCfg.sourceRef ? resolveSourceRef(rawCfg.sourceRef) : null;
      const merged = refData ? { ...refData, ...rawCfg } : rawCfg;
      const command = rawCfg.command ? expandHome(rawCfg.command) : refData?.command;
      const args = Array.isArray(rawCfg.args)
        ? rawCfg.args.map((a) => String(a))
        : refData?.args || [];
      const cwd = rawCfg.cwd ? expandHome(rawCfg.cwd) : refData?.cwd;
      const env = { ...(refData?.env || {}), ...(rawCfg.env || {}) };
      const url = rawCfg.url ? interpolateEnv(rawCfg.url) : refData?.url;
      const headers = { ...(refData?.headers || {}), ...(rawCfg.headers || {}) };
      const transport = rawCfg.transport || merged.transport || (url ? "http" : "stdio");

      servers[id] = {
        id,
        enabled: rawCfg.enabled !== false,
        autoDiscovered: Boolean(rawCfg.autoDiscovered),
        sourceRef: rawCfg.sourceRef || null,
        transport,
        command,
        args,
        cwd,
        env,
        url,
        headers,
        idleTimeoutSec: rawCfg.idleTimeoutSec ?? defaults.idleTimeoutSec,
        connectTimeoutMs: rawCfg.connectTimeoutMs ?? defaults.connectTimeoutMs,
        callTimeoutMs: rawCfg.callTimeoutMs ?? defaults.callTimeoutMs,
        memoizeTtlSec: rawCfg.memoizeTtlSec ?? defaults.memoizeTtlSec,
        memoizeTools: Array.isArray(rawCfg.memoizeTools) ? rawCfg.memoizeTools : [],
        pinned: Boolean(rawCfg.pinned),
        outputGuard: rawCfg.outputGuard || null,
        seedSchemaDir: rawCfg.seedSchemaDir ? expandHome(rawCfg.seedSchemaDir) : undefined,
        description: rawCfg.description || "",
        tags: Array.isArray(rawCfg.tags) ? rawCfg.tags : [],
        policy: {
          readOnly: Boolean(rawCfg.policy?.readOnly),
          readOnlySqlGuard: rawCfg.policy?.readOnlySqlGuard !== false,
          allowTools: Array.isArray(rawCfg.policy?.allowTools) ? rawCfg.policy.allowTools : [],
          denyTools: Array.isArray(rawCfg.policy?.denyTools) ? rawCfg.policy.denyTools : [],
          askTools: Array.isArray(rawCfg.policy?.askTools) ? rawCfg.policy.askTools : [],
          argumentRules: Array.isArray(rawCfg.policy?.argumentRules) ? rawCfg.policy.argumentRules : [],
          maxCallsPerSession: rawCfg.policy?.maxCallsPerSession ?? defaults.maxCallsPerSession,
        },
      };
    }
    this._sourceRefPaths = refPaths;

    const skillRoots = (parsed.skillRoots || []).map((r) => ({
      label: r.label || path.basename(r.path),
      path: expandHome(r.path),
      kind: r.kind || "skills",
    }));

    return {
      version: parsed.version || 2,
      defaults,
      outputGuard,
      search,
      approval,
      activeProfile: parsed.activeProfile || null,
      profiles: parsed.profiles || {},
      macros: parsed.macros || {},
      pinnedTools: Array.isArray(parsed.pinnedTools) ? parsed.pinnedTools : [],
      autoSync: {
        enabled: parsed.autoSync?.enabled !== false,
        mcpConfigPath: expandHome(parsed.autoSync?.mcpConfigPath || "~/.gemini/config/mcp_config.json"),
        pluginsDir: expandHome(parsed.autoSync?.pluginsDir || "~/.gemini/config/plugins"),
        schemaCacheRoot: expandHome(parsed.autoSync?.schemaCacheRoot || "~/.gemini/antigravity/mcp"),
      },
      skillRoots,
      servers,
    };
  }

  load(force = false) {
    const fpBefore = this._computeFingerprint();
    if (!force && this._data && fpBefore === this._fingerprint) {
      return { data: this._data, reloaded: false };
    }
    const raw = fs.readFileSync(this.registryPath, "utf8");
    const parsed = JSON.parse(raw);
    this._raw = parsed;
    this._data = this._normalize(parsed);
    // Recompute fingerprint now that _sourceRefPaths is populated
    this._fingerprint = this._computeFingerprint();
    return { data: this._data, reloaded: true };
  }

  getData() {
    return this.load(false).data;
  }

  getRaw() {
    this.load(false);
    return structuredClone(this._raw);
  }

  getServer(serverId) {
    const data = this.getData();
    return data.servers[serverId] || null;
  }

  saveRaw(nextRaw) {
    fs.mkdirSync(path.dirname(this.registryPath), { recursive: true });
    const tmp = `${this.registryPath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, `${JSON.stringify(nextRaw, null, 2)}\n`, { mode: 0o600 });
    fs.renameSync(tmp, this.registryPath);
    return this.load(true).data;
  }

  upsertServer(serverId, serverSpec) {
    const raw = this.getRaw();
    raw.servers = raw.servers || {};
    const prev = raw.servers[serverId] || {};
    raw.servers[serverId] = {
      ...prev,
      ...serverSpec,
      policy: {
        readOnly: false,
        allowTools: [],
        denyTools: [],
        ...(prev.policy || {}),
        ...(serverSpec.policy || {}),
      },
    };
    this.saveRaw(raw);
    return this.getServer(serverId);
  }

  removeServer(serverId) {
    const raw = this.getRaw();
    if (!raw.servers || !Object.prototype.hasOwnProperty.call(raw.servers, serverId)) {
      return false;
    }
    delete raw.servers[serverId];
    this.saveRaw(raw);
    return true;
  }
}
