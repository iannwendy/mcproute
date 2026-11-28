import crypto from "node:crypto";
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

// Safe allowlist of base host env vars forwarded to child MCP processes
// (prevents leaking host API keys, daemon tokens, NODE_OPTIONS, DYLD_INSERT_LIBRARIES)
const SAFE_BASE_ENV_EXACT = new Set([
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "LANG",
  "TERM",
  "TMPDIR",
  "TMP",
  "TEMP",
  "TZ",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "NODE_EXTRA_CA_CERTS",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "no_proxy",
  "SYSTEMROOT",
  "COMSPEC",
  "USERPROFILE",
  "APPDATA",
  "LOCALAPPDATA",
]);

const SAFE_BASE_ENV_PREFIXES = ["LC_", "XDG_"];

const DANGEROUS_ENV_RE = /^(NODE_OPTIONS|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_|BASH_FUNC_)/i;

export function expandHome(inputPath) {
  if (!inputPath || typeof inputPath !== "string") return inputPath;
  if (inputPath === "~") return os.homedir();
  if (inputPath.startsWith("~/")) {
    return path.join(os.homedir(), inputPath.slice(2));
  }
  return inputPath;
}

/**
 * String-aware JSONC parser (strips // and /* ... *\/ comments and trailing commas
 * WITHOUT corrupting URLs or globs inside quoted string literals).
 */
export function parseJsonc(raw) {
  const src = String(raw || "").replace(/^\uFEFF/, "");
  let out = "";
  let inString = false;
  let escape = false;
  let i = 0;
  const n = src.length;

  while (i < n) {
    const ch = src[i];
    const next = i + 1 < n ? src[i + 1] : "";

    if (inString) {
      out += ch;
      if (escape) {
        escape = false;
      } else if (ch === "\\") {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }

    // Line comment
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < n && src[i] !== "\n" && src[i] !== "\r") i += 1;
      continue;
    }

    // Block comment
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) i += 1;
      i = i < n ? i + 2 : n;
      continue;
    }

    out += ch;
    i += 1;
  }

  // Strip trailing commas outside strings
  let cleaned = "";
  inString = false;
  escape = false;
  for (let j = 0; j < out.length; j += 1) {
    const ch = out[j];
    if (inString) {
      cleaned += ch;
      if (escape) escape = false;
      else if (ch === "\\") escape = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }
    if (ch === ",") {
      let k = j + 1;
      while (k < out.length && /\s/.test(out[k])) k += 1;
      if (out[k] === "}" || out[k] === "]") {
        continue;
      }
    }
    cleaned += ch;
  }

  return JSON.parse(cleaned);
}

export function readHostPluginStates(hostConfigPath = null) {
  const cfgPath = hostConfigPath ? expandHome(hostConfigPath) : path.join(os.homedir(), ".gemini", "config", "config.json");
  try {
    if (!cfgPath || !fs.existsSync(cfgPath)) return {};
    const parsed = parseJsonc(fs.readFileSync(cfgPath, "utf8"));
    return parsed.plugins || {};
  } catch {
    return {};
  }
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

export function buildChildEnv(extraEnv = {}, { inheritFullEnv = false, ...options } = {}) {
  const basePath = process.env.PATH || "";
  const existing = basePath.split(":").filter(Boolean);
  const mergedPath = [...new Set([...DEFAULT_PATH_SEGMENTS, ...existing])].join(":");

  const base = {};
  if (inheritFullEnv) {
    for (const [k, v] of Object.entries(process.env)) {
      if (v !== undefined && !DANGEROUS_ENV_RE.test(k)) base[k] = v;
    }
  } else {
    for (const [k, v] of Object.entries(process.env)) {
      if (v === undefined || DANGEROUS_ENV_RE.test(k)) continue;
      if (SAFE_BASE_ENV_EXACT.has(k) || SAFE_BASE_ENV_PREFIXES.some((p) => k.startsWith(p))) {
        base[k] = v;
      }
    }
  }

  const resolvedExtra = resolveEnvMap(extraEnv, process.env, options);
  for (const [k, v] of Object.entries(resolvedExtra)) {
    if (DANGEROUS_ENV_RE.test(k)) continue;
    base[k] = v;
  }
  base.PATH = mergedPath;
  return base;
}

export function resolveSourceRef(sourceRef) {
  if (!sourceRef || !sourceRef.path || !sourceRef.key) return null;
  const filePath = expandHome(sourceRef.path);
  if (!fs.existsSync(filePath)) return null;
  try {
    const parsed = parseJsonc(fs.readFileSync(filePath, "utf8"));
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
      // Defer secret/env interpolation on url until BackendPool.ensureConnected()
      url: url ? String(url) : undefined,
      headers: entry.headers || {},
      authProviderType: entry.authProviderType || null,
    };
  } catch {
    return null;
  }
}

export function ensureRegistrySeeded(registryPath, exampleRegistryPath) {
  const target = expandHome(registryPath);
  if (fs.existsSync(target) || !exampleRegistryPath || !fs.existsSync(exampleRegistryPath)) return false;
  fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
  const content = fs.readFileSync(exampleRegistryPath, "utf8");
  const tmp = `${target}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, content, { mode: 0o600, flag: "wx" });
  try {
    fs.renameSync(tmp, target);
  } catch {
    try {
      fs.unlinkSync(tmp);
    } catch {
      // ignore
    }
  }
  return true;
}

export class RegistryStore {
  constructor(registryPath) {
    this.registryPath = expandHome(registryPath);
    this._fingerprint = "";
    this._sourceRefPaths = new Set();
    this._raw = null;
    this._data = null;
  }

  _computeFingerprint(extraRefPaths = null) {
    const stat = fs.statSync(this.registryPath);
    const parts = [`reg:${stat.mtimeMs}:${stat.size}`];
    const refs = extraRefPaths || this._sourceRefPaths;
    for (const refPath of [...refs].sort()) {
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
      scrubSecrets: parsed.outputGuard?.scrubSecrets !== false,
      maxChars: parsed.outputGuard?.maxChars ?? 16000,
      maxLines: parsed.outputGuard?.maxLines ?? 300,
      previewHeadChars: parsed.outputGuard?.previewHeadChars ?? 4000,
      previewTailChars: parsed.outputGuard?.previewTailChars ?? 1500,
      spillDir: expandHome(parsed.outputGuard?.spillDir || "~/.mcproute/spill"),
      maxSpillFiles: parsed.outputGuard?.maxSpillFiles ?? 100,
      maxSpillAgeHours: parsed.outputGuard?.maxSpillAgeHours ?? 24,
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
    const servers = Object.create(null);
    for (const [id, rawCfg] of Object.entries(parsed.servers || {})) {
      if (!rawCfg || typeof rawCfg !== "object") continue;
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
      const url = rawCfg.url ? String(rawCfg.url) : refData?.url;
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
        inheritFullEnv: Boolean(rawCfg.inheritFullEnv),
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
      hostEnabled: typeof r.hostEnabled === "boolean" ? r.hostEnabled : r.label === "shared-agents",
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
        hostConfigPath:
          parsed.autoSync?.hostConfigPath === null
            ? null
            : expandHome(parsed.autoSync?.hostConfigPath || "~/.gemini/config/config.json"),
      },
      skillRoots,
      servers,
    };
  }

  load(force = false) {
    let fpBefore;
    try {
      fpBefore = this._computeFingerprint();
    } catch (err) {
      if (this._data) return { data: this._data, reloaded: false, loadError: err?.message };
      throw err;
    }
    if (!force && this._data && fpBefore === this._fingerprint) {
      return { data: this._data, reloaded: false };
    }
    try {
      const raw = fs.readFileSync(this.registryPath, "utf8");
      const parsed = JSON.parse(raw);
      // Pre-collect ref paths so fingerprint is captured consistently before normalize reads
      const nextRefs = new Set();
      for (const cfg of Object.values(parsed.servers || {})) {
        if (cfg?.sourceRef?.path) nextRefs.add(expandHome(cfg.sourceRef.path));
      }
      const nextFp = this._computeFingerprint(nextRefs);
      this._raw = parsed;
      this._data = this._normalize(parsed);
      this._fingerprint = nextFp;
      return { data: this._data, reloaded: true };
    } catch (err) {
      // Resilient fallback to last-known-good config if user is mid-edit saving invalid JSON
      if (this._data) {
        return { data: this._data, reloaded: false, loadError: err?.message };
      }
      throw err;
    }
  }

  getData() {
    return this.load(false).data;
  }

  getRaw() {
    this.load(false);
    return structuredClone(this._raw);
  }

  getServer(serverId) {
    if (typeof serverId !== "string" || !serverId) return null;
    const data = this.getData();
    if (!Object.prototype.hasOwnProperty.call(data.servers, serverId)) return null;
    return data.servers[serverId];
  }

  saveRaw(nextRaw) {
    fs.mkdirSync(path.dirname(this.registryPath), { recursive: true, mode: 0o700 });
    const tmp = `${this.registryPath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
    fs.writeFileSync(tmp, `${JSON.stringify(nextRaw, null, 2)}\n`, { mode: 0o600, flag: "wx" });
    fs.renameSync(tmp, this.registryPath);
    return this.load(true).data;
  }

  upsertServer(serverId, serverSpec, { clearOppositeTransport = false } = {}) {
    if (
      typeof serverId !== "string" ||
      !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(serverId) ||
      ["all", "__proto__", "constructor", "prototype"].includes(serverId.toLowerCase())
    ) {
      throw new Error(`Invalid or reserved server ID "${serverId}".`);
    }
    const raw = this.getRaw();
    raw.servers = raw.servers || {};
    const prev = Object.prototype.hasOwnProperty.call(raw.servers, serverId) ? raw.servers[serverId] : {};
    const merged = {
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
    if (clearOppositeTransport) {
      delete merged.sourceRef;
      if (merged.transport === "http" || merged.transport === "sse") {
        delete merged.command;
        delete merged.args;
        delete merged.cwd;
        delete merged.env;
      } else {
        delete merged.url;
        delete merged.headers;
      }
    }
    raw.servers[serverId] = merged;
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
