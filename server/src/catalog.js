import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { SemanticIndex, rrfFuse } from "./semantic.js";

// Multi-word Vietnamese & English phrase mappings (matched before unigrams to avoid syllable collisions like "du lieu" vs "tai lieu")
const PHRASE_SYNONYMS = [
  ["chup anh", ["screenshot", "capture", "snapshot"]],
  ["anh chup", ["screenshot", "capture", "snapshot"]],
  ["hieu nang", ["performance", "trace", "profile", "lighthouse"]],
  ["go loi", ["debug", "console", "trace", "inspect"]],
  ["truy van", ["query", "sql", "select", "database"]],
  ["dich nguoc", ["decompile", "disassemble", "reverse", "binary", "ghidra", "asar"]],
  ["du lieu", ["data", "bigquery", "database", "sql", "table", "alloydb", "spanner", "firestore"]],
  ["tai lieu", ["docs", "document", "markdown", "wiki", "confluence", "readme"]],
  ["thiet ke", ["design", "figma", "component", "tokens"]],
  ["trinh duyet", ["browser", "chrome", "page", "dom", "playwright"]],
  ["ma nguon", ["code", "repo", "repository", "git", "github"]],
  ["cap nhat", ["update", "edit", "patch", "modify"]],
  ["tim kiem", ["search", "find", "lookup", "list"]],
];

const SINGLE_SYNONYM_GROUPS = [
  ["screenshot", "capture", "snapshot"],
  ["mang", "network", "request", "http", "headers"],
  ["cham", "lag", "performance", "trace", "lighthouse"],
  ["debug", "console", "devtools", "inspect"],
  ["sql", "query", "database", "table", "bang"],
  ["decompile", "disassemble", "reverse", "binary", "ghidra", "electron", "asar"],
  ["bigquery", "alloydb", "spanner", "cloudsql", "firestore", "bigtable", "gcs", "dataform", "dataflow", "composer"],
  ["figma", "design", "tokens"],
  ["browser", "chrome", "dom", "playwright"],
  ["xoa", "delete", "remove", "drop"],
  ["tao", "create", "insert"],
  ["sua", "update", "edit", "patch"],
  ["git", "github", "commit", "branch"],
];

export function foldAccents(text) {
  if (!text) return "";
  return String(text)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/đ/g, "d")
    .replace(/Đ/g, "D");
}

export function tokenize(text) {
  if (!text) return [];
  const normalized = foldAccents(String(text))
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/[^a-zA-Z0-9]+/g, " ")
    .toLowerCase()
    .trim();
  if (!normalized) return [];
  return normalized.split(/\s+/).filter((t) => t.length >= 2);
}

function buildSingleSynonymLookup(customSynonyms = {}) {
  const map = new Map();
  const addGroup = (words) => {
    const clean = [...new Set(words.flatMap((w) => tokenize(w)))];
    for (const w of clean) {
      const existing = map.get(w) || new Set();
      for (const peer of clean) {
        if (peer !== w) existing.add(peer);
      }
      map.set(w, existing);
    }
  };
  for (const group of SINGLE_SYNONYM_GROUPS) addGroup(group);
  for (const [k, vals] of Object.entries(customSynonyms || {})) {
    const arr = Array.isArray(vals) ? [k, ...vals] : [k, String(vals)];
    addGroup(arr);
  }
  return map;
}

export function boundedEditDistance(a, b, maxDist = 2) {
  if (a === b) return 0;
  const la = a.length;
  const lb = b.length;
  if (Math.abs(la - lb) > maxDist) return maxDist + 1;
  if (la === 0) return lb;
  if (lb === 0) return la;

  const dp = Array.from({ length: la + 1 }, () => new Uint8Array(lb + 1));
  for (let i = 0; i <= la; i += 1) dp[i][0] = i;
  for (let j = 0; j <= lb; j += 1) dp[0][j] = j;

  for (let i = 1; i <= la; i += 1) {
    let rowMin = maxDist + 1;
    for (let j = 1; j <= lb; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        val = Math.min(val, dp[i - 2][j - 2] + 1);
      }
      dp[i][j] = val;
      if (val < rowMin) rowMin = val;
    }
    if (rowMin > maxDist) return maxDist + 1;
  }
  return dp[la][lb];
}

export function expandQueryTokens(qTokens, customSynonyms = {}, rawQuery = "") {
  const synMap = buildSingleSynonymLookup(customSynonyms);
  const weighted = [];
  const seen = new Set();
  for (const qt of qTokens) {
    if (!seen.has(qt)) {
      weighted.push({ token: qt, weight: 1.0, isSynonym: false });
      seen.add(qt);
    }
  }

  // Match multi-word phrases first (higher precision for Vietnamese bigrams!)
  const foldedPhrase = foldAccents(String(rawQuery || qTokens.join(" "))).toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  for (const [phrase, targets] of PHRASE_SYNONYMS) {
    if (foldedPhrase.includes(phrase)) {
      for (const target of targets) {
        if (!seen.has(target)) {
          weighted.push({ token: target, weight: 0.65, isSynonym: true });
          seen.add(target);
        }
      }
    }
  }

  for (const qt of qTokens) {
    const peers = synMap.get(qt);
    if (!peers) continue;
    for (const peer of peers) {
      if (!seen.has(peer)) {
        weighted.push({ token: peer, weight: 0.42, isSynonym: true });
        seen.add(peer);
      }
    }
  }
  return weighted;
}

export function summarizeText(text, maxLen = 160) {
  if (!text) return "";
  const singleLine = String(text).replace(/\s+/g, " ").trim();
  if (singleLine.length <= maxLen) return singleLine;
  const firstSentence = singleLine.match(/^.{20,160}?[.!?](?:\s|$)/);
  if (firstSentence) return firstSentence[0].trim();
  return `${singleLine.slice(0, maxLen - 1).trimEnd()}…`;
}

export function minifySchema(schema, depth = 0) {
  if (!schema || typeof schema !== "object" || depth > 4) return schema;
  const out = {};
  if (schema.type) out.type = schema.type;
  if (schema.nullable === true) out.nullable = true;
  if (schema.description) out.description = summarizeText(schema.description, 100);
  if (Array.isArray(schema.enum)) out.enum = schema.enum.slice(0, 20);
  if (Array.isArray(schema.required) && schema.required.length > 0) out.required = schema.required;
  if (schema.default !== undefined) out.default = schema.default;
  if (schema.additionalProperties === false) out.additionalProperties = false;
  if (schema.items) out.items = minifySchema(schema.items, depth + 1);
  if (Array.isArray(schema.anyOf)) out.anyOf = schema.anyOf.slice(0, 6).map((s) => minifySchema(s, depth + 1));
  if (Array.isArray(schema.oneOf)) out.oneOf = schema.oneOf.slice(0, 6).map((s) => minifySchema(s, depth + 1));
  if (schema.properties && typeof schema.properties === "object") {
    out.properties = {};
    for (const [k, v] of Object.entries(schema.properties)) {
      out.properties[k] = minifySchema(v, depth + 1);
    }
  }
  return out;
}

function stableEqual(a, b) {
  if (a === b) return true;
  if (a && b && typeof a === "object" && typeof b === "object") {
    try {
      return JSON.stringify(a) === JSON.stringify(b);
    } catch {
      return false;
    }
  }
  return false;
}

function checkType(value, expectedType, nullable = false) {
  if (value === null && nullable) return true;
  if (Array.isArray(expectedType)) {
    return expectedType.some((t) => checkType(value, t, nullable));
  }
  if (expectedType === "null") return value === null;
  if (expectedType === "array") return Array.isArray(value);
  if (expectedType === "object") return value !== null && typeof value === "object" && !Array.isArray(value);
  if (expectedType === "integer") return typeof value === "number" && Number.isInteger(value);
  if (expectedType === "number") return typeof value === "number" && Number.isFinite(value);
  if (expectedType === "string") return typeof value === "string";
  if (expectedType === "boolean") return typeof value === "boolean";
  return true;
}

/**
 * 0ms client-side JSON Schema validator. Gracefully skips complex combinators
 * ($ref/anyOf/oneOf/allOf/not/if/then/else/dependentSchemas) so valid schemas are never falsely rejected.
 */
export function validateToolArgs(schema, args, fieldPath = "$", depth = 0) {
  const errors = [];
  if (!schema || typeof schema !== "object" || depth > 6) {
    return { valid: true, errors };
  }
  if (
    schema.$ref ||
    schema.anyOf ||
    schema.oneOf ||
    schema.allOf ||
    schema.not ||
    schema.if ||
    schema.then ||
    schema.else ||
    schema.dependentSchemas
  ) {
    return { valid: true, errors };
  }

  const val = args;
  const nullable = schema.nullable === true;
  if (schema.type && val !== undefined && !checkType(val, schema.type, nullable)) {
    const expected = Array.isArray(schema.type) ? schema.type.join("|") : schema.type;
    const actual = val === null ? "null" : Array.isArray(val) ? "array" : typeof val;
    errors.push(`${fieldPath}: expected ${expected}, got ${actual}`);
    return { valid: false, errors };
  }

  if (Array.isArray(schema.enum) && val !== undefined && !(val === null && nullable)) {
    if (!schema.enum.some((opt) => stableEqual(opt, val))) {
      errors.push(`${fieldPath}: must be one of [${schema.enum.slice(0, 10).map((x) => String(x)).join(", ")}]`);
    }
  }

  if (typeof val === "string") {
    if (typeof schema.minLength === "number" && val.length < schema.minLength) {
      errors.push(`${fieldPath}: length ${val.length} < minLength ${schema.minLength}`);
    }
    if (typeof schema.maxLength === "number" && val.length > schema.maxLength) {
      errors.push(`${fieldPath}: length ${val.length} > maxLength ${schema.maxLength}`);
    }
  }

  if (typeof val === "number") {
    if (typeof schema.minimum === "number" && val < schema.minimum) {
      errors.push(`${fieldPath}: ${val} < minimum ${schema.minimum}`);
    }
    if (typeof schema.maximum === "number" && val > schema.maximum) {
      errors.push(`${fieldPath}: ${val} > maximum ${schema.maximum}`);
    }
  }

  if (Array.isArray(val) && schema.items) {
    val.slice(0, 50).forEach((item, idx) => {
      const sub = validateToolArgs(schema.items, item, `${fieldPath}[${idx}]`, depth + 1);
      errors.push(...sub.errors);
    });
  }

  if (val !== null && typeof val === "object" && !Array.isArray(val)) {
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(val, reqKey) || val[reqKey] === undefined) {
          errors.push(`${fieldPath}.${reqKey}: required parameter missing`);
        }
      }
    }
    const props = schema.properties && typeof schema.properties === "object" ? schema.properties : null;
    const enforceAdditional = schema.additionalProperties === false && !schema.patternProperties;
    for (const [k, v] of Object.entries(val)) {
      if (props && Object.prototype.hasOwnProperty.call(props, k)) {
        if (v !== undefined) {
          const sub = validateToolArgs(props[k], v, `${fieldPath}.${k}`, depth + 1);
          errors.push(...sub.errors);
        }
      } else if (enforceAdditional) {
        errors.push(`${fieldPath}.${k}: unknown property (additionalProperties=false)`);
      }
    }
  }

  return { valid: errors.length === 0, errors };
}

function normalizeToolEntry(raw) {
  if (!raw || typeof raw.name !== "string") return null;
  const inputSchema = raw.inputSchema || raw.parameters || { type: "object", properties: {} };
  return {
    name: raw.name,
    description: raw.description || "",
    inputSchema,
    ...(raw.annotations && typeof raw.annotations === "object" ? { annotations: raw.annotations } : {}),
  };
}

export class ToolCatalog {
  constructor(cachePath) {
    this.cachePath = cachePath;
    this.servers = new Map();
    const embedCachePath = cachePath ? path.join(path.dirname(cachePath), "embeddings-cache.json") : null;
    this.semantic = new SemanticIndex({ cachePath: embedCachePath });
  }

  loadFromDisk(registryData) {
    if (this.cachePath && fs.existsSync(this.cachePath)) {
      try {
        const cached = JSON.parse(fs.readFileSync(this.cachePath, "utf8"));
        for (const [serverId, entry] of Object.entries(cached.servers || {})) {
          const map = new Map();
          for (const tool of entry.tools || []) {
            const norm = normalizeToolEntry(tool);
            if (norm) map.set(norm.name, norm);
          }
          this.servers.set(serverId, {
            source: entry.source || "cache",
            updatedAt: entry.updatedAt || null,
            tools: map,
          });
        }
      } catch {
        // Ignore corrupt cache
      }
    }

    let seededAny = false;
    for (const [serverId, cfg] of Object.entries(registryData.servers || {})) {
      const existing = this.servers.get(serverId);
      if (existing && existing.tools.size > 0) continue;
      if (cfg.seedSchemaDir && fs.existsSync(cfg.seedSchemaDir)) {
        const seeded = this._readSeedDirectory(cfg.seedSchemaDir);
        if (seeded.size > 0) {
          this.servers.set(serverId, {
            source: "seed",
            updatedAt: new Date().toISOString(),
            tools: seeded,
          });
          seededAny = true;
        }
      }
    }
    if (seededAny) this.persist();
  }

  reseedFromRegistry(registryData) {
    const activeIds = new Set(Object.keys(registryData.servers || {}));
    for (const serverId of [...this.servers.keys()]) {
      if (!activeIds.has(serverId)) {
        this.servers.delete(serverId);
      }
    }
    for (const [serverId, cfg] of Object.entries(registryData.servers || {})) {
      const existing = this.servers.get(serverId);
      // Do NOT clobber richer live schemas (which carry MCP annotations!) with static seed files
      if (existing && existing.source === "live" && existing.tools.size > 0) continue;
      if (cfg.seedSchemaDir && fs.existsSync(cfg.seedSchemaDir)) {
        const seeded = this._readSeedDirectory(cfg.seedSchemaDir);
        if (seeded.size > 0) {
          this.servers.set(serverId, {
            source: "seed",
            updatedAt: new Date().toISOString(),
            tools: seeded,
          });
        }
      }
    }
    this.persist();
  }

  removeServer(serverId) {
    const deleted = this.servers.delete(serverId);
    if (deleted) this.persist();
    return deleted;
  }

  _readSeedDirectory(dirPath) {
    const tools = new Map();
    const entries = fs.readdirSync(dirPath, { withFileTypes: true });
    for (const ent of entries) {
      if (!ent.isFile() || !ent.name.endsWith(".json")) continue;
      try {
        const parsed = JSON.parse(fs.readFileSync(path.join(dirPath, ent.name), "utf8"));
        const norm = normalizeToolEntry(parsed);
        if (norm) tools.set(norm.name, norm);
      } catch {
        // Skip unreadable schema files
      }
    }
    return tools;
  }

  updateServerTools(serverId, rawTools, source = "live") {
    const map = new Map();
    for (const raw of rawTools || []) {
      const norm = normalizeToolEntry(raw);
      if (norm) map.set(norm.name, norm);
    }
    this.servers.set(serverId, {
      source,
      updatedAt: new Date().toISOString(),
      tools: map,
    });
    this.persist();
  }

  persist() {
    if (!this.cachePath) return;
    try {
      fs.mkdirSync(path.dirname(this.cachePath), { recursive: true, mode: 0o700 });
      const payload = { version: 2, servers: {} };
      for (const [serverId, entry] of this.servers.entries()) {
        payload.servers[serverId] = {
          source: entry.source,
          updatedAt: entry.updatedAt,
          tools: [...entry.tools.values()],
        };
      }
      const tmp = `${this.cachePath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(payload), { mode: 0o600, flag: "wx" });
      fs.renameSync(tmp, this.cachePath);
    } catch {
      // Best-effort persistence
    }
  }

  getToolCount(serverId) {
    return this.servers.get(serverId)?.tools.size || 0;
  }

  getServerMeta(serverId) {
    const entry = this.servers.get(serverId);
    if (!entry) return { count: 0, source: "empty", updatedAt: null };
    return {
      count: entry.tools.size,
      source: entry.source,
      updatedAt: entry.updatedAt,
    };
  }

  getTool(serverId, toolName) {
    const entry = this.servers.get(serverId);
    if (!entry) return null;
    const tool = entry.tools.get(toolName);
    if (!tool) return null;
    return {
      server: serverId,
      ...tool,
      catalogSource: entry.source,
    };
  }

  estimateTokenSavings(registryData, exposedMetaToolTokens = 1450, pinnedTools = []) {
    let totalTools = 0;
    let totalChars = 0;
    const perServer = {};
    for (const [serverId, cfg] of Object.entries(registryData.servers || {})) {
      if (!cfg.enabled) continue;
      const entry = this.servers.get(serverId);
      if (!entry) continue;
      let sChars = 0;
      for (const tool of entry.tools.values()) {
        sChars += JSON.stringify(tool).length;
        totalTools += 1;
      }
      totalChars += sChars;
      perServer[serverId] = {
        tools: entry.tools.size,
        estimatedTokens: Math.ceil(sChars / 4),
      };
    }

    let pinnedTokens = 0;
    for (const pin of pinnedTools || []) {
      const t = this.getTool(pin.server, pin.tool);
      if (t) pinnedTokens += Math.ceil(JSON.stringify(t).length / 4);
    }

    const effectiveExposedTokens = exposedMetaToolTokens + pinnedTokens;
    const totalManagedTokens = Math.ceil(totalChars / 4);
    const savedTokensPerTurn = Math.max(0, totalManagedTokens - effectiveExposedTokens);
    const savedPercent =
      totalManagedTokens > 0 ? Number(((savedTokensPerTurn / totalManagedTokens) * 100).toFixed(1)) : 0;
    return {
      totalManagedTools: totalTools,
      totalManagedTokens,
      exposedMetaToolTokens: effectiveExposedTokens,
      savedTokensPerTurn,
      savedPercent,
      perServer,
    };
  }

  _collectDocs(registryData, { server, includeDisabled }) {
    const docs = [];
    for (const [serverId, cfg] of Object.entries(registryData.servers || {})) {
      if (server && serverId !== server) continue;
      if (!includeDisabled && !cfg.enabled) continue;
      const entry = this.servers.get(serverId);
      const serverTokens = tokenize(`${serverId} ${cfg.description} ${(cfg.tags || []).join(" ")}`);

      if (!entry || entry.tools.size === 0) {
        const allTokens = [...serverTokens, ...serverTokens, ...serverTokens];
        docs.push({
          id: `${serverId}::__unprobed__`,
          isUnprobedServer: true,
          serverId,
          cfg,
          tool: null,
          nameLower: foldAccents(serverId).toLowerCase(),
          nameTokens: tokenize(serverId),
          serverTokens,
          allTokens,
          uniqueTokens: [...new Set(allTokens)],
          semanticText: `${serverId} ${cfg.description} ${(cfg.tags || []).join(" ")}`,
        });
        continue;
      }

      for (const tool of entry.tools.values()) {
        const nameTokens = tokenize(tool.name);
        const paramKeys = Object.keys(tool.inputSchema?.properties || {});
        const paramTokens = tokenize(paramKeys.join(" "));
        const descTokens = tokenize(tool.description);
        const allTokens = [
          ...nameTokens,
          ...nameTokens,
          ...nameTokens,
          ...serverTokens,
          ...paramTokens,
          ...descTokens,
        ];
        docs.push({
          id: `${serverId}/${tool.name}`,
          isUnprobedServer: false,
          serverId,
          cfg,
          tool,
          nameLower: foldAccents(tool.name).toLowerCase(),
          nameTokens,
          serverTokens,
          allTokens,
          uniqueTokens: [...new Set(allTokens)],
          semanticText: `${serverId} ${tool.name} ${(cfg.tags || []).join(" ")} ${tool.description} ${paramKeys.join(" ")}`,
        });
      }
    }
    return docs;
  }

  _scoreBm25(docs, registryData, { query, usageStats }) {
    const qTokens = tokenize(query);
    const customSynonyms = registryData.search?.synonyms || {};
    const expandedQuery = expandQueryTokens(qTokens, customSynonyms, query);

    const N = docs.length;
    const avgdl = docs.reduce((acc, d) => acc + d.allTokens.length, 0) / Math.max(N, 1) || 1;
    const df = new Map();

    for (const qItem of expandedQuery) {
      const qt = qItem.token;
      const maxEdit = !qItem.isSynonym && qt.length >= 9 ? 2 : !qItem.isSynonym && qt.length >= 5 ? 1 : 0;
      let count = 0;
      for (const d of docs) {
        if (
          d.uniqueTokens.some(
            (tok) =>
              tok === qt ||
              (qt.length >= 3 && tok.startsWith(qt)) ||
              (maxEdit > 0 && Math.abs(tok.length - qt.length) <= maxEdit && boundedEditDistance(tok, qt, maxEdit) <= maxEdit)
          )
        ) {
          count += 1;
        }
      }
      df.set(qt, count);
    }

    const k1 = 1.5;
    const b = 0.75;
    const queryLower = foldAccents(String(query || "")).toLowerCase().trim();
    const bm25Scored = [];
    const byId = new Map();
    const now = Date.now();
    const telemetryEnabled = registryData.search?.telemetryBoost !== false;

    for (const d of docs) {
      byId.set(d.id, d);
      let score = 0;
      const dl = d.allTokens.length || 1;
      for (const qItem of expandedQuery) {
        const qt = qItem.token;
        const maxEdit = !qItem.isSynonym && qt.length >= 9 ? 2 : !qItem.isSynonym && qt.length >= 5 ? 1 : 0;
        let tf = 0;
        for (const tok of d.allTokens) {
          if (tok === qt) {
            tf += 1;
          } else if (qt.length >= 3 && tok.startsWith(qt)) {
            tf += 0.65;
          } else if (maxEdit > 0 && Math.abs(tok.length - qt.length) <= maxEdit) {
            const dist = boundedEditDistance(tok, qt, maxEdit);
            if (dist === 1) tf += 0.55;
            else if (dist === 2) tf += 0.35;
          }
        }
        if (tf === 0) continue;
        const n = df.get(qt) || 0;
        const idf = Math.log(1 + (N - n + 0.5) / (n + 0.5));
        score += qItem.weight * idf * ((tf * (k1 + 1)) / (tf + k1 * (1 - b + b * (dl / avgdl))));
      }

      if (d.nameLower === queryLower) {
        score += 20;
      } else if (d.nameLower.includes(queryLower) && queryLower.length >= 3) {
        score += 8;
      }

      for (const qt of qTokens) {
        if (d.nameTokens.some((nt) => nt === qt || (qt.length >= 3 && nt.startsWith(qt)))) {
          score += 2.5;
        } else if (qt.length >= 5 && d.nameTokens.some((nt) => boundedEditDistance(nt, qt, 1) <= 1)) {
          score += 0.6;
        }
      }

      if (score > 0 && telemetryEnabled && usageStats?.byTool && !d.isUnprobedServer) {
        const stat = usageStats.byTool.get(d.id);
        if (stat && stat.calls > 0) {
          const ageDays = Math.max(0, (now - (stat.lastUsedAt || now)) / (1000 * 60 * 60 * 24));
          const recency = 1 / (1 + ageDays / 14);
          score += Math.min(2.5, Math.log1p(stat.calls) * 0.45) * recency;
        }
      }

      if (score > 0) {
        bm25Scored.push({ id: d.id, doc: d, score });
      }
    }

    bm25Scored.sort((a, bItem) => bItem.score - a.score || a.id.localeCompare(bItem.id));
    return { bm25Scored, byId };
  }

  _mergeHybrid(bm25Scored, semanticRanked, byId, { limit, includeSchema, topSchemas }) {
    const bm25Top = bm25Scored.slice(0, Math.max(limit * 3, 20));
    const semTop = semanticRanked.slice(0, Math.max(limit * 3, 20));

    if (bm25Top.length === 0) {
      return semTop
        .filter((item) => item.score >= 0.22)
        .slice(0, limit)
        .map((item, idx) =>
          this._formatMatch(byId.get(item.id), Number((item.score * 5).toFixed(2)), includeSchema && idx < topSchemas)
        );
    }

    if (semTop.length === 0) {
      return bm25Top
        .slice(0, limit)
        .map((item, idx) =>
          this._formatMatch(item.doc, Number(item.score.toFixed(2)), includeSchema && idx < topSchemas)
        );
    }

    const bm25ScoreMap = new Map(bm25Top.map((x) => [x.id, x.score]));
    const semScoreMap = new Map(semTop.map((x) => [x.id, x.score]));
    const rrf = rrfFuse([bm25Top, semTop], { k: 60, weights: [1.35, 0.65] });
    const merged = [...rrf.entries()]
      .map(([id, rrfScore]) => {
        const bm25Val = bm25ScoreMap.get(id) || 0;
        const semVal = semScoreMap.get(id) || 0;
        if (bm25Val === 0 && semVal < 0.22) return null;
        const combined = bm25Val > 0 ? bm25Val + rrfScore * 20 : semVal * 4.5 + rrfScore * 15;
        return { id, doc: byId.get(id), score: combined };
      })
      .filter((x) => x && x.doc)
      .sort((a, bItem) => bItem.score - a.score || a.id.localeCompare(bItem.id));

    return merged
      .slice(0, limit)
      .map((item, idx) =>
        this._formatMatch(item.doc, Number(item.score.toFixed(2)), includeSchema && idx < topSchemas)
      );
  }

  search(
    registryData,
    {
      query = "",
      server,
      includeDisabled = false,
      limit = 8,
      includeSchema = false,
      topSchemas = 3,
      mode = "hybrid",
      usageStats = null,
    } = {}
  ) {
    const docs = this._collectDocs(registryData, { server, includeDisabled });
    if (docs.length === 0) return [];

    const trimmed = String(query || "").trim();
    if (trimmed === "") {
      return docs.slice(0, limit).map((d, idx) => this._formatMatch(d, 1, includeSchema && idx < topSchemas));
    }

    const qTokens = tokenize(trimmed);
    if (qTokens.length === 0) return [];

    const { bm25Scored, byId } = this._scoreBm25(docs, registryData, { query: trimmed, usageStats });
    const semanticEnabled = mode === "hybrid" && registryData.search?.semantic?.enabled !== false;
    if (semanticEnabled) {
      const semanticItems = docs.map((d) => ({ id: d.id, text: d.semanticText }));
      const semanticRanked = this.semantic.rankLocal(trimmed, semanticItems);
      return this._mergeHybrid(bm25Scored, semanticRanked, byId, { limit, includeSchema, topSchemas });
    }

    return bm25Scored
      .slice(0, limit)
      .map((item, idx) =>
        this._formatMatch(item.doc, Number(item.score.toFixed(2)), includeSchema && idx < topSchemas)
      );
  }

  async searchAsync(registryData, options = {}) {
    const semCfg = registryData.search?.semantic;
    if (semCfg) {
      this.semantic.configure(semCfg);
    }
    const {
      query = "",
      server,
      includeDisabled = false,
      limit = 8,
      includeSchema = false,
      topSchemas = 3,
      mode = "hybrid",
      usageStats = null,
    } = options;

    if (mode !== "hybrid" || semCfg?.enabled === false || semCfg?.provider !== "ollama") {
      return this.search(registryData, options);
    }

    const docs = this._collectDocs(registryData, { server, includeDisabled });
    if (docs.length === 0) return [];
    const trimmed = String(query || "").trim();
    if (trimmed === "") {
      return docs.slice(0, limit).map((d, idx) => this._formatMatch(d, 1, includeSchema && idx < topSchemas));
    }
    if (tokenize(trimmed).length === 0) return [];

    const { bm25Scored, byId } = this._scoreBm25(docs, registryData, { query: trimmed, usageStats });
    const semanticItems = docs.map((d) => ({ id: d.id, text: d.semanticText }));
    const semanticRanked = await this.semantic.rankHybridAsync(trimmed, semanticItems);
    return this._mergeHybrid(bm25Scored, semanticRanked, byId, { limit, includeSchema, topSchemas });
  }

  _formatMatch(doc, score, withSchema = false) {
    if (doc.isUnprobedServer) {
      return {
        server: doc.serverId,
        tool: null,
        matchType: "server_unprobed",
        score,
        summary: summarizeText(doc.cfg.description || `Server "${doc.serverId}"`),
        hint: `Server "${doc.serverId}" has 0 cached tools. Call router_manage_server({ action: "wake", server: "${doc.serverId}" }) or probe_missing to index its tools.`,
      };
    }
    const base = {
      server: doc.serverId,
      tool: doc.tool.name,
      score,
      summary: summarizeText(doc.tool.description),
    };
    if (doc.tool.annotations) {
      base.annotations = doc.tool.annotations;
    }
    if (withSchema) {
      base.inputSchema = minifySchema(doc.tool.inputSchema);
    }
    return base;
  }
}
