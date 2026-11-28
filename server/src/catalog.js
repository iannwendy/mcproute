import fs from "node:fs";
import path from "node:path";

export function tokenize(text) {
  if (!text) return [];
  const normalized = String(text)
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[^a-zA-Z0-9\u00C0-\u024F\u1E00-\u1EFF]+/g, " ")
    .toLowerCase()
    .trim();
  if (!normalized) return [];
  return normalized.split(/\s+/).filter((t) => t.length >= 2);
}

export function summarizeText(text, maxLen = 160) {
  if (!text) return "";
  const singleLine = String(text).replace(/\s+/g, " ").trim();
  if (singleLine.length <= maxLen) return singleLine;
  const firstSentence = singleLine.match(/^.{20,160}?[.!?](?:\s|$)/);
  if (firstSentence) return firstSentence[0].trim();
  return `${singleLine.slice(0, maxLen - 1).trimEnd()}…`;
}

function normalizeToolEntry(raw) {
  if (!raw || typeof raw.name !== "string") return null;
  const inputSchema = raw.inputSchema || raw.parameters || { type: "object", properties: {} };
  return {
    name: raw.name,
    description: raw.description || "",
    inputSchema,
  };
}

export class ToolCatalog {
  constructor(cachePath) {
    this.cachePath = cachePath;
    this.servers = new Map(); // serverId -> { source, updatedAt, tools: Map<toolName, entry> }
  }

  loadFromDisk(registryData) {
    // 1. Restore persisted catalog-cache.json first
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
        // Ignore corrupt cache and rebuild from seed directories
      }
    }

    // 2. Seed any missing or empty registered servers from seedSchemaDir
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
    if (seededAny) {
      this.persist();
    }
  }

  reseedFromRegistry(registryData) {
    for (const [serverId, cfg] of Object.entries(registryData.servers || {})) {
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
      fs.mkdirSync(path.dirname(this.cachePath), { recursive: true });
      const payload = { version: 1, servers: {} };
      for (const [serverId, entry] of this.servers.entries()) {
        payload.servers[serverId] = {
          source: entry.source,
          updatedAt: entry.updatedAt,
          tools: [...entry.tools.values()],
        };
      }
      const tmp = `${this.cachePath}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(payload), { mode: 0o600 });
      fs.renameSync(tmp, this.cachePath);
    } catch {
      // Cache persistence is best-effort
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

  search(registryData, { query, server, includeDisabled = false, limit = 8 } = {}) {
    const qTokens = tokenize(query);
    const docs = [];

    for (const [serverId, cfg] of Object.entries(registryData.servers || {})) {
      if (server && serverId !== server) continue;
      if (!includeDisabled && !cfg.enabled) continue;
      const entry = this.servers.get(serverId);
      if (!entry) continue;

      const serverTokens = tokenize(`${serverId} ${cfg.description} ${(cfg.tags || []).join(" ")}`);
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
          serverId,
          cfg,
          tool,
          nameLower: tool.name.toLowerCase(),
          nameTokens,
          serverTokens,
          allTokens,
        });
      }
    }

    if (docs.length === 0) return [];
    if (qTokens.length === 0) {
      return docs.slice(0, limit).map((d) => ({
        server: d.serverId,
        tool: d.tool.name,
        score: 1,
        summary: summarizeText(d.tool.description),
      }));
    }

    // BM25 computation
    const N = docs.length;
    const avgdl = docs.reduce((acc, d) => acc + d.allTokens.length, 0) / Math.max(N, 1);
    const df = new Map();
    for (const qt of new Set(qTokens)) {
      let count = 0;
      for (const d of docs) {
        if (d.allTokens.some((tok) => tok === qt || tok.startsWith(qt))) {
          count += 1;
        }
      }
      df.set(qt, count);
    }

    const k1 = 1.5;
    const b = 0.75;
    const queryLower = String(query || "").toLowerCase().trim();
    const scored = [];

    for (const d of docs) {
      let score = 0;
      const dl = d.allTokens.length || 1;
      for (const qt of qTokens) {
        let tf = 0;
        for (const tok of d.allTokens) {
          if (tok === qt) tf += 1;
          else if (tok.startsWith(qt) && qt.length >= 3) tf += 0.6;
        }
        if (tf === 0) continue;
        const n = df.get(qt) || 0;
        const idf = Math.log(1 + (N - n + 0.5) / (n + 0.5));
        score += idf * ((tf * (k1 + 1)) / (tf + k1 * (1 - b + b * (dl / avgdl))));
      }

      if (d.nameLower === queryLower) {
        score += 20;
      } else if (d.nameLower.includes(queryLower) && queryLower.length >= 3) {
        score += 8;
      }

      // Bonus for matching multiple distinct query terms in the tool name itself
      const nameHits = qTokens.filter((qt) =>
        d.nameTokens.some((nt) => nt === qt || (qt.length >= 3 && nt.startsWith(qt)))
      ).length;
      score += nameHits * 2.5;

      if (score > 0) {
        scored.push({
          server: d.serverId,
          tool: d.tool.name,
          score: Number(score.toFixed(2)),
          summary: summarizeText(d.tool.description),
        });
      }
    }

    scored.sort((a, bItem) => bItem.score - a.score || a.tool.localeCompare(bItem.tool));
    return scored.slice(0, limit);
  }
}
