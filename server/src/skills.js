import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { summarizeText, tokenize } from "./catalog.js";

export function parseSkillFrontmatter(markdown) {
  const match = markdown.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!match) return { name: "", description: "" };
  const lines = match[1].split(/\r?\n/);

  const result = { name: "", description: "" };
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const kv = line.match(/^([A-Za-z0-9_-]+):\s*(.*)$/);
    if (!kv) continue;
    const key = kv[1];
    let val = kv[2].trim();

    if (val === ">" || val === ">-" || val === "|" || val === "|-") {
      const block = [];
      while (i + 1 < lines.length && (/^\s+/.test(lines[i + 1]) || lines[i + 1].trim() === "")) {
        i += 1;
        block.push(lines[i].trim());
      }
      val = block.filter(Boolean).join(" ");
    } else {
      val = val.replace(/^["']|["']$/g, "");
    }

    if (key === "name") result.name = val;
    if (key === "description") result.description = val;
  }
  return result;
}

function parseJsonc(raw) {
  const withoutBlock = raw.replace(/\/\*[\s\S]*?\*\//g, "");
  const withoutLine = withoutBlock.replace(/(^|[^:\\])\/\/.*$/gm, "$1");
  const withoutTrailingComma = withoutLine.replace(/,\s*([}\]])/g, "$1");
  return JSON.parse(withoutTrailingComma);
}

function readHostPluginStates() {
  // Strictly read-only inspection of Antigravity config.json to annotate whether a plugin is disabled
  const cfgPath = path.join(os.homedir(), ".gemini", "config", "config.json");
  try {
    if (!fs.existsSync(cfgPath)) return {};
    const parsed = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
    return parsed.plugins || {};
  } catch {
    return {};
  }
}

export class SkillIndexer {
  constructor(registryStore) {
    this.registryStore = registryStore;
    this._cache = null;
    this._fingerprint = "";
  }

  _computeRootsFingerprint(skillRoots) {
    const parts = [];
    const cfgPath = path.join(os.homedir(), ".gemini", "config", "config.json");
    try {
      if (fs.existsSync(cfgPath)) {
        parts.push(`cfg:${fs.statSync(cfgPath).mtimeMs}`);
      }
    } catch {
      // ignore
    }

    for (const root of skillRoots || []) {
      if (!fs.existsSync(root.path)) {
        parts.push(`${root.path}:missing`);
        continue;
      }
      try {
        parts.push(`${root.path}:${fs.statSync(root.path).mtimeMs}`);
        if (root.kind === "plugins") {
          for (const pEnt of fs.readdirSync(root.path, { withFileTypes: true })) {
            if (!pEnt.isDirectory()) continue;
            const sDir = path.join(root.path, pEnt.name, "skills");
            if (fs.existsSync(sDir)) {
              parts.push(`${sDir}:${fs.statSync(sDir).mtimeMs}`);
            }
          }
        }
      } catch {
        // ignore unreadable root
      }
    }
    return parts.join("|");
  }

  _scanSkillDir(baseDir, meta) {
    const found = [];
    if (!fs.existsSync(baseDir)) return found;
    let entries = [];
    try {
      entries = fs.readdirSync(baseDir, { withFileTypes: true });
    } catch {
      return found;
    }

    for (const ent of entries) {
      if (!ent.isDirectory() && !ent.isSymbolicLink()) continue;
      const skillMd = path.join(baseDir, ent.name, "SKILL.md");
      if (!fs.existsSync(skillMd)) continue;
      try {
        const content = fs.readFileSync(skillMd, "utf8");
        const fm = parseSkillFrontmatter(content);
        let realPath = skillMd;
        try {
          realPath = fs.realpathSync(skillMd);
        } catch {
          // keep logical path
        }
        found.push({
          name: fm.name || ent.name,
          description: fm.description || "",
          summary: summarizeText(fm.description || "", 180),
          path: skillMd,
          realPath,
          ...meta,
        });
      } catch {
        // Skip unreadable SKILL.md
      }
    }
    return found;
  }

  getSkills(force = false) {
    const data = this.registryStore.getData();
    const fp = this._computeRootsFingerprint(data.skillRoots);
    if (!force && this._cache && fp === this._fingerprint) {
      return this._cache;
    }

    const hostPluginStates = readHostPluginStates();
    const skills = [];
    const seenRealPaths = new Set();

    for (const root of data.skillRoots || []) {
      if (!fs.existsSync(root.path)) continue;

      if (root.kind === "plugins") {
        let pluginDirs = [];
        try {
          pluginDirs = fs.readdirSync(root.path, { withFileTypes: true });
        } catch {
          continue;
        }
        for (const pEnt of pluginDirs) {
          if (!pEnt.isDirectory()) continue;
          const pluginDirPath = path.join(root.path, pEnt.name);
          const skillsDir = path.join(pluginDirPath, "skills");
          if (!fs.existsSync(skillsDir)) continue;

          let pluginJson = {};
          const pJsonPath = path.join(pluginDirPath, "plugin.json");
          if (fs.existsSync(pJsonPath)) {
            try {
              pluginJson = parseJsonc(fs.readFileSync(pJsonPath, "utf8"));
            } catch {
              // ignore unparseable plugin.json
            }
          }

          const hostEntry = hostPluginStates[pEnt.name];
          let hostEnabled = pluginJson.disabled ? false : true;
          if (hostEntry && typeof hostEntry.enabled === "boolean") {
            hostEnabled = hostEntry.enabled;
          }

          const items = this._scanSkillDir(skillsDir, {
            source: "plugin",
            pluginDir: pEnt.name,
            pluginName: pluginJson.name || pEnt.name,
            hostEnabled,
          });
          for (const item of items) {
            if (seenRealPaths.has(item.realPath)) continue;
            seenRealPaths.add(item.realPath);
            skills.push(item);
          }
        }
      } else {
        const items = this._scanSkillDir(root.path, {
          source: root.label,
          pluginDir: null,
          pluginName: null,
          hostEnabled: root.label === "shared-agents",
        });
        for (const item of items) {
          if (seenRealPaths.has(item.realPath)) continue;
          seenRealPaths.add(item.realPath);
          skills.push(item);
        }
      }
    }

    this._cache = skills;
    this._fingerprint = fp;
    return skills;
  }

  search({ query = "", filter = "all", limit = 8, refresh = false } = {}) {
    let skills = this.getSkills(refresh);
    if (filter === "disabled-plugins") {
      skills = skills.filter((s) => s.source === "plugin" && !s.hostEnabled);
    } else if (filter === "library") {
      skills = skills.filter((s) => s.source !== "plugin");
    } else if (filter === "plugins") {
      skills = skills.filter((s) => s.source === "plugin");
    }

    const qTokens = tokenize(query);
    if (qTokens.length === 0) {
      return skills.slice(0, limit).map((s) => ({
        name: s.name,
        source: s.pluginDir ? `plugin:${s.pluginDir}` : s.source,
        hostEnabled: s.hostEnabled,
        path: s.path,
        summary: s.summary,
      }));
    }

    const docs = skills.map((s) => {
      const nameTokens = tokenize(s.name);
      const pluginTokens = tokenize(s.pluginDir || "");
      const descTokens = tokenize(s.description);
      return {
        skill: s,
        nameLower: s.name.toLowerCase(),
        nameTokens,
        allTokens: [...nameTokens, ...nameTokens, ...nameTokens, ...pluginTokens, ...descTokens],
      };
    });

    const N = docs.length;
    if (N === 0) return [];
    const avgdl = docs.reduce((acc, d) => acc + d.allTokens.length, 0) / N;
    const df = new Map();
    for (const qt of new Set(qTokens)) {
      let count = 0;
      for (const d of docs) {
        if (d.allTokens.some((tok) => tok === qt || tok.startsWith(qt))) count += 1;
      }
      df.set(qt, count);
    }

    const k1 = 1.5;
    const b = 0.75;
    const queryLower = query.toLowerCase().trim();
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
      if (d.nameLower === queryLower) score += 20;
      else if (d.nameLower.includes(queryLower) && queryLower.length >= 3) score += 8;

      if (score > 0) {
        scored.push({
          name: d.skill.name,
          source: d.skill.pluginDir ? `plugin:${d.skill.pluginDir}` : d.skill.source,
          hostEnabled: d.skill.hostEnabled,
          score: Number(score.toFixed(2)),
          path: d.skill.path,
          summary: d.skill.summary,
        });
      }
    }

    scored.sort((a, bItem) => bItem.score - a.score || a.name.localeCompare(bItem.name));
    return scored.slice(0, limit);
  }
}
