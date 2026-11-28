import fs from "node:fs";
import path from "node:path";
import {
  boundedEditDistance,
  expandQueryTokens,
  foldAccents,
  summarizeText,
  tokenize,
} from "./catalog.js";
import { expandHome, parseJsonc, readHostPluginStates } from "./config.js";

const MAX_SKILL_BYTES = 1024 * 1024; // 1MB safety cap

export function parseSkillFrontmatter(markdown) {
  const clean = String(markdown || "").replace(/^\uFEFF/, "");
  const match = clean.match(/^---\r?\n([\s\S]*?)\r?\n---/);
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

export function extractMarkdownToc(markdown) {
  const clean = String(markdown || "").replace(/^\uFEFF/, "");
  const lines = clean.split(/\r?\n/);
  const headings = [];
  let inFence = false;
  let fenceChar = "";
  let inFrontmatter = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (i === 0 && line.trim() === "---") {
      inFrontmatter = true;
      continue;
    }
    if (inFrontmatter) {
      if (line.trim() === "---") inFrontmatter = false;
      continue;
    }
    const fenceMatch = line.match(/^\s*(`{3,}|~{3,})/);
    if (fenceMatch) {
      const ch = fenceMatch[1][0];
      if (!inFence) {
        inFence = true;
        fenceChar = ch;
      } else if (ch === fenceChar) {
        inFence = false;
        fenceChar = "";
      }
      continue;
    }
    if (inFence) continue;
    const m = line.match(/^(#{1,6})\s+(.+?)\s*#*$/);
    if (m) {
      headings.push({
        level: m[1].length,
        title: m[2].trim(),
        startLine: i + 1,
        endLine: lines.length,
      });
    }
  }

  for (let i = 0; i < headings.length; i += 1) {
    const curr = headings[i];
    for (let j = i + 1; j < headings.length; j += 1) {
      if (headings[j].level <= curr.level) {
        curr.endLine = headings[j].startLine - 1;
        break;
      }
    }
  }
  return { headings, totalLines: lines.length, lines };
}

function isSafeSkillFile(skillMdPath) {
  try {
    const realPath = fs.realpathSync(skillMdPath);
    if (path.basename(realPath).toLowerCase() !== "skill.md") return null;
    const stat = fs.statSync(realPath);
    if (!stat.isFile() || stat.size > MAX_SKILL_BYTES) return null;
    return realPath;
  } catch {
    return null;
  }
}

export class SkillIndexer {
  constructor(registryStore) {
    this.registryStore = registryStore;
    this._cache = null;
    this._fingerprint = "";
  }

  _fingerprintSkillDir(baseDir, parts) {
    if (!fs.existsSync(baseDir)) return;
    try {
      const dirStat = fs.statSync(baseDir);
      parts.push(`d:${baseDir}:${dirStat.mtimeMs}`);
      for (const ent of fs.readdirSync(baseDir, { withFileTypes: true })) {
        if (!ent.isDirectory() && !ent.isSymbolicLink()) continue;
        const skillMd = path.join(baseDir, ent.name, "SKILL.md");
        if (fs.existsSync(skillMd)) {
          const fStat = fs.statSync(skillMd);
          parts.push(`f:${skillMd}:${fStat.mtimeMs}:${fStat.size}`);
        }
      }
    } catch {
      // ignore unreadable dir
    }
  }

  _computeRootsFingerprint(data) {
    const parts = [];
    const cfgPath = data.autoSync?.hostConfigPath;
    if (cfgPath) {
      try {
        if (fs.existsSync(cfgPath)) {
          const s = fs.statSync(cfgPath);
          parts.push(`cfg:${s.mtimeMs}:${s.size}`);
        }
      } catch {
        // ignore
      }
    }

    for (const root of data.skillRoots || []) {
      if (!fs.existsSync(root.path)) {
        parts.push(`${root.path}:missing`);
        continue;
      }
      try {
        parts.push(`${root.path}:${fs.statSync(root.path).mtimeMs}`);
        if (root.kind === "plugins") {
          for (const pEnt of fs.readdirSync(root.path, { withFileTypes: true })) {
            if (!pEnt.isDirectory() && !pEnt.isSymbolicLink()) continue;
            const pJson = path.join(root.path, pEnt.name, "plugin.json");
            if (fs.existsSync(pJson)) {
              const ps = fs.statSync(pJson);
              parts.push(`pj:${pJson}:${ps.mtimeMs}:${ps.size}`);
            }
            const sDir = path.join(root.path, pEnt.name, "skills");
            this._fingerprintSkillDir(sDir, parts);
          }
        } else {
          this._fingerprintSkillDir(root.path, parts);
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
      const realPath = isSafeSkillFile(skillMd);
      if (!realPath) continue;
      try {
        const content = fs.readFileSync(realPath, "utf8");
        const fm = parseSkillFrontmatter(content);
        const { headings, totalLines } = extractMarkdownToc(content);
        found.push({
          name: fm.name || ent.name,
          description: fm.description || "",
          summary: summarizeText(fm.description || "", 180),
          headings: headings.map((h) => h.title),
          toc: headings,
          totalLines,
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
    const fp = this._computeRootsFingerprint(data);
    if (!force && this._cache && fp === this._fingerprint) {
      return this._cache;
    }

    const hostPluginStates = readHostPluginStates(data.autoSync?.hostConfigPath);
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
          if (!pEnt.isDirectory() && !pEnt.isSymbolicLink()) continue;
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
          hostEnabled: Boolean(root.hostEnabled),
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

  readSkill(nameOrPath, { section = null, tocOnly = false, maxChars = 16000, refresh = false } = {}) {
    const skills = this.getSkills(refresh);
    const rawNeedle = String(nameOrPath || "").trim();
    const expandedNeedle = expandHome(rawNeedle).toLowerCase();
    const needle = rawNeedle.toLowerCase();
    const skill = skills.find(
      (s) =>
        s.name.toLowerCase() === needle ||
        s.path.toLowerCase() === needle ||
        s.path.toLowerCase() === expandedNeedle ||
        s.realPath.toLowerCase() === expandedNeedle
    );
    if (!skill) {
      return {
        error: `Skill "${nameOrPath}" not found in indexed skill roots.`,
        hint: "Call router_search_skills({ query: \"...\" }) to list available indexed skills.",
      };
    }

    const safeRealPath = isSafeSkillFile(skill.path);
    if (!safeRealPath) {
      return { error: `Skill "${skill.name}" file is unavailable or exceeds safety bounds.` };
    }

    let content;
    try {
      content = fs.readFileSync(safeRealPath, "utf8");
    } catch (err) {
      return { error: `Failed to read skill "${skill.name}": ${err?.message || String(err)}` };
    }

    const { headings, totalLines, lines } = extractMarkdownToc(content);

    if (tocOnly) {
      return {
        name: skill.name,
        source: skill.pluginDir ? `plugin:${skill.pluginDir}` : skill.source,
        path: skill.path,
        totalLines,
        toc: headings,
      };
    }

    if (section !== null && section !== undefined) {
      const targetFolded = foldAccents(String(section)).toLowerCase().trim();
      if (!targetFolded) {
        return {
          name: skill.name,
          path: skill.path,
          error: "section parameter cannot be blank.",
          availableSections: headings.map((h) => h.title),
        };
      }
      const matched =
        headings.find((h) => foldAccents(h.title).toLowerCase() === targetFolded) ||
        headings.find((h) => foldAccents(h.title).toLowerCase().includes(targetFolded));
      if (!matched) {
        return {
          name: skill.name,
          path: skill.path,
          error: `Section "${section}" not found in skill "${skill.name}".`,
          availableSections: headings.map((h) => h.title),
        };
      }
      const slice = lines.slice(matched.startLine - 1, matched.endLine).join("\n");
      const text = slice.length > maxChars ? `${slice.slice(0, maxChars)}\n...[truncated]` : slice;
      return {
        name: skill.name,
        path: skill.path,
        section: matched.title,
        lines: `${matched.startLine}-${matched.endLine}`,
        content: text,
      };
    }

    const text = content.length > maxChars ? `${content.slice(0, maxChars)}\n...[truncated; use section parameter]` : content;
    return {
      name: skill.name,
      source: skill.pluginDir ? `plugin:${skill.pluginDir}` : skill.source,
      path: skill.path,
      totalLines,
      toc: headings,
      content: text,
    };
  }

  search({ query = "", filter = "all", limit = 8, refresh = false, includeToc = false } = {}) {
    let skills = this.getSkills(refresh);
    if (filter === "disabled-plugins") {
      skills = skills.filter((s) => s.source === "plugin" && !s.hostEnabled);
    } else if (filter === "library") {
      skills = skills.filter((s) => s.source !== "plugin");
    } else if (filter === "plugins") {
      skills = skills.filter((s) => s.source === "plugin");
    }

    const formatSkill = (s, score) => ({
      name: s.name,
      source: s.pluginDir ? `plugin:${s.pluginDir}` : s.source,
      hostEnabled: s.hostEnabled,
      ...(score !== undefined ? { score } : {}),
      path: s.path,
      summary: s.summary,
      ...(includeToc ? { headings: s.headings.slice(0, 12), totalLines: s.totalLines } : {}),
    });

    const trimmed = String(query || "").trim();
    if (trimmed === "") {
      return skills.slice(0, limit).map((s) => formatSkill(s));
    }

    const qTokens = tokenize(trimmed);
    if (qTokens.length === 0) return [];

    const data = this.registryStore.getData();
    const expandedQuery = expandQueryTokens(qTokens, data.search?.synonyms || {}, trimmed);

    const docs = skills.map((s) => {
      const nameTokens = tokenize(s.name);
      const pluginTokens = tokenize(s.pluginDir || "");
      const headingTokens = tokenize((s.headings || []).join(" "));
      const descTokens = tokenize(s.description);
      const allTokens = [
        ...nameTokens,
        ...nameTokens,
        ...nameTokens,
        ...pluginTokens,
        ...headingTokens,
        ...descTokens,
      ];
      return {
        skill: s,
        nameLower: foldAccents(s.name).toLowerCase(),
        allTokens,
        uniqueTokens: [...new Set(allTokens)],
      };
    });

    const N = docs.length;
    if (N === 0) return [];
    const avgdl = docs.reduce((acc, d) => acc + d.allTokens.length, 0) / N || 1;
    const df = new Map();
    for (const qItem of expandedQuery) {
      const qt = qItem.token;
      const maxEdit = !qItem.isSynonym && qt.length >= 5 ? 1 : 0;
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
    const queryLower = foldAccents(trimmed).toLowerCase();
    const scored = [];

    for (const d of docs) {
      let score = 0;
      const dl = d.allTokens.length || 1;
      for (const qItem of expandedQuery) {
        const qt = qItem.token;
        const maxEdit = !qItem.isSynonym && qt.length >= 5 ? 1 : 0;
        let tf = 0;
        for (const tok of d.allTokens) {
          if (tok === qt) tf += 1;
          else if (qt.length >= 3 && tok.startsWith(qt)) tf += 0.65;
          else if (maxEdit > 0 && Math.abs(tok.length - qt.length) <= maxEdit && boundedEditDistance(tok, qt, 1) <= 1) {
            tf += 0.55;
          }
        }
        if (tf === 0) continue;
        const n = df.get(qt) || 0;
        const idf = Math.log(1 + (N - n + 0.5) / (n + 0.5));
        score += qItem.weight * idf * ((tf * (k1 + 1)) / (tf + k1 * (1 - b + b * (dl / avgdl))));
      }
      if (d.nameLower === queryLower) score += 20;
      else if (d.nameLower.includes(queryLower) && queryLower.length >= 3) score += 8;

      if (score > 0) {
        scored.push(formatSkill(d.skill, Number(score.toFixed(2))));
      }
    }

    scored.sort((a, bItem) => bItem.score - a.score || a.name.localeCompare(bItem.name));
    return scored.slice(0, limit);
  }
}
