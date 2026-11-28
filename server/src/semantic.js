import fs from "node:fs";
import path from "node:path";

const DEFAULT_DIM = 256;

function fnv1a32(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

export function foldText(text) {
  if (!text) return "";
  return String(text)
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[đĐ]/g, "d")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
}

/**
 * Zero-dependency deterministic dense vector using signed feature hashing over
 * word unigrams, word bigrams, and character trigrams. Captures subword and
 * morphological similarity in < 0.2ms completely offline.
 */
export function computeLocalVector(text, dim = DEFAULT_DIM) {
  const vec = new Float32Array(dim);
  const folded = foldText(text);
  if (!folded) return vec;

  const words = folded.split(/\s+/).filter((w) => w.length >= 2);
  const addFeature = (feat, weight) => {
    const hash = fnv1a32(feat);
    const idx = hash % dim;
    const sign = (hash & 0x80000000) === 0 ? 1 : -1;
    vec[idx] += sign * weight;
  };

  for (let i = 0; i < words.length; i += 1) {
    const w = words[i];
    addFeature(`w:${w}`, 2.0);
    if (i + 1 < words.length) {
      addFeature(`b:${w}_${words[i + 1]}`, 1.2);
    }
    const padded = `<${w}>`;
    for (let j = 0; j + 3 <= padded.length; j += 1) {
      addFeature(`c:${padded.slice(j, j + 3)}`, 0.55);
    }
  }

  let normSq = 0;
  for (let i = 0; i < dim; i += 1) {
    normSq += vec[i] * vec[i];
  }
  const norm = Math.sqrt(normSq);
  if (norm > 0) {
    for (let i = 0; i < dim; i += 1) {
      vec[i] /= norm;
    }
  }
  return vec;
}

export function cosineSimilarity(a, b) {
  if (!a || !b || a.length !== b.length) return 0;
  let dot = 0;
  for (let i = 0; i < a.length; i += 1) {
    dot += a[i] * b[i];
  }
  return dot;
}

/**
 * Reciprocal Rank Fusion (RRF) combining multiple ranked ID lists.
 * @param {Array<Array<{ id: string, score: number }>>} rankedLists
 * @param {{ k?: number, weights?: number[] }} opts
 */
export function rrfFuse(rankedLists, { k = 60, weights = null } = {}) {
  const fused = new Map();
  rankedLists.forEach((list, listIdx) => {
    const weight = weights?.[listIdx] ?? 1;
    list.forEach((item, rank) => {
      const prev = fused.get(item.id) || 0;
      fused.set(item.id, prev + weight / (k + rank + 1));
    });
  });
  return fused;
}

export class SemanticIndex {
  constructor({ cachePath = null, provider = "local-ngram", ollamaUrl = "http://127.0.0.1:11434", ollamaModel = "nomic-embed-text" } = {}) {
    this.cachePath = cachePath;
    this.provider = provider;
    this.ollamaUrl = ollamaUrl;
    this.ollamaModel = ollamaModel;
    this._localVectors = new Map(); // key -> { hash, vec }
    this._ollamaVectors = new Map(); // key -> { hash, vec }
    this._loadOllamaCache();
  }

  _loadOllamaCache() {
    if (!this.cachePath || !fs.existsSync(this.cachePath)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.cachePath, "utf8"));
      if (parsed.model !== this.ollamaModel) return;
      for (const [key, entry] of Object.entries(parsed.vectors || {})) {
        if (entry?.hash && Array.isArray(entry.vec)) {
          this._ollamaVectors.set(key, { hash: entry.hash, vec: Float32Array.from(entry.vec) });
        }
      }
    } catch {
      // Ignore corrupt embedding cache
    }
  }

  _persistOllamaCache() {
    if (!this.cachePath) return;
    try {
      fs.mkdirSync(path.dirname(this.cachePath), { recursive: true });
      const vectors = {};
      for (const [k, v] of this._ollamaVectors.entries()) {
        vectors[k] = { hash: v.hash, vec: Array.from(v.vec) };
      }
      const tmp = `${this.cachePath}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify({ model: this.ollamaModel, vectors }), { mode: 0o600 });
      fs.renameSync(tmp, this.cachePath);
    } catch {
      // Best-effort persistence
    }
  }

  getLocalVector(key, text) {
    const hash = fnv1a32(text);
    const cached = this._localVectors.get(key);
    if (cached && cached.hash === hash) return cached.vec;
    const vec = computeLocalVector(text);
    this._localVectors.set(key, { hash, vec });
    return vec;
  }

  /**
   * Synchronous local semantic ranking (always 0ms offline).
   */
  rankLocal(query, items) {
    const qVec = computeLocalVector(query);
    const scored = [];
    for (const item of items) {
      const dVec = this.getLocalVector(item.id, item.text);
      const sim = cosineSimilarity(qVec, dVec);
      if (sim > 0.08) {
        scored.push({ id: item.id, score: sim });
      }
    }
    scored.sort((a, b) => b.score - a.score);
    return scored;
  }

  /**
   * Optional async Ollama embedding query with automatic graceful fallback to local-ngram.
   */
  async fetchOllamaEmbedding(text, timeoutMs = 1500) {
    if (this.provider !== "ollama") return null;
    try {
      const res = await fetch(`${this.ollamaUrl.replace(/\/+$/, "")}/api/embeddings`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model: this.ollamaModel, prompt: text }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) return null;
      const body = await res.json();
      if (!Array.isArray(body?.embedding) || body.embedding.length === 0) return null;
      const vec = Float32Array.from(body.embedding);
      let normSq = 0;
      for (let i = 0; i < vec.length; i += 1) normSq += vec[i] * vec[i];
      const norm = Math.sqrt(normSq) || 1;
      for (let i = 0; i < vec.length; i += 1) vec[i] /= norm;
      return vec;
    } catch {
      return null;
    }
  }

  async rankHybridAsync(query, items) {
    if (this.provider === "ollama") {
      const qVec = await this.fetchOllamaEmbedding(query);
      if (qVec) {
        let dirty = false;
        const scored = [];
        for (const item of items) {
          const hash = fnv1a32(item.text);
          let entry = this._ollamaVectors.get(item.id);
          if (!entry || entry.hash !== hash) {
            const vec = await this.fetchOllamaEmbedding(item.text);
            if (vec) {
              entry = { hash, vec };
              this._ollamaVectors.set(item.id, entry);
              dirty = true;
            }
          }
          if (entry && entry.vec.length === qVec.length) {
            const sim = cosineSimilarity(qVec, entry.vec);
            if (sim > 0.2) scored.push({ id: item.id, score: sim });
          }
        }
        if (dirty) this._persistOllamaCache();
        if (scored.length > 0) {
          scored.sort((a, b) => b.score - a.score);
          return scored;
        }
      }
    }
    return this.rankLocal(query, items);
  }
}
