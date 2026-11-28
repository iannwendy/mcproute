import fs from "node:fs";
import path from "node:path";

const SENSITIVE_KEY_RE =
  /token|secret|password|passwd|auth|api[_-]?key|cookie|credential|private[_-]?key|bearer|session[_-]?id/i;

const SECRET_VALUE_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
  /\b(sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,})\b/g,
  /\b(AIza[0-9A-Za-z_-]{20,})\b/g,
  /\b(AKIA[0-9A-Z]{16})\b/g,
  /\b(xox[baprs]-[0-9A-Za-z-]{10,})\b/g,
  /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
  /(Bearer\s+)([A-Za-z0-9._~+/-]{12,}=*)/gi,
  /(Basic\s+)([A-Za-z0-9+/]{12,}=*)/gi,
  /([a-z][a-z0-9+.-]*:\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi,
];

export function scrubSecretValues(input) {
  if (typeof input !== "string" || input.length < 8) return input;
  let out = input;
  out = out.replace(SECRET_VALUE_PATTERNS[0], "[REDACTED_PRIVATE_KEY]");
  out = out.replace(SECRET_VALUE_PATTERNS[1], "[REDACTED_TOKEN]");
  out = out.replace(SECRET_VALUE_PATTERNS[2], "[REDACTED_KEY]");
  out = out.replace(SECRET_VALUE_PATTERNS[3], "[REDACTED_API_KEY]");
  out = out.replace(SECRET_VALUE_PATTERNS[4], "[REDACTED_AWS_KEY]");
  out = out.replace(SECRET_VALUE_PATTERNS[5], "[REDACTED_SLACK_TOKEN]");
  out = out.replace(SECRET_VALUE_PATTERNS[6], "[REDACTED_JWT]");
  out = out.replace(SECRET_VALUE_PATTERNS[7], "$1[REDACTED]");
  out = out.replace(SECRET_VALUE_PATTERNS[8], "$1[REDACTED]");
  out = out.replace(SECRET_VALUE_PATTERNS[9], "$1[REDACTED]$3");
  return out;
}

export function sanitizeValue(value, depth = 0) {
  if (value === null || value === undefined) return value;
  if (depth > 5) return "[TruncatedDepth]";
  if (typeof value === "string") {
    const scrubbed = scrubSecretValues(value);
    return scrubbed.length > 400
      ? `${scrubbed.slice(0, 400)}…[+${scrubbed.length - 400} chars]`
      : scrubbed;
  }
  if (typeof value !== "object") return value;
  if (Array.isArray(value)) {
    const sliced = value.slice(0, 20).map((item) => sanitizeValue(item, depth + 1));
    if (value.length > 20) sliced.push(`[+${value.length - 20} items]`);
    return sliced;
  }
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (SENSITIVE_KEY_RE.test(k)) {
      out[k] = "[REDACTED]";
    } else {
      out[k] = sanitizeValue(v, depth + 1);
    }
  }
  return out;
}

export class AuditLogger {
  constructor(logPath, maxBytes = 5 * 1024 * 1024) {
    this.logPath = logPath;
    this.maxBytes = maxBytes;
    this._listeners = new Set();
    this._recentRing = [];
    this._maxRing = 200;
  }

  subscribe(listener) {
    this._listeners.add(listener);
    return () => this._listeners.delete(listener);
  }

  log(event, payload = {}) {
    const record = {
      ts: new Date().toISOString(),
      event,
      ...sanitizeValue(payload),
    };

    this._recentRing.push(record);
    if (this._recentRing.length > this._maxRing) {
      this._recentRing.shift();
    }

    for (const listener of this._listeners) {
      try {
        listener(record);
      } catch {
        // Isolate subscriber errors
      }
    }

    if (!this.logPath) return record;
    try {
      fs.mkdirSync(path.dirname(this.logPath), { recursive: true });
      if (fs.existsSync(this.logPath)) {
        const size = fs.statSync(this.logPath).size;
        if (size > this.maxBytes) {
          const rotated = `${this.logPath}.1`;
          fs.renameSync(this.logPath, rotated);
        }
      }
      fs.appendFileSync(this.logPath, `${JSON.stringify(record)}\n`, { mode: 0o600 });
    } catch {
      // Never break tool execution due to audit I/O failure.
    }
    return record;
  }

  readEvents({ limit = 100, server = null, event = null, sinceMs = 0 } = {}) {
    const cap = Math.max(1, Math.min(2000, Number(limit) || 100));
    let lines = [];
    if (this.logPath && fs.existsSync(this.logPath)) {
      try {
        const raw = fs.readFileSync(this.logPath, "utf8");
        lines = raw.split(/\r?\n/).filter(Boolean);
      } catch {
        lines = [];
      }
    } else {
      return this._recentRing
        .filter((r) => (!server || r.server === server) && (!event || r.event === event))
        .slice(-cap);
    }

    const matched = [];
    for (let i = lines.length - 1; i >= 0 && matched.length < cap; i -= 1) {
      try {
        const parsed = JSON.parse(lines[i]);
        if (server && parsed.server !== server) continue;
        if (event && parsed.event !== event) continue;
        if (sinceMs > 0) {
          const tsMs = Date.parse(parsed.ts || "");
          if (Number.isFinite(tsMs) && tsMs < sinceMs) continue;
        }
        matched.push(parsed);
      } catch {
        // Skip corrupt lines
      }
    }
    return matched.reverse();
  }

  getUsageStats({ maxEvents = 5000 } = {}) {
    const events = this.readEvents({ limit: maxEvents });
    const byTool = new Map();
    const byServer = new Map();
    let totalCalls = 0;
    let totalErrors = 0;
    let totalDenied = 0;
    let totalCacheHits = 0;
    let totalSpills = 0;

    for (const ev of events) {
      if (ev.event === "policy_denied") {
        totalDenied += 1;
        continue;
      }
      if (ev.event === "output_spilled") {
        totalSpills += 1;
        continue;
      }
      if (ev.event !== "tool_call" && ev.event !== "tool_call_error" && ev.event !== "tool_call_cached") {
        continue;
      }
      const server = ev.server || "unknown";
      const tool = ev.tool || "unknown";
      const key = `${server}/${tool}`;
      const tsMs = Date.parse(ev.ts || "") || Date.now();
      const durationMs = Number(ev.durationMs) || 0;
      const isErr = ev.event === "tool_call_error" || Boolean(ev.isError);
      const isCached = ev.event === "tool_call_cached";

      totalCalls += 1;
      if (isErr) totalErrors += 1;
      if (isCached) totalCacheHits += 1;

      const tStat = byTool.get(key) || {
        server,
        tool,
        calls: 0,
        errors: 0,
        cacheHits: 0,
        totalDurationMs: 0,
        lastUsedAt: 0,
      };
      tStat.calls += 1;
      if (isErr) tStat.errors += 1;
      if (isCached) tStat.cacheHits += 1;
      tStat.totalDurationMs += durationMs;
      tStat.lastUsedAt = Math.max(tStat.lastUsedAt, tsMs);
      byTool.set(key, tStat);

      const sStat = byServer.get(server) || {
        server,
        calls: 0,
        errors: 0,
        cacheHits: 0,
        durations: [],
        lastUsedAt: 0,
      };
      sStat.calls += 1;
      if (isErr) sStat.errors += 1;
      if (isCached) sStat.cacheHits += 1;
      if (durationMs > 0) sStat.durations.push(durationMs);
      sStat.lastUsedAt = Math.max(sStat.lastUsedAt, tsMs);
      byServer.set(server, sStat);
    }

    const toolList = [...byTool.values()]
      .map((t) => ({
        server: t.server,
        tool: t.tool,
        calls: t.calls,
        errors: t.errors,
        cacheHits: t.cacheHits,
        avgDurationMs: t.calls > 0 ? Math.round(t.totalDurationMs / t.calls) : 0,
        lastUsedAt: t.lastUsedAt,
      }))
      .sort((a, b) => b.calls - a.calls);

    const serverStats = {};
    for (const [id, s] of byServer.entries()) {
      const sorted = [...s.durations].sort((a, b) => a - b);
      const p50 = sorted.length ? sorted[Math.floor(sorted.length * 0.5)] : 0;
      const p95 = sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))] : 0;
      serverStats[id] = {
        calls: s.calls,
        errors: s.errors,
        cacheHits: s.cacheHits,
        p50Ms: Math.round(p50),
        p95Ms: Math.round(p95),
        lastUsedAt: s.lastUsedAt,
      };
    }

    return {
      totalCalls,
      totalErrors,
      totalDenied,
      totalCacheHits,
      totalSpills,
      byTool,
      topTools: toolList.slice(0, 20),
      byServer: serverStats,
    };
  }
}
