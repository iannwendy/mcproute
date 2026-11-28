import fs from "node:fs";
import path from "node:path";

const SENSITIVE_KEY_RE =
  /token|secret|password|passwd|auth|api[_-]?key|cookie|credential|private[_-]?key|bearer|session[_-]?id/i;

export function scrubSecretValues(input) {
  if (typeof input !== "string" || input.length < 8) return input;
  let out = input;
  // Full or truncated PEM private key blocks
  out = out.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
    "[REDACTED_PRIVATE_KEY]"
  );
  // GitHub, Stripe, OpenAI/Anthropic, Google, AWS, Slack, GitLab, npm, HuggingFace, GCP OAuth
  out = out.replace(/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "[REDACTED_TOKEN]");
  out = out.replace(/\b(?:sk|rk)[-_](?:proj-|ant-|live[-_]|test[-_])?[A-Za-z0-9_-]{16,}\b/g, "[REDACTED_KEY]");
  out = out.replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, "[REDACTED_API_KEY]");
  out = out.replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]");
  out = out.replace(/\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, "[REDACTED_SLACK_TOKEN]");
  out = out.replace(/\b(?:ya29\.[0-9A-Za-z._-]{20,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,})\b/g, "[REDACTED_TOKEN]");
  out = out.replace(/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED_JWT]");
  // Authorization / Cookie / Basic headers
  out = out.replace(/(Bearer\s+|Basic\s+|Token\s+)([A-Za-z0-9._~+/-]{10,}=*)/gi, "$1[REDACTED]");
  out = out.replace(/((?:Set-)?Cookie:\s*)([^\r\n;]{6,})/gi, "$1[REDACTED]");
  // URL embedded credentials (including empty username :pass@host)
  out = out.replace(/([a-z][a-z0-9+.-]*:\/\/[^:\s/@]*:)([^@\s/]+)(@)/gi, "$1[REDACTED]$3");
  // URL query-string secrets (?api_key=, &token=, &sig=, etc.)
  out = out.replace(
    /([?&](?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|token|secret|password|passwd|auth|key|sig|signature)=)([^&#\s]+)/gi,
    "$1[REDACTED]"
  );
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
  const entries = Object.entries(value);
  const capped = entries.slice(0, 50);
  for (const [k, v] of capped) {
    const safeKey = scrubSecretValues(String(k));
    if (SENSITIVE_KEY_RE.test(k)) {
      out[safeKey] = "[REDACTED]";
    } else {
      out[safeKey] = sanitizeValue(v, depth + 1);
    }
  }
  if (entries.length > 50) {
    out._truncatedKeys = entries.length - 50;
  }
  return out;
}

function createEmptyStats() {
  return {
    totalCalls: 0,
    totalErrors: 0,
    totalDenied: 0,
    totalValidationErrors: 0,
    totalApprovalDenied: 0,
    totalCacheHits: 0,
    totalSpills: 0,
    byTool: new Map(),
    byServer: new Map(),
  };
}

function applyEventToStats(stats, ev) {
  if (!ev || typeof ev !== "object") return;
  if (ev.event === "policy_denied") {
    stats.totalDenied += 1;
    return;
  }
  if (ev.event === "validation_failed") {
    stats.totalValidationErrors += 1;
    return;
  }
  if (ev.event === "approval_decided" && ev.approved === false) {
    stats.totalApprovalDenied += 1;
    return;
  }
  if (ev.event === "output_spilled") {
    stats.totalSpills += 1;
    return;
  }
  if (ev.event !== "tool_call" && ev.event !== "tool_call_error" && ev.event !== "tool_call_cached") {
    return;
  }
  const server = ev.server || "unknown";
  const tool = ev.tool || "unknown";
  const key = `${server}/${tool}`;
  const tsMs = Date.parse(ev.ts || "") || Date.now();
  const durationMs = Number(ev.durationMs) || 0;
  const isErr = ev.event === "tool_call_error" || Boolean(ev.isError);
  const isCached = ev.event === "tool_call_cached";

  stats.totalCalls += 1;
  if (isErr) stats.totalErrors += 1;
  if (isCached) stats.totalCacheHits += 1;

  if (!stats.byTool.has(key) && stats.byTool.size >= 2000) {
    const oldest = stats.byTool.keys().next().value;
    if (oldest !== undefined) stats.byTool.delete(oldest);
  }
  const tStat = stats.byTool.get(key) || {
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
  stats.byTool.set(key, tStat);

  const sStat = stats.byServer.get(server) || {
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
  if (durationMs > 0) {
    sStat.durations.push(durationMs);
    if (sStat.durations.length > 200) sStat.durations.shift();
  }
  sStat.lastUsedAt = Math.max(sStat.lastUsedAt, tsMs);
  stats.byServer.set(server, sStat);
}

export class AuditLogger {
  constructor(logPath, maxBytes = 5 * 1024 * 1024) {
    this.logPath = logPath;
    this.maxBytes = maxBytes;
    this._listeners = new Set();
    this._recentRing = [];
    this._maxRing = 250;
    this._stats = null; // Hydrated lazily once, then updated incrementally in O(1)
  }

  subscribe(listener) {
    this._listeners.add(listener);
    return () => this._listeners.delete(listener);
  }

  _ensureStatsHydrated() {
    if (this._stats) return this._stats;
    this._stats = createEmptyStats();
    if (this.logPath && fs.existsSync(this.logPath)) {
      const history = this.readEvents({ limit: 5000 });
      for (const ev of history) applyEventToStats(this._stats, ev);
    } else {
      for (const ev of this._recentRing) applyEventToStats(this._stats, ev);
    }
    return this._stats;
  }

  log(event, payload = {}) {
    // Spread sanitized payload FIRST so `ts` and `event` can NEVER be spoofed by payload fields
    const sanitized = sanitizeValue(payload);
    const record = {
      ...(sanitized && typeof sanitized === "object" && !Array.isArray(sanitized) ? sanitized : { data: sanitized }),
      ts: new Date().toISOString(),
      event: String(event),
    };

    this._recentRing.push(record);
    if (this._recentRing.length > this._maxRing) {
      this._recentRing.shift();
    }
    if (this._stats) {
      applyEventToStats(this._stats, record);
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
      fs.mkdirSync(path.dirname(this.logPath), { recursive: true, mode: 0o700 });
      const existed = fs.existsSync(this.logPath);
      if (existed) {
        const size = fs.statSync(this.logPath).size;
        if (size > this.maxBytes) {
          const rotated = `${this.logPath}.1`;
          fs.renameSync(this.logPath, rotated);
        }
      }
      fs.appendFileSync(this.logPath, `${JSON.stringify(record)}\n`, { mode: 0o600 });
      if (!existed) {
        try {
          fs.chmodSync(this.logPath, 0o600);
        } catch {
          // ignore on platforms without POSIX chmod
        }
      }
    } catch {
      // Never break tool execution due to audit I/O failure.
    }
    return record;
  }

  getRecentEvents(limit = 80) {
    const cap = Math.max(1, Math.min(this._maxRing, Number(limit) || 80));
    if (this._recentRing.length === 0 && this.logPath && fs.existsSync(this.logPath)) {
      const fromDisk = this.readEvents({ limit: cap });
      this._recentRing.push(...fromDisk.slice(-this._maxRing));
    }
    return this._recentRing.slice(-cap);
  }

  readEvents({ limit = 100, server = null, event = null, sinceMs = 0 } = {}) {
    const cap = Math.max(1, Math.min(10000, Number(limit) || 100));
    if (!this.logPath || !fs.existsSync(this.logPath)) {
      return this._recentRing
        .filter((r) => {
          if (server && r.server !== server) return false;
          if (event && r.event !== event) return false;
          if (sinceMs > 0) {
            const tsMs = Date.parse(r.ts || "");
            if (Number.isFinite(tsMs) && tsMs < sinceMs) return false;
          }
          return true;
        })
        .slice(-cap);
    }

    let lines = [];
    try {
      const raw = fs.readFileSync(this.logPath, "utf8");
      lines = raw.split(/\r?\n/).filter(Boolean);
    } catch {
      lines = [];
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

  getUsageStats() {
    const stats = this._ensureStatsHydrated();
    const toolList = [...stats.byTool.values()]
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
    for (const [id, s] of stats.byServer.entries()) {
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
      totalCalls: stats.totalCalls,
      totalErrors: stats.totalErrors,
      totalDenied: stats.totalDenied,
      totalValidationErrors: stats.totalValidationErrors,
      totalApprovalDenied: stats.totalApprovalDenied,
      totalCacheHits: stats.totalCacheHits,
      totalSpills: stats.totalSpills,
      byTool: stats.byTool,
      topTools: toolList.slice(0, 20),
      byServer: serverStats,
    };
  }
}
