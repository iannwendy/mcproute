import fs from "node:fs";
import path from "node:path";

const SENSITIVE_KEY_RE =
  /token|secret|password|passwd|auth|api[_-]?key|cookie|credential|private[_-]?key|bearer/i;

export function sanitizeValue(value, depth = 0) {
  if (value === null || value === undefined) return value;
  if (depth > 5) return "[TruncatedDepth]";
  if (typeof value === "string") {
    return value.length > 400 ? `${value.slice(0, 400)}…[+${value.length - 400} chars]` : value;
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
  }

  log(event, payload = {}) {
    if (!this.logPath) return;
    try {
      fs.mkdirSync(path.dirname(this.logPath), { recursive: true });
      if (fs.existsSync(this.logPath)) {
        const size = fs.statSync(this.logPath).size;
        if (size > this.maxBytes) {
          const rotated = `${this.logPath}.1`;
          fs.renameSync(this.logPath, rotated);
        }
      }
      const line = JSON.stringify({
        ts: new Date().toISOString(),
        event,
        ...sanitizeValue(payload),
      });
      fs.appendFileSync(this.logPath, `${line}\n`, { mode: 0o600 });
    } catch {
      // Never break tool execution due to audit I/O failure.
    }
  }
}
