import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { sanitizeValue } from "./audit.js";

const MUTATING_TOOL_RE =
  /(^|[_-])(create|update|delete|remove|drop|write|edit|patch|put|post|send|merge|push|deploy|exec|run|kill|reset|destroy|modify|set|add|insert|append|transition|click|type|fill|submit|drag|upload|press|act|fork|install|uninstall)(_|[-]|$)/i;

const SQL_ARG_KEY_RE = /(^|[_-])(sql|query|statement|stmt|mutation|ddl|dml|command|script)($|[_-])/i;

const SQL_MUTATING_RE =
  /\b(DROP|DELETE|TRUNCATE|ALTER|INSERT|UPDATE|REPLACE|MERGE|CREATE|GRANT|REVOKE|ATTACH|DETACH|VACUUM|REINDEX|COPY\s+.*FROM|EXEC(?:UTE)?|CALL)\b/i;

export function globToRegExp(pattern) {
  const escaped = String(pattern).replace(/[.+^${}()|[\]\\]/g, "\\$&");
  const regexStr = `^${escaped.replace(/\*/g, ".*").replace(/\?/g, ".")}$`;
  return new RegExp(regexStr, "i");
}

export function matchesAny(value, patterns = []) {
  return patterns.some((pat) => globToRegExp(pat).test(value));
}

function stripSqlComments(sql) {
  return String(sql)
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/--[^\r\n]*/g, " ");
}

function collectArgEntries(obj, prefix = "", out = [], depth = 0) {
  if (!obj || typeof obj !== "object" || depth > 5) return out;
  if (Array.isArray(obj)) {
    obj.forEach((item, idx) => {
      const nextPath = prefix ? `${prefix}.${idx}` : String(idx);
      if (item && typeof item === "object") {
        collectArgEntries(item, nextPath, out, depth + 1);
      } else {
        out.push({ key: prefix || String(idx), path: nextPath, value: String(item ?? "") });
      }
    });
    return out;
  }
  for (const [k, v] of Object.entries(obj)) {
    const nextPath = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object") {
      collectArgEntries(v, nextPath, out, depth + 1);
    } else {
      out.push({ key: k, path: nextPath, value: String(v ?? "") });
    }
  }
  return out;
}

function compileSafeRegex(pattern) {
  if (!pattern || typeof pattern !== "string") return null;
  try {
    return new RegExp(pattern, "i");
  } catch {
    return null;
  }
}

export function isToolReadOnly(toolName, toolMeta = null) {
  const annotations = toolMeta?.annotations;
  if (annotations && typeof annotations === "object") {
    if (annotations.destructiveHint === true) return false;
    if (annotations.readOnlyHint === true) return true;
    if (annotations.readOnlyHint === false) return false;
  }
  return !MUTATING_TOOL_RE.test(toolName);
}

/**
 * Evaluate per-server policy, MCP tool annotations, read-only SQL/mutation guards,
 * argument-level rules, and interactive approval (`ask`) tier.
 */
export function evaluateToolPolicy(serverConfig, toolName, sessionCallCount = 0, context = {}) {
  if (!serverConfig) {
    return { allowed: false, action: "deny", reason: "Server is not registered in registry.json." };
  }
  if (!serverConfig.enabled) {
    return {
      allowed: false,
      action: "deny",
      reason: `Server "${serverConfig.id}" is disabled in registry.json. Set "enabled": true to activate it.`,
    };
  }

  const policy = serverConfig.policy || {};
  const maxCalls = policy.maxCallsPerSession ?? 300;
  if (maxCalls > 0 && sessionCallCount >= maxCalls) {
    return {
      allowed: false,
      action: "deny",
      reason: `Session call budget reached for "${serverConfig.id}" (${sessionCallCount}/${maxCalls}).`,
    };
  }

  const denyTools = policy.denyTools || [];
  if (denyTools.length > 0 && matchesAny(toolName, denyTools)) {
    return {
      allowed: false,
      action: "deny",
      reason: `Tool "${toolName}" on "${serverConfig.id}" is blocked by policy.denyTools.`,
    };
  }

  const allowTools = policy.allowTools || [];
  if (allowTools.length > 0 && !matchesAny(toolName, allowTools)) {
    return {
      allowed: false,
      action: "deny",
      reason: `Tool "${toolName}" on "${serverConfig.id}" is not in policy.allowTools.`,
    };
  }

  const { toolArgs = {}, toolMeta = null } = context || {};
  const argEntries = collectArgEntries(toolArgs);

  // Guardrails 2.0: readOnly honors MCP tool annotations AND SQL argument guards
  if (policy.readOnly) {
    const annotations = toolMeta?.annotations;
    if (annotations?.destructiveHint === true) {
      return {
        allowed: false,
        action: "deny",
        reason: `Tool "${toolName}" on "${serverConfig.id}" is blocked by policy.readOnly (MCP destructiveHint=true).`,
      };
    }

    const explicitReadOnly = annotations?.readOnlyHint === true;
    const explicitMutating = annotations?.readOnlyHint === false;
    if (explicitMutating && allowTools.length === 0) {
      return {
        allowed: false,
        action: "deny",
        reason: `Tool "${toolName}" on "${serverConfig.id}" is blocked by policy.readOnly (MCP readOnlyHint=false).`,
      };
    }
    if (!explicitReadOnly && allowTools.length === 0 && MUTATING_TOOL_RE.test(toolName)) {
      return {
        allowed: false,
        action: "deny",
        reason: `Tool "${toolName}" on "${serverConfig.id}" is blocked by policy.readOnly.`,
      };
    }

    if (policy.readOnlySqlGuard !== false) {
      for (const entry of argEntries) {
        if (!SQL_ARG_KEY_RE.test(entry.key) && !SQL_ARG_KEY_RE.test(entry.path)) continue;
        const cleaned = stripSqlComments(entry.value);
        if (SQL_MUTATING_RE.test(cleaned)) {
          return {
            allowed: false,
            action: "deny",
            reason: `Tool "${toolName}" on "${serverConfig.id}" is blocked by policy.readOnly (mutating SQL/command detected in argument "${entry.path}").`,
          };
        }
      }
    }
  }

  // Argument-level custom rules (deny takes priority over ask)
  let pendingAskReason = null;
  const argRules = Array.isArray(policy.argumentRules) ? policy.argumentRules : [];
  for (const rule of argRules) {
    if (!rule || typeof rule !== "object") continue;
    if (rule.tool && !globToRegExp(rule.tool).test(toolName)) continue;

    const action = rule.action === "ask" ? "ask" : "deny";
    const denyRe = compileSafeRegex(rule.denyPattern);
    const allowRe = compileSafeRegex(rule.allowPattern);

    const targets = rule.arg
      ? argEntries.filter((e) => globToRegExp(rule.arg).test(e.key) || globToRegExp(rule.arg).test(e.path))
      : argEntries;

    for (const target of targets) {
      if (denyRe && denyRe.test(target.value)) {
        const msg =
          rule.reason ||
          `Argument "${target.path}" on "${serverConfig.id}/${toolName}" matched restricted pattern.`;
        if (action === "deny") {
          return { allowed: false, action: "deny", reason: msg };
        }
        pendingAskReason = pendingAskReason || msg;
      }
      if (allowRe && !allowRe.test(target.value)) {
        const msg =
          rule.reason ||
          `Argument "${target.path}" on "${serverConfig.id}/${toolName}" did not match allowed pattern.`;
        if (action === "deny") {
          return { allowed: false, action: "deny", reason: msg };
        }
        pendingAskReason = pendingAskReason || msg;
      }
    }
  }

  const askTools = policy.askTools || [];
  if (askTools.length > 0 && matchesAny(toolName, askTools)) {
    pendingAskReason =
      pendingAskReason || `Tool "${toolName}" on "${serverConfig.id}" requires interactive approval (policy.askTools).`;
  }

  if (pendingAskReason) {
    return {
      allowed: false,
      action: "ask",
      reason: pendingAskReason,
    };
  }

  return { allowed: true, action: "allow" };
}

function promptMacOsApproval({ server, tool, reason, timeoutSec }) {
  return new Promise((resolve) => {
    // Pass all dynamic strings as argv parameters into osascript `on run argv` — ZERO shell/AppleScript injection!
    const script = [
      "on run argv",
      "  set dlgTitle to item 1 of argv",
      "  set dlgMsg to item 2 of argv",
      "  set timeoutVal to (item 3 of argv) as integer",
      '  try',
      '    set res to display dialog dlgMsg with title dlgTitle buttons {"Deny", "Approve"} default button "Deny" giving up after timeoutVal',
      '    if gave up of res then return "timeout"',
      '    return button returned of res',
      "  on error",
      '    return "Deny"',
      "  end try",
      "end run",
    ].join("\n");

    const title = "mcproute Approval Required";
    const msg = `Server: ${server}\nTool: ${tool}\nReason: ${reason}`;
    execFile(
      "/usr/bin/osascript",
      ["-e", script, "--", title, msg, String(Math.max(5, Math.min(300, Math.round(timeoutSec))))],
      { timeout: (timeoutSec + 5) * 1000 },
      (err, stdout) => {
        if (err) return resolve(false);
        resolve(String(stdout || "").trim() === "Approve");
      }
    );
  });
}

export class ApprovalManager {
  constructor({ mode = "queue", timeoutMs = 60_000, handler = null } = {}) {
    this.mode = mode; // "queue" | "deny" | "osascript" | "auto-approve-test"
    this.timeoutMs = timeoutMs;
    this.handler = handler;
    this.pending = new Map();
    this._listeners = new Set();
  }

  configure({ mode, timeoutMs, handler } = {}) {
    if (mode) this.mode = mode;
    if (typeof timeoutMs === "number" && timeoutMs > 0) this.timeoutMs = timeoutMs;
    if (handler !== undefined) this.handler = handler;
  }

  subscribe(listener) {
    this._listeners.add(listener);
    return () => this._listeners.delete(listener);
  }

  _emit(type, payload) {
    for (const listener of this._listeners) {
      try {
        listener({ type, ...payload });
      } catch {
        // isolate subscriber errors
      }
    }
  }

  listPending() {
    return [...this.pending.values()].map((item) => ({
      id: item.id,
      server: item.server,
      tool: item.tool,
      args: item.args,
      reason: item.reason,
      createdAt: item.createdAt,
      expiresAt: item.expiresAt,
    }));
  }

  async requestApproval({ server, tool, args, reason, timeoutMs }) {
    const safeArgs = sanitizeValue(args || {});
    if (this.handler) {
      const approved = Boolean(await this.handler({ server, tool, args: safeArgs, reason }));
      return { approved, decidedBy: "custom_handler" };
    }
    if (this.mode === "deny") {
      return { approved: false, decidedBy: "auto_deny_mode" };
    }
    if (this.mode === "osascript" && process.platform === "darwin") {
      const waitMs = timeoutMs || this.timeoutMs;
      const approved = await promptMacOsApproval({
        server,
        tool,
        reason,
        timeoutSec: Math.ceil(waitMs / 1000),
      });
      return { approved, decidedBy: "macos_dialog" };
    }

    const id = crypto.randomBytes(6).toString("hex");
    const waitMs = timeoutMs || this.timeoutMs;
    const now = Date.now();
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        if (!this.pending.has(id)) return;
        this.pending.delete(id);
        this._emit("approval_resolved", { id, approved: false, decidedBy: "timeout" });
        resolve({ approved: false, decidedBy: "timeout", id });
      }, waitMs);
      timer.unref?.();

      const item = {
        id,
        server,
        tool,
        args: safeArgs,
        reason,
        createdAt: new Date(now).toISOString(),
        expiresAt: new Date(now + waitMs).toISOString(),
        timer,
        resolve,
      };
      this.pending.set(id, item);
      this._emit("approval_requested", {
        approval: {
          id: item.id,
          server: item.server,
          tool: item.tool,
          args: item.args,
          reason: item.reason,
          createdAt: item.createdAt,
          expiresAt: item.expiresAt,
        },
      });
    });
  }

  resolve(id, approved, decidedBy = "dashboard") {
    const item = this.pending.get(id);
    if (!item) return false;
    clearTimeout(item.timer);
    this.pending.delete(id);
    this._emit("approval_resolved", { id, approved: Boolean(approved), decidedBy });
    item.resolve({ approved: Boolean(approved), decidedBy, id });
    return true;
  }

  cancelAll() {
    for (const [id, item] of this.pending.entries()) {
      clearTimeout(item.timer);
      item.resolve({ approved: false, decidedBy: "shutdown", id });
    }
    this.pending.clear();
  }
}
