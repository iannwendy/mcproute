import crypto from "node:crypto";
import { execFile } from "node:child_process";
import { sanitizeValue, scrubSecretValues } from "./audit.js";

const MUTATING_TOOL_RE =
  /(^|_)((?:create|update|delete|remove|drop|write|edit|patch|put|post|send|merge|push|deploy|exec|execute|run|kill|reset|destroy|modify|set|add|insert|append|transition|click|type|fill|submit|drag|upload|press|act|fork|install|uninstall|mutate|upsert|truncate|alter|rename|move|eval|evaluate|clear|purge|revoke|grant|publish|terminate|archive|approve|cancel))(_|$)/i;

const EXPLICIT_READ_VERB_RE =
  /^(get|list|read|search|find|describe|inspect|fetch|view|show|check|count|ping|health|status|echo|take_screenshot|screenshot|snapshot|analyze)(_|$)/i;

const STRICT_SQL_KEY_RE = /(^|_)(sql|statement|stmt|ddl|dml|mutation|sql_query|raw_sql|query_string|queries|sql_text)(_|$)/i;
const GENERIC_QUERY_KEY_RE = /(^|_)(query|command|cmd|script|q|body|code|text|expression|expr)(_|$)/i;
const SQL_STRUCTURAL_HINT_RE =
  /(?:^\s*(?:SELECT|WITH|EXPLAIN|SHOW|DESCRIBE|DROP|DELETE|TRUNCATE|ALTER|INSERT|UPDATE|REPLACE|MERGE|CREATE|GRANT|REVOKE|ATTACH|DETACH|VACUUM|REINDEX|COPY|DO|EXPORT\s+DATA|PRAGMA|LOAD\s+DATA|PREPARE|UPSERT|EXEC|EXECUTE|CALL|SET|RESET|RENAME|FLUSH)\b)|(?:\b(?:FROM|INTO|TABLE|DATABASE|SCHEMA|VALUES|WHERE)\b)|;/i;

const SQL_MUTATING_RE =
  /\b(DROP|DELETE|TRUNCATE|ALTER|INSERT|UPDATE|REPLACE\s+INTO|MERGE|CREATE|GRANT|REVOKE|ATTACH|DETACH|VACUUM|REINDEX|COPY|DO|EXPORT\s+DATA|PRAGMA|LOAD\s+DATA|PREPARE|UPSERT|EXEC(?:UTE)?|CALL|RENAME\s+TABLE|FLUSH|RESET\s+(?:ROLE|ALL)|SET\s+(?:ROLE|SESSION|LOCAL|GLOBAL|PERSIST|TRANSACTION)|INTO\s+(?:OUTFILE|DUMPFILE|TEMP|TABLE))\b/i;

const NESTED_QUANTIFIER_RE = /\([^)]*[+*][^)]*\)[+*?{]/;
const MAX_ARG_DEPTH = 6;
const MAX_REGEX_LEN = 256;

export function normalizeIdentifier(name) {
  return String(name || "")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/[^a-zA-Z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
}

/**
 * Deterministic O(N * M) case-insensitive glob matcher supporting `*` and `?`.
 * Zero regex backtracking -> immune to ReDoS.
 */
export function globMatch(value, pattern) {
  const str = String(value || "").toLowerCase();
  const pat = String(pattern || "").toLowerCase();
  let s = 0;
  let p = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (s < str.length) {
    if (p < pat.length && (pat[p] === "?" || pat[p] === str[s])) {
      s += 1;
      p += 1;
    } else if (p < pat.length && pat[p] === "*") {
      starIdx = p;
      matchIdx = s;
      p += 1;
    } else if (starIdx !== -1) {
      p = starIdx + 1;
      matchIdx += 1;
      s = matchIdx;
    } else {
      return false;
    }
  }
  while (p < pat.length && pat[p] === "*") p += 1;
  return p === pat.length;
}

export function globToRegExp(pattern) {
  return {
    test(value) {
      return globMatch(value, pattern);
    },
  };
}

export function matchesAny(value, patterns = []) {
  return patterns.some((pat) => globMatch(value, pat));
}

function stripLeadingSqlComments(raw) {
  let s = String(raw || "");
  let prev;
  do {
    prev = s;
    s = s
      .replace(/^\s+/, "")
      .replace(/^\/\*[\s\S]*?\*\//, "")
      .replace(/^--[^\r\n]*(?:\r?\n|$)/, "")
      .replace(/^#[^\r\n]*(?:\r?\n|$)/, "")
      .replace(/^\(+/, "");
  } while (s !== prev);
  return s;
}

function lexSqlSingleDialect(
  src,
  {
    backslashEscapes = false,
    hashComments = false,
    dollarQuotes = false,
    tripleQuotes = false,
    backtickIdentifiers = false,
    bracketIdentifiers = false,
  } = {}
) {
  let out = "";
  let i = 0;
  const n = src.length;
  let statementCount = 0;
  let sawNonWsSinceSemi = false;

  while (i < n) {
    const ch = src[i];
    const next = i + 1 < n ? src[i + 1] : "";

    // BigQuery triple-quoted string literals '''...''' or """...""" (ONLY in BigQuery/MySQL pass)
    if (
      tripleQuotes &&
      ((ch === "'" && src.slice(i, i + 3) === "'''") || (ch === '"' && src.slice(i, i + 3) === '"""'))
    ) {
      const delim = src.slice(i, i + 3);
      sawNonWsSinceSemi = true;
      i += 3;
      let closed = false;
      while (i < n) {
        if (backslashEscapes && src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src.slice(i, i + 3) === delim) {
          i += 3;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) return { mutating: true, reason: "unterminated triple-quoted SQL literal in readOnly mode" };
      out += " '' ";
      continue;
    }

    // Single-quoted SQL string literal
    if (ch === "'") {
      sawNonWsSinceSemi = true;
      i += 1;
      let closed = false;
      while (i < n) {
        if (src[i] === "'" && src[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (backslashEscapes && src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src[i] === "'") {
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) return { mutating: true, reason: "unterminated SQL string literal in readOnly mode" };
      out += " '' ";
      continue;
    }

    // Double-quoted identifier / string
    if (ch === '"') {
      sawNonWsSinceSemi = true;
      i += 1;
      let closed = false;
      while (i < n) {
        if (src[i] === '"' && src[i + 1] === '"') {
          i += 2;
          continue;
        }
        if (backslashEscapes && src[i] === "\\") {
          i += 2;
          continue;
        }
        if (src[i] === '"') {
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) return { mutating: true, reason: "unterminated double-quoted SQL token in readOnly mode" };
      out += ' "id" ';
      continue;
    }

    // Backtick quoted identifier (MySQL / BigQuery / SQLite)
    if (backtickIdentifiers && ch === "`") {
      sawNonWsSinceSemi = true;
      i += 1;
      let closed = false;
      while (i < n) {
        if (src[i] === "`" && src[i + 1] === "`") {
          i += 2;
          continue;
        }
        if (src[i] === "`") {
          i += 1;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) return { mutating: true, reason: "unterminated backtick SQL identifier in readOnly mode" };
      out += " `id` ";
      continue;
    }

    // Bracket quoted identifier (SQLite / T-SQL)
    if (bracketIdentifiers && ch === "[") {
      sawNonWsSinceSemi = true;
      const endIdx = src.indexOf("]", i + 1);
      if (endIdx === -1) return { mutating: true, reason: "unterminated bracket SQL identifier in readOnly mode" };
      out += " [id] ";
      i = endIdx + 1;
      continue;
    }

    // Postgres dollar-quoted string ($tag$...$tag$) — ONLY in Postgres pass
    if (dollarQuotes && ch === "$") {
      const tagMatch = src.slice(i).match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
      if (tagMatch) {
        const tag = tagMatch[0];
        const endIdx = src.indexOf(tag, i + tag.length);
        if (endIdx === -1) return { mutating: true, reason: "unterminated dollar-quoted SQL literal in readOnly mode" };
        sawNonWsSinceSemi = true;
        out += " '' ";
        i = endIdx + tag.length;
        continue;
      }
    }

    // Line comments: `--` (all dialects) and `#` (ONLY in MySQL/BigQuery pass — PG uses # as operator!)
    if ((ch === "-" && next === "-") || (hashComments && ch === "#")) {
      i += ch === "#" ? 1 : 2;
      while (i < n && src[i] !== "\n" && src[i] !== "\r") i += 1;
      out += " ";
      continue;
    }

    // Block comment /* ... */ — reject MySQL executable comments /*! and PG nested /* inside comments
    if (ch === "/" && next === "*") {
      if (src[i + 2] === "!") {
        return { mutating: true, reason: "MySQL executable conditional comment (/*!...*/) is not allowed in readOnly mode" };
      }
      const endIdx = src.indexOf("*/", i + 2);
      if (endIdx === -1) {
        return { mutating: true, reason: "unterminated SQL block comment in readOnly mode" };
      }
      if (src.slice(i + 2, endIdx).includes("/*")) {
        return { mutating: true, reason: "nested SQL block comments are not allowed in readOnly mode" };
      }
      out += " ";
      i = endIdx + 2;
      continue;
    }

    if (ch === ";") {
      if (sawNonWsSinceSemi) statementCount += 1;
      sawNonWsSinceSemi = false;
      out += ";";
      i += 1;
      continue;
    }

    if (!/\s/.test(ch)) sawNonWsSinceSemi = true;
    out += ch;
    i += 1;
  }
  if (sawNonWsSinceSemi) statementCount += 1;

  if (SQL_MUTATING_RE.test(out)) {
    return { mutating: true, reason: "mutating SQL statement detected" };
  }
  if (statementCount > 1) {
    return { mutating: true, reason: "stacked multi-statement SQL (;) is blocked in readOnly mode" };
  }
  return { mutating: false };
}

/**
 * 3-Dialect state-machine SQL lexer (evaluates ANSI/PostgreSQL, MySQL/BigQuery, AND SQLite/T-SQL;
 * fails CLOSED if ANY dialect interprets the query as mutating, stacked, nested-comment, or unterminated).
 */
export function analyzeSqlForMutation(rawSql) {
  const src = String(rawSql || "");
  if (!src.trim()) return { mutating: false };
  const dialects = [
    { backslashEscapes: false, hashComments: false, dollarQuotes: true, tripleQuotes: false, backtickIdentifiers: false, bracketIdentifiers: false },
    { backslashEscapes: true, hashComments: true, dollarQuotes: false, tripleQuotes: true, backtickIdentifiers: true, bracketIdentifiers: false },
    { backslashEscapes: false, hashComments: false, dollarQuotes: false, tripleQuotes: false, backtickIdentifiers: true, bracketIdentifiers: true },
  ];
  for (const opts of dialects) {
    const verdict = lexSqlSingleDialect(src, opts);
    if (verdict.mutating) return verdict;
  }
  return { mutating: false };
}

function collectArgEntries(obj, prefix = "", out = [], depth = 0, state = { depthExceeded: false }) {
  if (!obj || typeof obj !== "object") return out;
  if (depth > MAX_ARG_DEPTH) {
    state.depthExceeded = true;
    return out;
  }
  if (Array.isArray(obj)) {
    obj.forEach((item, idx) => {
      const nextPath = prefix ? `${prefix}.${idx}` : String(idx);
      if (item && typeof item === "object") {
        collectArgEntries(item, nextPath, out, depth + 1, state);
      } else {
        out.push({ key: prefix || String(idx), path: nextPath, value: String(item ?? "") });
      }
    });
    return out;
  }
  for (const [k, v] of Object.entries(obj)) {
    const nextPath = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object") {
      collectArgEntries(v, nextPath, out, depth + 1, state);
    } else {
      out.push({ key: k, path: nextPath, value: String(v ?? "") });
    }
  }
  return out;
}

function compileSafeRegex(pattern) {
  if (!pattern || typeof pattern !== "string") return { ok: true, regex: null };
  if (pattern.length > MAX_REGEX_LEN) {
    return { ok: false, error: `Pattern exceeds max length (${MAX_REGEX_LEN})` };
  }
  if (NESTED_QUANTIFIER_RE.test(pattern)) {
    return { ok: false, error: "Unsafe nested quantifier rejected to prevent ReDoS" };
  }
  try {
    return { ok: true, regex: new RegExp(pattern, "i") };
  } catch (err) {
    return { ok: false, error: `Invalid regex pattern: ${err?.message || pattern}` };
  }
}

/**
 * Conservative read-only classifier used for auto-retry and TTL memoization.
 * Fails SAFE (returns false) for ambiguous names so mutating tools are never auto-retried or cached.
 */
export function isToolReadOnly(toolName, toolMeta = null) {
  const norm = normalizeIdentifier(toolName);
  const annotations = toolMeta?.annotations;
  if (annotations && typeof annotations === "object") {
    if (annotations.destructiveHint === true) return false;
    if (annotations.readOnlyHint === false) return false;
    if (annotations.readOnlyHint === true) return !MUTATING_TOOL_RE.test(norm);
  }
  if (MUTATING_TOOL_RE.test(norm)) return false;
  return EXPLICIT_READ_VERB_RE.test(norm);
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
      reason: `Server "${serverConfig.id}" is disabled in registry.json or active profile.`,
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
    if (Array.isArray(policy.profileAllowToolsSets)) {
    for (const set of policy.profileAllowToolsSets) {
      if (Array.isArray(set) && set.length > 0 && !matchesAny(toolName, set)) {
        return {
          allowed: false,
          action: "deny",
          reason: `Tool "${toolName}" on "${serverConfig.id}" is not in active profile allowTools.`,
        };
      }
    }
  } else if (Array.isArray(policy.profileAllowTools) && policy.profileAllowTools.length > 0 && !matchesAny(toolName, policy.profileAllowTools)) {
    return {
      allowed: false,
      action: "deny",
      reason: `Tool "${toolName}" on "${serverConfig.id}" is not in active profile allowTools.`,
    };
  }

  const { toolArgs = {}, toolMeta = null } = context || {};
  const collectState = { depthExceeded: false };
  const argEntries = collectArgEntries(toolArgs, "", [], 0, collectState);
  const normTool = normalizeIdentifier(toolName);

  // Guardrails 2.0: readOnly ALWAYS intersects with allowTools (never exempted by allowTools!)
  if (policy.readOnly) {
    if (collectState.depthExceeded) {
      return {
        allowed: false,
        action: "deny",
        reason: `Tool "${toolName}" on "${serverConfig.id}" blocked by policy.readOnly (arguments nested deeper than max inspectable depth ${MAX_ARG_DEPTH}).`,
      };
    }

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
    if (explicitMutating) {
      return {
        allowed: false,
        action: "deny",
        reason: `Tool "${toolName}" on "${serverConfig.id}" is blocked by policy.readOnly (MCP readOnlyHint=false).`,
      };
    }
    if (!explicitReadOnly && MUTATING_TOOL_RE.test(normTool)) {
      return {
        allowed: false,
        action: "deny",
        reason: `Tool "${toolName}" on "${serverConfig.id}" is blocked by policy.readOnly.`,
      };
    }

    if (policy.readOnlySqlGuard !== false) {
      for (const entry of argEntries) {
        const normKey = normalizeIdentifier(entry.key);
        const normPath = normalizeIdentifier(entry.path);
        const isStrictSqlKey = STRICT_SQL_KEY_RE.test(normKey) || STRICT_SQL_KEY_RE.test(normPath);
        const isGenericQueryKey = GENERIC_QUERY_KEY_RE.test(normKey) || GENERIC_QUERY_KEY_RE.test(normPath);
        const strippedForHint = stripLeadingSqlComments(entry.value);
        const looksLikeSql =
          SQL_STRUCTURAL_HINT_RE.test(entry.value) || SQL_STRUCTURAL_HINT_RE.test(strippedForHint);

        if (!isStrictSqlKey && !(isGenericQueryKey && looksLikeSql)) continue;
        const sqlVerdict = analyzeSqlForMutation(entry.value);
        if (sqlVerdict.mutating) {
          return {
            allowed: false,
            action: "deny",
            reason: `Tool "${toolName}" on "${serverConfig.id}" is blocked by policy.readOnly (${sqlVerdict.reason} in argument "${entry.path}").`,
          };
        }
      }
    }
  }

  // Argument-level custom rules (fail-closed on invalid regex or deep nesting; deny > ask)
  let pendingAskReason = null;
  const argRules = Array.isArray(policy.argumentRules) ? policy.argumentRules : [];
  if (argRules.length > 0 && collectState.depthExceeded) {
    return {
      allowed: false,
      action: "deny",
      reason: `Tool "${toolName}" on "${serverConfig.id}" blocked: arguments nested deeper than max inspectable depth ${MAX_ARG_DEPTH}.`,
    };
  }

  for (const rule of argRules) {
    if (!rule || typeof rule !== "object") continue;
    if (rule.tool && !globMatch(toolName, rule.tool)) continue;

    const action = rule.action === "ask" ? "ask" : "deny";
    const denyCompiled = compileSafeRegex(rule.denyPattern);
    if (!denyCompiled.ok) {
      return { allowed: false, action: "deny", reason: `Invalid policy.argumentRules denyPattern: ${denyCompiled.error}` };
    }
    const allowCompiled = compileSafeRegex(rule.allowPattern);
    if (!allowCompiled.ok) {
      return { allowed: false, action: "deny", reason: `Invalid policy.argumentRules allowPattern: ${allowCompiled.error}` };
    }

    const targets = rule.arg
      ? argEntries.filter((e) => globMatch(e.key, rule.arg) || globMatch(e.path, rule.arg))
      : argEntries;

    if (allowCompiled.regex && rule.arg && targets.length === 0 && !rule.optional) {
      const msg = rule.reason || `Required restricted argument "${rule.arg}" missing on "${serverConfig.id}/${toolName}".`;
      if (action === "deny") return { allowed: false, action: "deny", reason: msg };
      pendingAskReason = pendingAskReason || msg;
      continue;
    }

    for (const target of targets) {
      if (denyCompiled.regex && denyCompiled.regex.test(target.value)) {
        const msg =
          rule.reason ||
          `Argument "${target.path}" on "${serverConfig.id}/${toolName}" matched restricted pattern.`;
        if (action === "deny") {
          return { allowed: false, action: "deny", reason: msg };
        }
        pendingAskReason = pendingAskReason || msg;
      }
      if (allowCompiled.regex && !allowCompiled.regex.test(target.value)) {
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

function promptMacOsApproval({ server, tool, argsPreview, reason, timeoutSec }) {
  return new Promise((resolve) => {
    const safeTimeoutSec = Math.max(5, Math.min(300, Math.round(timeoutSec || 60)));
    const script = [
      "on run argv",
      "  set dlgTitle to item 1 of argv",
      "  set dlgMsg to item 2 of argv",
      "  set timeoutVal to (item 3 of argv) as integer",
      "  try",
      '    set res to display dialog dlgMsg with title dlgTitle buttons {"Deny", "Approve"} default button "Deny" giving up after timeoutVal',
      '    if gave up of res then return "timeout"',
      "    return button returned of res",
      "  on error",
      '    return "Deny"',
      "  end try",
      "end run",
    ].join("\n");

    const title = "mcproute Approval Required";
    const msg = `Server: ${server}\nTool: ${tool}\nReason: ${reason}\nArgs: ${argsPreview}`;
    execFile(
      "/usr/bin/osascript",
      ["-e", script, "--", title, msg, String(safeTimeoutSec)],
      { timeout: (safeTimeoutSec + 5) * 1000 },
      (err, stdout) => {
        if (err) return resolve(false);
        resolve(String(stdout || "").trim() === "Approve");
      }
    );
  });
}

export class ApprovalManager {
  constructor({ mode = "queue", timeoutMs = 60_000, handler = null, failFastWithoutListener = false, maxPending = 50 } = {}) {
    this.mode = mode; // "queue" | "deny" | "osascript"
    this.timeoutMs = timeoutMs;
    this.handler = handler;
    this.failFastWithoutListener = failFastWithoutListener;
    this.maxPending = maxPending;
    this.pending = new Map();
    this._listeners = new Set();
    this._osascriptChain = Promise.resolve();
  }

  configure({ mode, timeoutMs, handler, failFastWithoutListener } = {}) {
    if (mode) this.mode = mode;
    if (typeof timeoutMs === "number" && timeoutMs > 0) this.timeoutMs = timeoutMs;
    if (handler !== undefined) this.handler = handler;
    if (typeof failFastWithoutListener === "boolean") this.failFastWithoutListener = failFastWithoutListener;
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
    if (this.mode === "osascript") {
      if (process.platform !== "darwin") {
        return { approved: false, decidedBy: "osascript_unsupported_platform" };
      }
      const waitMs = timeoutMs || this.timeoutMs;
      const argsPreview = scrubSecretValues(JSON.stringify(safeArgs)).slice(0, 280);
      // Serialize native dialogs so concurrent calls cannot fork-bomb macOS UI
      const runPrompt = () =>
        promptMacOsApproval({
          server,
          tool,
          argsPreview,
          reason: scrubSecretValues(String(reason || "")),
          timeoutSec: Math.ceil(waitMs / 1000),
        });
      const resultPromise = this._osascriptChain.then(runPrompt, runPrompt);
      this._osascriptChain = resultPromise.then(() => {}, () => {});
      const approved = await resultPromise;
      return { approved, decidedBy: "macos_dialog" };
    }

    if (this.failFastWithoutListener && this._listeners.size === 0) {
      return {
        approved: false,
        decidedBy: "no_approval_channel",
        hint: "No interactive dashboard/daemon approval UI is connected. Start `mcproute dashboard` or set `approval.mode: \"osascript\"` (macOS) in registry.json.",
      };
    }

    if (this.pending.size >= this.maxPending) {
      return { approved: false, decidedBy: "approval_queue_full" };
    }

    const id = crypto.randomBytes(6).toString("hex");
    const waitMs = Math.max(20, Math.min(300_000, timeoutMs || this.timeoutMs));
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
        reason: scrubSecretValues(String(reason || "")),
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
