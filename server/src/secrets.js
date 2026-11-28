import { execFileSync, spawnSync } from "node:child_process";

const SERVICE_RE = /^[A-Za-z0-9._:@+ -]{1,128}$/;
const ACCOUNT_RE = /^[A-Za-z0-9._:@+/ -]{1,128}$/;
const DEFAULT_CACHE_TTL_MS = 60_000;
const MAX_CACHE_ENTRIES = 100;

export function parseKeychainRef(rawRef) {
  const trimmed = String(rawRef || "").trim();
  if (!trimmed) {
    throw new Error("Empty keychain reference");
  }
  const slashIdx = trimmed.indexOf("/");
  const service = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const account = slashIdx === -1 ? null : trimmed.slice(slashIdx + 1);

  if (!service || service.startsWith("-") || !SERVICE_RE.test(service)) {
    throw new Error(`Invalid keychain service name: "${service}"`);
  }
  if (account !== null && (!account || account.startsWith("-") || !ACCOUNT_RE.test(account))) {
    throw new Error(`Invalid keychain account name: "${account}"`);
  }
  return { service, account };
}

function defaultExecSecurity(args, input = undefined) {
  if (input !== undefined) {
    const res = spawnSync("/usr/bin/security", args, {
      encoding: "utf8",
      timeout: 5000,
      input,
      stdio: ["pipe", "pipe", "pipe"],
    });
    if (res.error) throw res.error;
    const stderr = String(res.stderr || "").trim();
    if (res.status !== 0 || stderr.length > 0) {
      throw new Error(stderr || `macOS security command exited with status ${res.status}`);
    }
    return res.stdout || "";
  }
  return execFileSync("/usr/bin/security", args, {
    encoding: "utf8",
    timeout: 5000,
    stdio: ["ignore", "pipe", "pipe"],
  });
}

export class KeychainResolver {
  constructor({ execSecurity = defaultExecSecurity, ttlMs = DEFAULT_CACHE_TTL_MS, platform = process.platform } = {}) {
    this.execSecurity = execSecurity;
    this.ttlMs = ttlMs;
    this.platform = platform;
    this._cache = new Map();
  }

  clearCache() {
    this._cache.clear();
  }

  _sweepExpired(now) {
    for (const [k, v] of this._cache.entries()) {
      if (v.expiresAt <= now) this._cache.delete(k);
    }
    while (this._cache.size >= MAX_CACHE_ENTRIES) {
      const oldest = this._cache.keys().next().value;
      if (oldest === undefined) break;
      this._cache.delete(oldest);
    }
  }

  getSecret(rawRef) {
    if (this.platform !== "darwin") {
      return "";
    }
    const { service, account } = parseKeychainRef(rawRef);
    const cacheKey = `${service}\0${account ?? ""}`;
    const now = Date.now();
    const cached = this._cache.get(cacheKey);
    if (cached && cached.expiresAt > now) {
      return cached.value;
    }
    if (cached) this._cache.delete(cacheKey);

    const args = ["find-generic-password", "-s", service];
    if (account) {
      args.push("-a", account);
    }
    args.push("-w");

    try {
      const value = String(this.execSecurity(args) ?? "").replace(/\r?\n$/, "");
      if (this.ttlMs > 0) {
        this._sweepExpired(now);
        this._cache.set(cacheKey, { value, expiresAt: now + this.ttlMs });
      }
      return value;
    } catch {
      return "";
    }
  }

  /**
   * Stores a secret in macOS Keychain via `security -i` stdin with hex-encoded `-X`,
   * keeping the plaintext secret completely off the process argv table.
   */
  setSecret(service, account, value) {
    if (this.platform !== "darwin") {
      throw new Error("macOS Keychain storage is only supported on darwin.");
    }
    const svc = String(service || "").trim();
    const acct =
      account !== undefined && account !== null && String(account).trim() !== ""
        ? String(account).trim()
        : process.env.USER || "default";
    if (!svc || svc.startsWith("-") || !SERVICE_RE.test(svc)) {
      throw new Error(`Invalid keychain service name: "${svc}"`);
    }
    if (!acct || acct.startsWith("-") || !ACCOUNT_RE.test(acct)) {
      throw new Error(`Invalid keychain account name: "${acct}"`);
    }
    if (typeof value !== "string" || value.length === 0) {
      throw new Error("Secret value must be a non-empty string.");
    }
    const hexSecret = Buffer.from(value, "utf8").toString("hex");
    const quoteArg = (s) => `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
    const parts = ["add-generic-password", "-U", "-s", quoteArg(svc), "-a", quoteArg(acct), "-X", hexSecret];

    this.execSecurity(["-i"], `${parts.join(" ")}\n`);
    this.clearCache();
    return { service: svc, account: acct };
  }
}

export const defaultKeychainResolver = new KeychainResolver();

/**
 * Interpolate `${keychain:service/account}`, `${ENV_VAR:-default}`, and `${ENV_VAR}` placeholders.
 */
export function interpolateSecretString(
  value,
  env = process.env,
  { keychain = defaultKeychainResolver, onMissing = null } = {}
) {
  if (typeof value !== "string" || !value.includes("${")) return value;
  return value.replace(/\$\{([^}]+)\}/g, (full, expr) => {
    if (expr.startsWith("keychain:")) {
      const ref = expr.slice("keychain:".length);
      try {
        const val = keychain.getSecret(ref);
        if (!val && onMissing) onMissing({ kind: "keychain", ref });
        return val;
      } catch (err) {
        if (onMissing) onMissing({ kind: "keychain", ref, error: err?.message });
        return "";
      }
    }
    const defaultMatch = expr.match(/^([A-Za-z_][A-Za-z0-9_]*):-(.*)$/);
    if (defaultMatch) {
      const [, key, fallback] = defaultMatch;
      const val = env?.[key];
      return val !== undefined && val !== "" ? val : fallback;
    }
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(expr)) {
      return env?.[expr] ?? "";
    }
    return full;
  });
}
