import { execFileSync } from "node:child_process";

const KEYCHAIN_SPEC_RE = /^[A-Za-z0-9._:@+/ -]{1,128}$/;
const DEFAULT_CACHE_TTL_MS = 60_000;

export function parseKeychainRef(rawRef) {
  const trimmed = String(rawRef || "").trim();
  if (!trimmed) {
    throw new Error("Empty keychain reference");
  }
  const slashIdx = trimmed.indexOf("/");
  const service = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const account = slashIdx === -1 ? null : trimmed.slice(slashIdx + 1);

  if (!service || service.startsWith("-") || !KEYCHAIN_SPEC_RE.test(service)) {
    throw new Error(`Invalid keychain service name: "${service}"`);
  }
  if (account !== null && (!account || account.startsWith("-") || !KEYCHAIN_SPEC_RE.test(account))) {
    throw new Error(`Invalid keychain account name: "${account}"`);
  }
  return { service, account };
}

function defaultExecSecurity(args) {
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

    const args = ["find-generic-password", "-s", service];
    if (account) {
      args.push("-a", account);
    }
    args.push("-w");

    try {
      const value = String(this.execSecurity(args) ?? "").replace(/\r?\n$/, "");
      if (this.ttlMs > 0) {
        this._cache.set(cacheKey, { value, expiresAt: now + this.ttlMs });
      }
      return value;
    } catch {
      return "";
    }
  }

  setSecret(service, account, value) {
    if (this.platform !== "darwin") {
      throw new Error("macOS Keychain storage is only supported on darwin.");
    }
    const parsed = parseKeychainRef(account ? `${service}/${account}` : service);
    if (typeof value !== "string" || value.length === 0) {
      throw new Error("Secret value must be a non-empty string.");
    }
    const args = ["add-generic-password", "-U", "-s", parsed.service];
    if (parsed.account) {
      args.push("-a", parsed.account);
    }
    args.push("-w", value);
    this.execSecurity(args);
    this.clearCache();
    return { service: parsed.service, account: parsed.account };
  }
}

export const defaultKeychainResolver = new KeychainResolver();

/**
 * Interpolate `${keychain:service/account}`, `${ENV_VAR:-default}`, and `${ENV_VAR}` placeholders.
 */
export function interpolateSecretString(value, env = process.env, { keychain = defaultKeychainResolver } = {}) {
  if (typeof value !== "string" || !value.includes("${")) return value;
  return value.replace(/\$\{([^}]+)\}/g, (full, expr) => {
    if (expr.startsWith("keychain:")) {
      const ref = expr.slice("keychain:".length);
      try {
        return keychain.getSecret(ref);
      } catch {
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
