import fs from "node:fs";
import path from "node:path";
import { globToRegExp } from "./policy.js";

export const BUILTIN_PROFILES = {
  default: {
    description: "Balanced default mode with registry policies and lazy on-demand spawning.",
    readOnlyAll: false,
    prewarm: [],
    pinServers: [],
    pinTools: [],
    serverOverrides: {},
  },
  minimal: {
    description: "Ultra-low RAM mode: sleeps all idle servers and avoids pre-warming.",
    readOnlyAll: false,
    sleepOthers: true,
    prewarm: [],
    pinServers: [],
    pinTools: [],
    serverOverrides: {},
  },
  "safe-readonly": {
    description: "Enforces readOnly=true and SQL mutation guards globally across every MCP server.",
    readOnlyAll: true,
    prewarm: [],
    pinServers: [],
    pinTools: [],
    serverOverrides: {},
  },
  "reverse-eng": {
    description: "Reverse engineering workspace: prioritizes and pins the REA server.",
    readOnlyAll: false,
    prewarm: ["rea"],
    pinServers: ["rea"],
    pinTools: [],
    serverOverrides: {},
  },
  "data-gcp": {
    description: "Data engineering safety mode: enforces readOnly + SQL mutation guard across all GCP data backends.",
    readOnlyAll: false,
    prewarm: [],
    pinServers: [],
    pinTools: [],
    serverOverrides: {
      "*dak-*": { policy: { readOnly: true, readOnlySqlGuard: true } },
      "*bigquery*": { policy: { readOnly: true, readOnlySqlGuard: true } },
      "*alloydb*": { policy: { readOnly: true, readOnlySqlGuard: true } },
      "*cloudsql*": { policy: { readOnly: true, readOnlySqlGuard: true } },
      "*spanner*": { policy: { readOnly: true, readOnlySqlGuard: true } },
      "*firestore*": { policy: { readOnly: true } },
      "*bigtable*": { policy: { readOnly: true } },
    },
  },
  "web-debug": {
    description: "Frontend & browser debugging mode: prioritizes and pins Chrome DevTools.",
    readOnlyAll: false,
    prewarm: ["chrome-devtools"],
    pinServers: ["chrome-devtools"],
    pinTools: [],
    serverOverrides: {},
  },
};

export function detectWorkspaceProfile(startDir) {
  if (!startDir) return null;
  let dir = path.resolve(startDir);
  for (let i = 0; i < 8; i += 1) {
    const candidate = path.join(dir, ".mcproute.json");
    if (fs.existsSync(candidate)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(candidate, "utf8"));
        if (parsed && typeof parsed.profile === "string" && parsed.profile.trim()) {
          return { profile: parsed.profile.trim(), sourcePath: candidate };
        }
      } catch {
        return null;
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

export class ProfileManager {
  constructor({ registryStore, pool, audit, pinManager = null }) {
    this.registryStore = registryStore;
    this.pool = pool;
    this.audit = audit;
    this.pinManager = pinManager;
    this.activeProfileName = registryStore.getData().activeProfile || "default";
  }

  getAllProfiles() {
    const custom = this.registryStore.getData().profiles || {};
    return { ...BUILTIN_PROFILES, ...custom };
  }

  listProfiles() {
    const all = this.getAllProfiles();
    return Object.entries(all).map(([name, cfg]) => ({
      name,
      active: name === this.activeProfileName,
      builtin: Object.prototype.hasOwnProperty.call(BUILTIN_PROFILES, name),
      description: cfg.description || "",
      readOnlyAll: Boolean(cfg.readOnlyAll),
      prewarm: cfg.prewarm || [],
      pinServers: cfg.pinServers || [],
      pinTools: cfg.pinTools || [],
    }));
  }

  getActiveProfile() {
    const all = this.getAllProfiles();
    const name = all[this.activeProfileName] ? this.activeProfileName : "default";
    return { name, config: all[name] };
  }

  /**
   * Merge active profile overrides onto a server config.
   * Security invariant: profiles can tighten guardrails (readOnly=true, add denyTools/askTools)
   * and NEVER remove base config denyTools.
   */
  resolveEffectiveServerConfig(serverConfig) {
    if (!serverConfig) return null;
    const { config: profile } = this.getActiveProfile();
    if (!profile) return serverConfig;

    let effective = {
      ...serverConfig,
      policy: {
        ...(serverConfig.policy || {}),
        allowTools: [...(serverConfig.policy?.allowTools || [])],
        denyTools: [...(serverConfig.policy?.denyTools || [])],
        askTools: [...(serverConfig.policy?.askTools || [])],
        argumentRules: [...(serverConfig.policy?.argumentRules || [])],
      },
    };

    if (profile.readOnlyAll) {
      effective.policy.readOnly = true;
      effective.policy.readOnlySqlGuard = true;
    }

    for (const [pattern, override] of Object.entries(profile.serverOverrides || {})) {
      if (!globToRegExp(pattern).test(serverConfig.id)) continue;
      if (typeof override.enabled === "boolean") {
        effective.enabled = override.enabled;
      }
      if (typeof override.idleTimeoutSec === "number") {
        effective.idleTimeoutSec = override.idleTimeoutSec;
      }
      if (typeof override.memoizeTtlSec === "number") {
        effective.memoizeTtlSec = override.memoizeTtlSec;
      }
      if (override.policy) {
        if (override.policy.readOnly === true) effective.policy.readOnly = true;
        if (override.policy.readOnlySqlGuard === true) effective.policy.readOnlySqlGuard = true;
        if (Array.isArray(override.policy.denyTools)) {
          effective.policy.denyTools = [...new Set([...effective.policy.denyTools, ...override.policy.denyTools])];
        }
        if (Array.isArray(override.policy.askTools)) {
          effective.policy.askTools = [...new Set([...effective.policy.askTools, ...override.policy.askTools])];
        }
        if (Array.isArray(override.policy.allowTools) && override.policy.allowTools.length > 0) {
          effective.policy.allowTools = override.policy.allowTools;
        }
        if (Array.isArray(override.policy.argumentRules)) {
          effective.policy.argumentRules = [...effective.policy.argumentRules, ...override.policy.argumentRules];
        }
      }
    }
    return effective;
  }

  async setProfile(name, { prewarm = false, persist = false } = {}) {
    const all = this.getAllProfiles();
    if (!all[name]) {
      throw new Error(`Unknown profile "${name}". Available: ${Object.keys(all).join(", ")}`);
    }
    const profile = all[name];
    this.activeProfileName = name;

    if (persist) {
      const raw = this.registryStore.getRaw();
      raw.activeProfile = name;
      this.registryStore.saveRaw(raw);
    }

    this.pool.setPinnedServers(profile.pinServers || []);

    const slept = [];
    if (profile.sleepOthers) {
      const keep = new Set([...(profile.prewarm || []), ...(profile.pinServers || [])]);
      for (const status of this.pool.listStatuses()) {
        if (status.state === "running" && status.inFlight === 0 && !keep.has(status.id)) {
          await this.pool.sleep(status.id, `profile:${name}`);
          slept.push(status.id);
        }
      }
    }

    const prewarmed = [];
    const prewarmErrors = [];
    if (prewarm && Array.isArray(profile.prewarm)) {
      for (const serverId of profile.prewarm) {
        const cfg = this.registryStore.getServer(serverId);
        if (!cfg?.enabled) continue;
        try {
          await this.pool.wake(serverId);
          prewarmed.push(serverId);
        } catch (err) {
          prewarmErrors.push({ server: serverId, error: err?.message || String(err) });
        }
      }
    }

    if (this.pinManager && Array.isArray(profile.pinTools)) {
      const basePins = this.registryStore.getData().pinnedTools || [];
      this.pinManager.syncPinned([...basePins, ...profile.pinTools]);
    }

    this.audit?.log("profile_activated", { profile: name, prewarmed, slept });
    return {
      profile: name,
      description: profile.description || "",
      readOnlyAll: Boolean(profile.readOnlyAll),
      slept,
      prewarmed,
      prewarmErrors,
    };
  }
}
