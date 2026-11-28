import fs from "node:fs";
import path from "node:path";
import { globMatch } from "./policy.js";

export const BUILTIN_PROFILES = Object.freeze({
  default: Object.freeze({
    description: "Balanced default mode with registry policies and lazy on-demand spawning.",
    readOnlyAll: false,
    prewarm: [],
    pinServers: [],
    pinTools: [],
    serverOverrides: {},
  }),
  minimal: Object.freeze({
    description: "Ultra-low RAM mode: sleeps all idle servers and avoids pre-warming.",
    readOnlyAll: false,
    sleepOthers: true,
    prewarm: [],
    pinServers: [],
    pinTools: [],
    serverOverrides: {},
  }),
  "safe-readonly": Object.freeze({
    description: "Enforces readOnly=true and SQL mutation guards globally across every MCP server.",
    readOnlyAll: true,
    prewarm: [],
    pinServers: [],
    pinTools: [],
    serverOverrides: {},
  }),
  "reverse-eng": Object.freeze({
    description: "Reverse engineering workspace: prioritizes and pins the REA server.",
    readOnlyAll: false,
    prewarm: ["rea"],
    pinServers: ["rea"],
    pinTools: [],
    serverOverrides: {},
  }),
  "data-gcp": Object.freeze({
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
  }),
  "web-debug": Object.freeze({
    description: "Frontend & browser debugging mode: prioritizes and pins Chrome DevTools.",
    readOnlyAll: false,
    prewarm: ["chrome-devtools"],
    pinServers: ["chrome-devtools"],
    pinTools: [],
    serverOverrides: {},
  }),
});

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

function profileStrictnessScore(profileCfg) {
  if (!profileCfg) return 0;
  let score = 0;
  if (profileCfg.readOnlyAll) score += 100;
  for (const ov of Object.values(profileCfg.serverOverrides || {})) {
    if (ov?.enabled === false) score += 10;
    if (ov?.policy?.readOnly) score += 5;
    if (ov?.policy?.denyTools?.length) score += 3;
  }
  return score;
}

export class ProfileManager {
  constructor({ registryStore, pool, audit, pinManager = null }) {
    this.registryStore = registryStore;
    this.pool = pool;
    this.audit = audit;
    this.pinManager = pinManager;
    const rawActive = registryStore.getData().activeProfile || "default";
    this.activeProfileName = this.hasProfile(rawActive) ? rawActive : "default";
    this._manualPins = new Set();
  }

  getAllProfiles() {
    const custom = this.registryStore.getData().profiles || {};
    const merged = Object.create(null);
    for (const [k, v] of Object.entries(BUILTIN_PROFILES)) {
      merged[k] = v;
    }
    for (const [k, v] of Object.entries(custom)) {
      if (!v || typeof v !== "object") continue;
      if (k === "safe-readonly") {
        // Built-in security invariant: safe-readonly ALWAYS forces readOnlyAll=true
        merged[k] = { ...v, readOnlyAll: true };
      } else {
        merged[k] = v;
      }
    }
    return merged;
  }

  hasProfile(name) {
    if (typeof name !== "string" || !name) return false;
    const all = this.getAllProfiles();
    return Object.prototype.hasOwnProperty.call(all, name);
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
    const name = Object.prototype.hasOwnProperty.call(all, this.activeProfileName)
      ? this.activeProfileName
      : "default";
    return { name, config: all[name] };
  }

  /**
   * Structural downgrade detection: returns true whenever switching from current profile
   * to targetName would relax ANY guardrail (readOnlyAll, disabled server, readOnly,
   * denyTools, askTools, argumentRules, or allowTools restriction) on any registered server.
   */
  isDowngrade(targetName) {
    const all = this.getAllProfiles();
    if (!Object.prototype.hasOwnProperty.call(all, targetName)) return false;
    const { name: curName, config: curCfg } = this.getActiveProfile();
    if (curName === targetName) return false;
    const targetCfg = all[targetName];
    if (curCfg?.readOnlyAll && !targetCfg?.readOnlyAll) return true;

    const data = this.registryStore.getData();
    for (const rawSrv of Object.values(data.servers || {})) {
      const before = this._resolveWithProfile(rawSrv, curCfg);
      const after = this._resolveWithProfile(rawSrv, targetCfg);
      if (!before.enabled && after.enabled) return true;
      if (before.policy.readOnly && !after.policy.readOnly) return true;
      if (before.policy.readOnlySqlGuard && !after.policy.readOnlySqlGuard) return true;
      for (const pat of before.policy.denyTools || []) {
        if (!(after.policy.denyTools || []).includes(pat)) return true;
      }
      for (const pat of before.policy.askTools || []) {
        if (!(after.policy.askTools || []).includes(pat)) return true;
      }
      for (const rule of before.policy.argumentRules || []) {
        const sig = JSON.stringify(rule);
        if (!(after.policy.argumentRules || []).some((nr) => JSON.stringify(nr) === sig)) return true;
      }
      for (const set of before.policy.profileAllowToolsSets || []) {
        const sig = JSON.stringify([...set].sort());
        if (!(after.policy.profileAllowToolsSets || []).some((ns) => JSON.stringify([...ns].sort()) === sig)) return true;
      }
    }

    // Also treat removing any serverOverrides rule as potential downgrade even if no servers match yet
    if (Object.keys(curCfg?.serverOverrides || {}).length > 0 && Object.keys(targetCfg?.serverOverrides || {}).length === 0) {
      return true;
    }
    return false;
  }

  recordManualPin(serverId, toolName) {
    this._manualPins.add(`${serverId}/${toolName}`);
  }

  removeManualPin(serverId, toolName) {
    this._manualPins.delete(`${serverId}/${toolName}`);
  }

  _resolveWithProfile(serverConfig, profile) {
    if (!serverConfig) return null;
    if (!profile) return serverConfig;

    const effective = {
      ...serverConfig,
      policy: {
        ...(serverConfig.policy || {}),
        allowTools: [...(serverConfig.policy?.allowTools || [])],
        profileAllowToolsSets: [],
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
      if (!override || typeof override !== "object") continue;
      if (!globMatch(serverConfig.id, pattern)) continue;

      if (override.enabled === false) {
        effective.enabled = false;
      }
      if (typeof override.idleTimeoutSec === "number" && override.idleTimeoutSec >= 0) {
        effective.idleTimeoutSec = override.idleTimeoutSec;
      }
      if (typeof override.memoizeTtlSec === "number" && override.memoizeTtlSec >= 0) {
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
        // Each matching override's allowTools is stored as an independent set -> intersected (never unioned!)
        if (Array.isArray(override.policy.allowTools) && override.policy.allowTools.length > 0) {
          effective.policy.profileAllowToolsSets.push([...override.policy.allowTools]);
        }
        if (Array.isArray(override.policy.argumentRules)) {
          effective.policy.argumentRules = [...effective.policy.argumentRules, ...override.policy.argumentRules];
        }
      }
    }
    return effective;
  }

  /**
   * Merge active profile overrides onto a server config.
   * Security invariant: profiles can ONLY tighten guardrails.
   */
  resolveEffectiveServerConfig(serverConfig) {
    const { config: profile } = this.getActiveProfile();
    return this._resolveWithProfile(serverConfig, profile);
  }

  resolveEffectiveRegistryData(data) {
    const servers = Object.create(null);
    for (const [id, cfg] of Object.entries(data.servers || {})) {
      servers[id] = this.resolveEffectiveServerConfig(cfg);
    }
    return { ...data, servers };
  }

  applyBootState() {
    const { config: profile } = this.getActiveProfile();
    this.pool.setPinnedServers(profile?.pinServers || []);
  }

  async setProfile(name, { prewarm = false, persist = false } = {}) {
    const all = this.getAllProfiles();
    if (!Object.prototype.hasOwnProperty.call(all, name)) {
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
    this.pool.clearMemoCache(null);

    // Sleep any running server newly disabled by the activated profile!
    const sleptDisabled = await this.pool.reconcileWithRegistry();
    const slept = [...sleptDisabled];

    if (profile.sleepOthers) {
      const keep = new Set([...(profile.prewarm || []), ...(profile.pinServers || [])]);
      for (const serverId of [...this.pool.entries.keys()]) {
        if (keep.has(serverId)) continue;
        const liveEntry = this.pool.entries.get(serverId);
        // Re-check live inFlight right before sleeping to prevent mid-flight kills!
        if (liveEntry && liveEntry.state === "running" && liveEntry.inFlight === 0) {
          await this.pool.sleepEntry(serverId, liveEntry, `profile:${name}`);
          slept.push(serverId);
        }
      }
    }

    const prewarmed = [];
    const prewarmErrors = [];
    if (prewarm && Array.isArray(profile.prewarm)) {
      for (const serverId of profile.prewarm) {
        const effCfg = this.resolveEffectiveServerConfig(this.registryStore.getServer(serverId));
        if (!effCfg?.enabled) continue;
        try {
          await this.pool.wake(serverId);
          prewarmed.push(serverId);
        } catch (err) {
          prewarmErrors.push({ server: serverId, error: err?.message || String(err) });
        }
      }
    }

    if (this.pinManager) {
      const basePins = this.registryStore.getData().pinnedTools || [];
      const desired = [...basePins, ...(profile.pinTools || []), ...this._manualPins];
      this.pinManager.syncPinned(desired);
    }

    this.audit?.log("profile_activated", { profile: name, prewarmed, slept });
    return {
      profile: name,
      description: profile.description || "",
      readOnlyAll: Boolean(profile.readOnlyAll),
      slept,
      prewarmed,
      prewarmErrors,
      pinnedTools: this.pinManager ? this.pinManager.listPinned() : [],
    };
  }
}
