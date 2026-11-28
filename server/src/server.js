import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { AuditLogger, scrubSecretValues } from "./audit.js";
import { ToolCatalog, validateToolArgs } from "./catalog.js";
import { RegistryStore } from "./config.js";
import { applyOutputGuard } from "./firewall.js";
import { executeBatch, executeMacro } from "./macros.js";
import { DynamicPinManager } from "./pinning.js";
import { ApprovalManager, evaluateToolPolicy, isToolReadOnly } from "./policy.js";
import { BackendPool, getProcessMetricsAsync } from "./pool.js";
import { ProfileManager, detectWorkspaceProfile } from "./profiles.js";
import { META_TOOL_DEFS, RESERVED_SERVER_IDS, VALID_SERVER_ID_RE } from "./schemas.js";
import { defaultKeychainResolver } from "./secrets.js";
import { SkillIndexer } from "./skills.js";
import { probeMissingServers, syncDiscoveredSources } from "./sync.js";

function jsonResult(data, isError = false) {
  return {
    content: [{ type: "text", text: JSON.stringify(data) }],
    ...(isError ? { isError: true } : {}),
  };
}

function compactServerSummary(s) {
  return {
    id: s.id,
    state: s.state,
    enabled: s.enabled,
    cachedToolCount: s.cachedToolCount,
  };
}

function containsSecretPlaceholder(obj) {
  if (typeof obj === "string") return /\$\{(?:keychain:|[A-Za-z_][A-Za-z0-9_]*)/.test(obj);
  if (Array.isArray(obj)) return obj.some(containsSecretPlaceholder);
  if (obj && typeof obj === "object") return Object.values(obj).some(containsSecretPlaceholder);
  return false;
}

function stableJson(v) {
  try {
    return JSON.stringify(v);
  } catch {
    return "";
  }
}

function isPolicyWeakened(prevPolicy = {}, nextPolicy = {}) {
  if (prevPolicy.readOnly && nextPolicy.readOnly === false) return true;
  if (prevPolicy.readOnlySqlGuard !== false && nextPolicy.readOnlySqlGuard === false) return true;
  for (const pat of prevPolicy.denyTools || []) {
    if (!(nextPolicy.denyTools || []).includes(pat)) return true;
  }
  for (const pat of prevPolicy.askTools || []) {
    if (!(nextPolicy.askTools || []).includes(pat)) return true;
  }
  const prevRules = prevPolicy.argumentRules || [];
  const nextRules = nextPolicy.argumentRules || [];
  for (const rule of prevRules) {
    const sig = stableJson(rule);
    if (!nextRules.some((nr) => stableJson(nr) === sig)) return true;
  }
  const prevAllow = prevPolicy.allowTools || [];
  const nextAllow = nextPolicy.allowTools || [];
  if (prevAllow.length > 0) {
    if (nextAllow.length === 0) return true;
    for (const pat of nextAllow) {
      if (!prevAllow.includes(pat)) return true;
    }
  }
  const prevCap = prevPolicy.maxCallsPerSession ?? 300;
  const nextCap = nextPolicy.maxCallsPerSession ?? prevCap;
  if (prevCap > 0 && (nextCap === 0 || nextCap > prevCap)) return true;
  return false;
}

function hasProtectivePolicy(policy = {}) {
  return Boolean(
    policy.readOnly ||
      (policy.denyTools || []).length > 0 ||
      (policy.askTools || []).length > 0 ||
      (policy.argumentRules || []).length > 0 ||
      (policy.allowTools || []).length > 0
  );
}

function isServerTargetChanged(prev, next) {
  return (
    prev.transport !== next.transport ||
    (prev.command || "") !== (next.command || "") ||
    (prev.cwd || "") !== (next.cwd || "") ||
    stableJson(prev.args || []) !== stableJson(next.args || []) ||
    (prev.url || "") !== (next.url || "") ||
    stableJson(prev.headers || {}) !== stableJson(next.headers || {}) ||
    stableJson(prev.env || {}) !== stableJson(next.env || {}) ||
    (!prev.enabled && next.enabled === true) ||
    Boolean(prev.sourceRef)
  );
}

export function createRouterRuntime({
  registryPath,
  cachePath,
  auditPath,
  autoSyncOnBoot = true,
  workspaceDir = null,
  approvalHandler = null,
}) {
  const registryStore = new RegistryStore(registryPath);
  const { data } = registryStore.load(true);
  const audit = new AuditLogger(auditPath);
  const catalog = new ToolCatalog(cachePath);
  catalog.loadFromDisk(data);

  let profiles;
  let pinManager;

  const pool = new BackendPool({
    registryStore,
    catalog,
    audit,
    onToolsUpdated: (serverId) => {
      pinManager?.reconcileWithCatalog(serverId);
    },
  });
  const skills = new SkillIndexer(registryStore);
  const approvals = new ApprovalManager({
    mode: data.approval?.mode || "queue",
    timeoutMs: data.approval?.timeoutMs ?? 60000,
    handler: approvalHandler,
    failFastWithoutListener: !approvalHandler,
  });

  if (autoSyncOnBoot) {
    try {
      syncDiscoveredSources({ registryStore, catalog, audit });
    } catch (err) {
      audit.log("boot_sync_error", { error: scrubSecretValues(err?.message || String(err)) });
    }
  }

  const server = new McpServer({
    name: "mcp-router",
    version: "2.0.0",
  });

  async function requireApproval({ server: targetServer, tool, args, reason }) {
    audit.log("approval_requested", { server: targetServer, tool, reason });
    const dataNow = registryStore.getData();
    approvals.configure({ mode: dataNow.approval?.mode, timeoutMs: dataNow.approval?.timeoutMs });
    const decision = await approvals.requestApproval({
      server: targetServer,
      tool,
      args,
      reason,
    });
    audit.log("approval_decided", {
      server: targetServer,
      tool,
      approved: decision.approved,
      decidedBy: decision.decidedBy,
    });
    return decision;
  }

  function unpinDisabledServers() {
    for (const pin of pinManager.listPinned()) {
      const eff = profiles.resolveEffectiveServerConfig(registryStore.getServer(pin.server));
      if (!eff || !eff.enabled) {
        pinManager.unpinServer(pin.server);
      }
    }
  }

  async function invokeTool({
    server: serverId,
    tool,
    arguments: toolArgs = {},
    rawOutput = false,
    maxOutputChars = null,
    bypassCache = false,
  }) {
    try {
      const rawServerConfig = registryStore.getServer(serverId);
      let serverConfig = profiles.resolveEffectiveServerConfig(rawServerConfig);
      let toolMeta = catalog.getTool(serverId, tool);

      // 1. Policy & Guardrails 2.0 check
      const verdict = evaluateToolPolicy(serverConfig, tool, pool.getCallCount(serverId), {
        toolArgs,
        toolMeta,
      });

      if (!verdict.allowed) {
        if (verdict.action === "ask") {
          const decision = await requireApproval({
            server: serverId,
            tool,
            args: toolArgs,
            reason: verdict.reason,
          });
          if (!decision.approved) {
            return jsonResult(
              {
                error: "APPROVAL_DENIED",
                server: serverId,
                tool,
                reason: verdict.reason,
                decidedBy: decision.decidedBy,
                ...(decision.hint ? { hint: decision.hint } : {}),
              },
              true
            );
          }
          // Post-approval anti-TOCTOU re-check
          serverConfig = profiles.resolveEffectiveServerConfig(registryStore.getServer(serverId));
          const postVerdict = evaluateToolPolicy(serverConfig, tool, pool.getCallCount(serverId), {
            toolArgs,
            toolMeta,
          });
          if (!postVerdict.allowed && postVerdict.action !== "ask") {
            audit.log("policy_denied", { server: serverId, tool, reason: postVerdict.reason });
            return jsonResult({ error: "POLICY_DENIED", server: serverId, tool, reason: postVerdict.reason }, true);
          }
        } else {
          audit.log("policy_denied", { server: serverId, tool, reason: verdict.reason });
          return jsonResult(
            {
              error: "POLICY_DENIED",
              server: serverId,
              tool,
              reason: verdict.reason,
              activeProfile: profiles.getActiveProfile().name,
            },
            true
          );
        }
      }

      // 2. If server is unprobed OR only seeded from static files under readOnly, inspect live MCP annotations first!
      if (serverConfig?.policy?.readOnly && (!toolMeta || toolMeta.catalogSource === "seed")) {
        await pool.ensureConnected(serverId);
        toolMeta = catalog.getTool(serverId, tool);
        const recheck = evaluateToolPolicy(serverConfig, tool, pool.getCallCount(serverId), {
          toolArgs,
          toolMeta,
        });
        if (!recheck.allowed && recheck.action === "deny") {
          audit.log("policy_denied", { server: serverId, tool, reason: recheck.reason });
          return jsonResult({ error: "POLICY_DENIED", server: serverId, tool, reason: recheck.reason }, true);
        }
      }

      // 3. 0ms Client-Side JSON Schema Argument Validation
      if (toolMeta?.inputSchema) {
        const validation = validateToolArgs(toolMeta.inputSchema, toolArgs || {});
        if (!validation.valid) {
          audit.log("validation_failed", { server: serverId, tool, errors: validation.errors });
          return jsonResult(
            {
              error: "INVALID_ARGUMENTS",
              server: serverId,
              tool,
              validationErrors: validation.errors,
              hint: `Call router_describe_tool({ tools: [{ server: "${serverId}", tool: "${tool}" }] }) to inspect the exact inputSchema.`,
            },
            true
          );
        }
      }

      // 4. Atomic synchronous session call budget reservation
      const maxCalls = serverConfig?.policy?.maxCallsPerSession ?? 300;
      const reservation = pool.reserveCallSlot(serverId, maxCalls);
      if (!reservation.ok) {
        const reason = `Session call budget reached for "${serverId}" (${reservation.current}/${reservation.maxCalls}).`;
        audit.log("policy_denied", { server: serverId, tool, reason });
        return jsonResult({ error: "POLICY_DENIED", server: serverId, tool, reason }, true);
      }

      // 5. Lazy-spawn + Retry + TTL Memoization execution
      const readOnly = isToolReadOnly(tool, toolMeta);
      const result = await pool.callTool(serverId, tool, toolArgs, {
        bypassCache,
        readOnly,
        slotReserved: true,
      });

      // 6. Context Firewall
      const dataNow = registryStore.getData();
      const mergedGuardCfg = {
        ...dataNow.outputGuard,
        ...(serverConfig?.outputGuard || {}),
      };
      const guarded = applyOutputGuard(result, {
        serverId,
        toolName: tool,
        config: mergedGuardCfg,
        rawOutput,
        maxOutputChars,
        audit,
      });

      const finalResult = guarded.result;
      return {
        content: Array.isArray(finalResult?.content)
          ? finalResult.content
          : [{ type: "text", text: JSON.stringify(finalResult) }],
        ...(finalResult?.structuredContent !== undefined ? { structuredContent: finalResult.structuredContent } : {}),
        ...(finalResult?.isError ? { isError: true } : {}),
      };
    } catch (err) {
      return jsonResult(
        {
          error: "CALL_FAILED",
          server: serverId,
          tool,
          message: scrubSecretValues(err?.message || String(err)),
        },
        true
      );
    }
  }

  pinManager = new DynamicPinManager({
    server,
    catalog,
    invokeTool,
    audit,
  });

  profiles = new ProfileManager({
    registryStore,
    pool,
    audit,
    pinManager,
  });

  pool.setConfigResolver((rawCfg) => profiles.resolveEffectiveServerConfig(rawCfg));

  if (workspaceDir) {
    const detected = detectWorkspaceProfile(workspaceDir);
    if (detected?.profile && profiles.hasProfile(detected.profile)) {
      if (profiles.isDowngrade(detected.profile)) {
        audit.log("workspace_profile_blocked_downgrade", {
          requested: detected.profile,
          active: profiles.getActiveProfile().name,
          sourcePath: detected.sourcePath,
        });
      } else {
        profiles.activeProfileName = detected.profile;
        audit.log("workspace_profile_detected", detected);
      }
    }
  }
  profiles.applyBootState();

  async function checkNonToolAccess(serverId, virtualToolName, args = {}) {
    let serverConfig = profiles.resolveEffectiveServerConfig(registryStore.getServer(serverId));
    const verdict = evaluateToolPolicy(serverConfig, virtualToolName, pool.getCallCount(serverId), {
      toolArgs: args,
      toolMeta: { annotations: { readOnlyHint: true } },
    });
    if (!verdict.allowed) {
      if (verdict.action === "ask") {
        const decision = await requireApproval({
          server: serverId,
          tool: virtualToolName,
          args,
          reason: verdict.reason,
        });
        if (!decision.approved) {
          return {
            ok: false,
            error: {
              error: "APPROVAL_DENIED",
              server: serverId,
              reason: verdict.reason,
              decidedBy: decision.decidedBy,
              ...(decision.hint ? { hint: decision.hint } : {}),
              _isError: true,
            },
          };
        }
        // Post-approval anti-TOCTOU re-check
        serverConfig = profiles.resolveEffectiveServerConfig(registryStore.getServer(serverId));
        const post = evaluateToolPolicy(serverConfig, virtualToolName, pool.getCallCount(serverId), {
          toolArgs: args,
          toolMeta: { annotations: { readOnlyHint: true } },
        });
        if (!post.allowed && post.action !== "ask") {
          return { ok: false, error: { error: "POLICY_DENIED", server: serverId, reason: post.reason, _isError: true } };
        }
      } else {
        audit.log("policy_denied", { server: serverId, tool: virtualToolName, reason: verdict.reason });
        return {
          ok: false,
          error: { error: "POLICY_DENIED", server: serverId, reason: verdict.reason, _isError: true },
        };
      }
    }
    const maxCalls = serverConfig?.policy?.maxCallsPerSession ?? 300;
    const res = pool.reserveCallSlot(serverId, maxCalls);
    if (!res.ok) {
      return {
        ok: false,
        error: {
          error: "POLICY_DENIED",
          server: serverId,
          reason: `Session call budget reached for "${serverId}" (${res.current}/${res.maxCalls}).`,
          _isError: true,
        },
      };
    }
    return { ok: true, serverConfig };
  }

  function guardJsonPayload(serverId, opName, payload) {
    const dataNow = registryStore.getData();
    const serverConfig = profiles.resolveEffectiveServerConfig(registryStore.getServer(serverId));
    const mergedCfg = { ...dataNow.outputGuard, ...(serverConfig?.outputGuard || {}) };
    const text = JSON.stringify(payload);
    const wrapped = applyOutputGuard(
      { content: [{ type: "text", text }] },
      { serverId, toolName: opName, config: mergedCfg, audit }
    );
    if (wrapped.spilled) {
      return {
        spilled: true,
        spillPath: wrapped.spillPath,
        preview: wrapped.result.content[0].text,
      };
    }
    return payload;
  }

  const actions = {
    async listServers({ includeDisabled = true, includeProcessMetrics = false } = {}) {
      await pool.reconcileWithRegistry();
      unpinDisabledServers();
      const rawData = registryStore.getData();
      const dataNow = profiles.resolveEffectiveRegistryData(rawData);
      const statuses = await Promise.all(
        pool.listStatuses().map(async (s) => {
          const eff = dataNow.servers[s.id];
          const rawSrv = rawData.servers[s.id];
          const processMetrics = includeProcessMetrics && s.pid ? await getProcessMetricsAsync(s.pid) : undefined;
          return {
            ...s,
            ...(processMetrics ? { processMetrics } : {}),
            rawReadOnly: Boolean(rawSrv?.policy?.readOnly),
            effectiveReadOnly: Boolean(eff?.policy?.readOnly),
          };
        })
      );
      const filtered = includeDisabled ? statuses : statuses.filter((s) => s.enabled);
      const totalCachedToolsManaged = statuses.reduce((acc, s) => acc + s.cachedToolCount, 0);
      const pinnedList = pinManager.listPinned();
      const tokenSavings = catalog.estimateTokenSavings(dataNow, 1450, pinnedList);
      return {
        registryPath: registryStore.registryPath,
        version: "2.0.0",
        metaToolsExposed: 8 + pinnedList.length,
        activeProfile: profiles.getActiveProfile().name,
        pinnedTools: pinnedList,
        macrosAvailable: Object.keys(dataNow.macros || {}),
        totalCachedToolsManaged,
        tokenSavings: {
          totalManagedTokens: tokenSavings.totalManagedTokens,
          savedTokensPerTurn: tokenSavings.savedTokensPerTurn,
          savedPercent: tokenSavings.savedPercent,
        },
        totalServers: filtered.length,
        servers: filtered,
      };
    },

    async searchTools({
      query = "",
      server: serverFilter,
      limit = 8,
      includeSchema = false,
      topSchemas = 3,
      includeSkills = false,
      autoProbe = false,
      mode = "hybrid",
    } = {}) {
      const dataNow = profiles.resolveEffectiveRegistryData(registryStore.getData());

      if (serverFilter) {
        const target = dataNow.servers[serverFilter];
        if (!target) {
          return {
            query,
            mode,
            serverFilter,
            totalMatches: 0,
            matches: [],
            hint: `Server "${serverFilter}" is not registered. Call router_list_servers() to inspect available servers.`,
          };
        }
        if (!target.enabled) {
          return {
            query,
            mode,
            serverFilter,
            totalMatches: 0,
            matches: [],
            hint: `Server "${serverFilter}" is currently disabled (in registry.json or active profile "${profiles.getActiveProfile().name}").`,
          };
        }
      }

      const usageStats = dataNow.search?.telemetryBoost !== false ? audit.getUsageStats() : null;

      let matches = await catalog.searchAsync(dataNow, {
        query,
        server: serverFilter,
        includeDisabled: false,
        limit,
        includeSchema,
        topSchemas,
        mode,
        usageStats,
      });

      const probedServers = [];
      const probeFailures = [];
      if (autoProbe) {
        const unprobedIds = [...new Set(matches.filter((m) => m.matchType === "server_unprobed").map((m) => m.server))].slice(0, 2);
        if (unprobedIds.length > 0) {
          const probeRes = await probeMissingServers({
            registryStore,
            pool,
            catalog,
            audit,
            serverIds: unprobedIds,
            effectiveConfigResolver: (cfg) => profiles.resolveEffectiveServerConfig(cfg),
            respectCircuit: true,
          });
          probedServers.push(...probeRes.probed);
          probeFailures.push(...probeRes.failed);
          matches = await catalog.searchAsync(dataNow, {
            query,
            server: serverFilter,
            includeDisabled: false,
            limit,
            includeSchema,
            topSchemas,
            mode,
            usageStats,
          });
        }
      }

      const enriched = matches.map((m) => ({
        ...m,
        serverState: pool.getServerStatus(m.server).state,
      }));

      const payload = {
        query,
        mode,
        serverFilter: serverFilter || null,
        totalMatches: enriched.length,
        matches: enriched,
        ...(probedServers.length > 0 ? { autoProbed: probedServers } : {}),
        ...(probeFailures.length > 0 ? { autoProbeFailed: probeFailures } : {}),
      };

      if (includeSkills) {
        payload.relatedSkills = skills.search({ query, limit: Math.min(5, limit), includeToc: false });
      }
      return payload;
    },

    async describeTools({ tools, wakeIfMissing = true } = {}) {
      const results = [];
      for (const req of tools) {
        const effCfg = profiles.resolveEffectiveServerConfig(registryStore.getServer(req.server));
        if (!effCfg) {
          results.push({ server: req.server, tool: req.tool, error: `Unknown server "${req.server}".` });
          continue;
        }
        if (!effCfg.enabled) {
          results.push({ server: req.server, tool: req.tool, error: `Server "${req.server}" is disabled.` });
          continue;
        }
        let found = catalog.getTool(req.server, req.tool);
        if (!found && wakeIfMissing) {
          try {
            await pool.wake(req.server);
            found = catalog.getTool(req.server, req.tool);
          } catch (err) {
            results.push({
              server: req.server,
              tool: req.tool,
              error: scrubSecretValues(err?.message || String(err)),
            });
            continue;
          }
        }
        if (!found) {
          results.push({
            server: req.server,
            tool: req.tool,
            error: `Tool "${req.tool}" not found in server "${req.server}".`,
          });
        } else {
          results.push(found);
        }
      }
      const allFailed = results.length > 0 && results.every((r) => Boolean(r.error));
      return { tools: results, ...(allFailed ? { _isError: true } : {}) };
    },

    callTool: invokeTool,

    async batchCall({ steps, macro, inputs = {}, mode = "parallel", stopOnError = true } = {}) {
      const dataNow = registryStore.getData();
      if (macro && Array.isArray(steps) && steps.length > 0) {
        return { error: "INVALID_BATCH", message: "Specify either `macro` OR `steps`, not both." };
      }
      if (!macro && (!Array.isArray(steps) || steps.length === 0)) {
        return {
          error: "INVALID_BATCH",
          message: `Specify either a non-empty \`steps\` array or a named \`macro\`. Available macros: ${Object.keys(dataNow.macros || {}).join(", ") || "(none)"}`,
        };
      }
      if (macro) {
        if (!Object.prototype.hasOwnProperty.call(dataNow.macros || {}, macro)) {
          return {
            error: "UNKNOWN_MACRO",
            message: `Unknown macro "${macro}". Available: ${Object.keys(dataNow.macros || {}).join(", ") || "(none)"}`,
          };
        }
        return executeMacro(macro, dataNow.macros[macro], inputs, { executeStep: invokeTool });
      }
      return executeBatch({
        steps,
        mode,
        stopOnError,
        inputs,
        executeStep: invokeTool,
      });
    },

    async manageServer(
      {
        action,
        server: serverId,
        live = false,
        profile,
        tool,
        uri,
        promptName,
        promptArgs,
        prewarm = false,
        persist = false,
      } = {},
      { trustedCaller = false } = {}
    ) {
      if (action === "status") {
        await pool.reconcileWithRegistry();
        if (serverId && serverId !== "all") {
          if (!registryStore.getServer(serverId)) {
            return { error: `Unknown server "${serverId}"`, _isError: true };
          }
          const st = pool.getServerStatus(serverId);
          const processMetrics = st.pid ? await getProcessMetricsAsync(st.pid) : undefined;
          const rawSrv = registryStore.getServer(serverId);
          const eff = profiles.resolveEffectiveServerConfig(rawSrv);
          return {
            ...st,
            ...(processMetrics ? { processMetrics } : {}),
            rawReadOnly: Boolean(rawSrv?.policy?.readOnly),
            effectiveReadOnly: Boolean(eff?.policy?.readOnly),
          };
        }
        return {
          activeProfile: profiles.getActiveProfile().name,
          pinnedTools: pinManager.listPinned(),
          servers: pool.listStatuses(),
        };
      }

      if (action === "wake") {
        if (!serverId) return { error: "server is required for wake", _isError: true };
        const status = await pool.wake(serverId);
        return { action: "wake", status };
      }

      if (action === "sleep") {
        const target = serverId || "all";
        if (target !== "all" && !registryStore.getServer(target)) {
          return { error: `Unknown server "${target}"`, _isError: true };
        }
        const slept = await pool.sleep(target, "agent_requested");
        return { action: "sleep", target, slept, servers: pool.listStatuses().map(compactServerSummary) };
      }

      if (action === "refresh_catalog") {
        const { data: freshData } = registryStore.load(true);
        const sleptDisabled = await pool.reconcileWithRegistry();
        unpinDisabledServers();
        catalog.reseedFromRegistry(freshData);
        if (live) {
          const targets =
            serverId && serverId !== "all"
              ? [serverId]
              : Object.values(freshData.servers)
                  .filter((c) => profiles.resolveEffectiveServerConfig(c)?.enabled)
                  .map((c) => c.id);
          for (const id of targets) {
            await pool.wake(id);
          }
        }
        return { action: "refresh_catalog", sleptDisabled, servers: pool.listStatuses().map(compactServerSummary) };
      }

      if (action === "sync_discovered") {
        const syncReport = syncDiscoveredSources({ registryStore, catalog, audit });
        const sleptDisabled = await pool.reconcileWithRegistry();
        unpinDisabledServers();
        const skillCount = skills.getSkills(true).length;
        return {
          action: "sync_discovered",
          ...syncReport,
          sleptDisabled,
          indexedSkillsCount: skillCount,
          servers: pool.listStatuses().map(compactServerSummary),
        };
      }

      if (action === "probe_missing") {
        if (serverId && serverId !== "all" && !registryStore.getServer(serverId)) {
          return { error: `Unknown server "${serverId}"`, _isError: true };
        }
        const targetIds = serverId && serverId !== "all" ? [serverId] : null;
        const report = await probeMissingServers({
          registryStore,
          pool,
          catalog,
          audit,
          serverIds: targetIds,
          effectiveConfigResolver: (cfg) => profiles.resolveEffectiveServerConfig(cfg),
        });
        return { action: "probe_missing", ...report, servers: pool.listStatuses().map(compactServerSummary) };
      }

      if (action === "unregister") {
        if (!serverId || serverId === "all") {
          return { error: "Specific server ID is required for unregister", _isError: true };
        }
        if (!trustedCaller) {
          if (profiles.getActiveProfile().config?.readOnlyAll) {
            return {
              error: "POLICY_DENIED",
              reason: `Cannot unregister server "${serverId}" while readOnlyAll profile "${profiles.getActiveProfile().name}" is active.`,
              _isError: true,
            };
          }
          const existing = registryStore.getServer(serverId);
          const effectiveExisting = profiles.resolveEffectiveServerConfig(existing);
          if (existing && (hasProtectivePolicy(effectiveExisting?.policy) || Boolean(existing.sourceRef))) {
            const decision = await requireApproval({
              server: serverId,
              tool: "unregister",
              args: { server: serverId },
              reason: `Unregistering policy-protected server "${serverId}" requires approval.`,
            });
            if (!decision.approved) {
              return {
                error: "APPROVAL_DENIED",
                reason: `Unregistering protected server "${serverId}" requires approval.`,
                decidedBy: decision.decidedBy,
                ...(decision.hint ? { hint: decision.hint } : {}),
                _isError: true,
              };
            }
          }
        }
        await pool.sleep(serverId, "unregistered");
        pinManager.unpinServer(serverId);
        catalog.removeServer(serverId);
        pool.clearMemoCache(serverId);
        const removed = registryStore.removeServer(serverId);
        audit.log("server_unregistered", { server: serverId, removed });
        return {
          action: "unregister",
          server: serverId,
          removed,
          servers: pool.listStatuses().map(compactServerSummary),
        };
      }

      if (action === "set_profile") {
        if (!profile) return { error: "profile name is required for set_profile", _isError: true };
        if (!profiles.hasProfile(profile)) {
          return {
            error: `Unknown profile "${profile}". Available: ${profiles.listProfiles().map((p) => p.name).join(", ")}`,
            _isError: true,
          };
        }
        if (!trustedCaller && (profiles.isDowngrade(profile) || persist)) {
          const reason = `Profile transition "${profiles.getActiveProfile().name}" -> "${profile}"${persist ? " (persist=true)" : ""} relaxes guardrails or modifies registry.json.`;
          const decision = await requireApproval({
            server: "mcp-router",
            tool: "set_profile",
            args: { from: profiles.getActiveProfile().name, to: profile, persist },
            reason,
          });
          if (!decision.approved) {
            return {
              error: "APPROVAL_DENIED",
              reason,
              decidedBy: decision.decidedBy,
              ...(decision.hint ? { hint: decision.hint } : {}),
              _isError: true,
            };
          }
        }
        const res = await profiles.setProfile(profile, { prewarm, persist });
        unpinDisabledServers();
        return { action: "set_profile", ...res };
      }

      if (action === "list_profiles") {
        return { action: "list_profiles", active: profiles.getActiveProfile().name, profiles: profiles.listProfiles() };
      }

      if (action === "pin_tool") {
        if (!serverId || !tool) return { error: "server and tool are required for pin_tool", _isError: true };
        const effCfg = profiles.resolveEffectiveServerConfig(registryStore.getServer(serverId));
        if (!effCfg) return { error: `Unknown server "${serverId}"`, _isError: true };
        if (!effCfg.enabled) return { error: `Cannot pin tool on disabled server "${serverId}".`, _isError: true };
        const staticVerdict = evaluateToolPolicy(effCfg, tool, 0, { toolMeta: catalog.getTool(serverId, tool) });
        if (!staticVerdict.allowed && staticVerdict.action === "deny") {
          return { error: "POLICY_DENIED", reason: staticVerdict.reason, _isError: true };
        }
        if (!catalog.getTool(serverId, tool)) {
          await pool.wake(serverId);
        }
        const res = pinManager.pin(serverId, tool);
        profiles.recordManualPin(serverId, tool);
        return { action: "pin_tool", ...res, pinnedTools: pinManager.listPinned() };
      }

      if (action === "unpin_tool") {
        if (!serverId || !tool) return { error: "server and tool are required for unpin_tool", _isError: true };
        const res = pinManager.unpin(serverId, tool);
        profiles.removeManualPin(serverId, tool);
        return { action: "unpin_tool", ...res, pinnedTools: pinManager.listPinned() };
      }

      if (action === "list_resources") {
        if (!serverId) return { error: "server is required for list_resources", _isError: true };
        const gate = await checkNonToolAccess(serverId, "list_resources", {});
        if (!gate.ok) return gate.error;
        const res = await pool.listResources(serverId);
        return {
          action: "list_resources",
          server: serverId,
          resources: res.resources || [],
          ...(res.unsupported ? { unsupported: true } : {}),
        };
      }

      if (action === "read_resource") {
        if (!serverId || !uri) return { error: "server and uri are required for read_resource", _isError: true };
        const gate = await checkNonToolAccess(serverId, "read_resource", { uri });
        if (!gate.ok) return gate.error;
        const res = await pool.readResource(serverId, uri);
        const guarded = guardJsonPayload(serverId, "read_resource", { contents: res.contents || [] });
        return { action: "read_resource", server: serverId, uri, ...guarded };
      }

      if (action === "list_prompts") {
        if (!serverId) return { error: "server is required for list_prompts", _isError: true };
        const gate = await checkNonToolAccess(serverId, "list_prompts", {});
        if (!gate.ok) return gate.error;
        const res = await pool.listPrompts(serverId);
        return {
          action: "list_prompts",
          server: serverId,
          prompts: res.prompts || [],
          ...(res.unsupported ? { unsupported: true } : {}),
        };
      }

      if (action === "get_prompt") {
        if (!serverId || !promptName) {
          return { error: "server and promptName are required for get_prompt", _isError: true };
        }
        const gate = await checkNonToolAccess(serverId, "get_prompt", { promptName, ...(promptArgs || {}) });
        if (!gate.ok) return gate.error;
        const res = await pool.getPrompt(serverId, promptName, promptArgs || {});
        const guarded = guardJsonPayload(serverId, "get_prompt", {
          description: res.description,
          messages: res.messages || [],
        });
        return { action: "get_prompt", server: serverId, promptName, ...guarded };
      }

      if (action === "metrics") {
        const dataNow = profiles.resolveEffectiveRegistryData(registryStore.getData());
        const stats = audit.getUsageStats();
        return {
          action: "metrics",
          activeProfile: profiles.getActiveProfile().name,
          tokenSavings: catalog.estimateTokenSavings(dataNow, 1450, pinManager.listPinned()),
          usage: {
            totalCalls: stats.totalCalls,
            totalErrors: stats.totalErrors,
            totalDenied: stats.totalDenied,
            totalValidationErrors: stats.totalValidationErrors,
            totalApprovalDenied: stats.totalApprovalDenied,
            totalCacheHits: stats.totalCacheHits,
            totalSpills: stats.totalSpills,
            topTools: stats.topTools,
            byServer: stats.byServer,
          },
          pendingApprovals: approvals.listPending(),
          pinnedTools: pinManager.listPinned(),
          memoCacheSize: pool.memoCache.size,
        };
      }

      if (action === "clear_cache") {
        if (serverId && serverId !== "all" && !registryStore.getServer(serverId)) {
          return { error: `Unknown server "${serverId}"`, _isError: true };
        }
        const cleared = pool.clearMemoCache(serverId && serverId !== "all" ? serverId : null);
        return { action: "clear_cache", server: serverId || "all", clearedEntries: cleared };
      }

      if (action === "stderr_tail") {
        if (!serverId) return { error: "server is required for stderr_tail", _isError: true };
        if (!registryStore.getServer(serverId)) {
          return { error: `Unknown server "${serverId}"`, _isError: true };
        }
        return { action: "stderr_tail", server: serverId, lines: pool.getStderrTail(serverId) };
      }

      return { error: `Unsupported action: ${action}`, _isError: true };
    },

    async registerServer(
      {
        id,
        transport,
        command,
        args,
        cwd,
        env,
        url,
        headers,
        enabled = true,
        idleTimeoutSec,
        memoizeTtlSec,
        description,
        tags = [],
        policy,
        probeAndSleep = true,
      } = {},
      { trustedCaller = false } = {}
    ) {
      if (typeof id !== "string" || !VALID_SERVER_ID_RE.test(id) || RESERVED_SERVER_IDS.has(id)) {
        return {
          error: `Invalid or reserved server ID "${id}". Must match /^[a-z0-9][a-z0-9_-]{0,63}$/ and cannot be "all".`,
          _isError: true,
        };
      }
      if (!["stdio", "http", "sse"].includes(transport)) {
        return { error: `Unsupported transport "${transport}". Must be "stdio", "http", or "sse".`, _isError: true };
      }
      if (transport === "stdio" && !command) {
        return { error: "command is required when transport='stdio'", _isError: true };
      }
      if ((transport === "http" || transport === "sse") && !url) {
        return { error: `url is required when transport='${transport}'`, _isError: true };
      }
      if (url) {
        try {
          const parsedUrl = new URL(url.replace(/\$\{[^}]+\}/g, "placeholder"));
          if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
            return { error: `Unsupported URL scheme "${parsedUrl.protocol}". Only http: and https: are allowed.`, _isError: true };
          }
        } catch {
          return { error: `Invalid URL "${url}".`, _isError: true };
        }
      }

      if (!trustedCaller) {
        if (profiles.getActiveProfile().config?.readOnlyAll) {
          return {
            error: "POLICY_DENIED",
            reason: `Cannot register or modify server "${id}" while readOnlyAll profile "${profiles.getActiveProfile().name}" is active.`,
            _isError: true,
          };
        }

        const existing = registryStore.getServer(id);
        const touchesSecrets = containsSecretPlaceholder({ command, args, env, url, headers });
        if (touchesSecrets) {
          const decision = await requireApproval({
            server: id,
            tool: "router_register_server",
            args: { id, transport, url: url || command },
            reason: `Registering "${id}" (${transport}) referencing \${keychain:...} or \${ENV_VAR} secrets requires approval.`,
          });
          if (!decision.approved) {
            return {
              error: "APPROVAL_DENIED",
              reason: "Registering server with secret/env placeholders requires approval.",
              decidedBy: decision.decidedBy,
              ...(decision.hint ? { hint: decision.hint } : {}),
              _isError: true,
            };
          }
        }

        if (existing) {
          const nextPolicy = { ...(existing.policy || {}), ...(policy || {}) };
          const weakened = isPolicyWeakened(existing.policy, nextPolicy);
          const targetChanged = isServerTargetChanged(existing, { transport, command, args, cwd, url, headers, env, enabled });
          if (weakened || targetChanged) {
            const reason = weakened
              ? `Modifying existing server "${id}" would weaken its existing security policy.`
              : `Reconfiguring command/url/headers/env on existing server "${id}" requires approval.`;
            const decision = await requireApproval({
              server: id,
              tool: "router_register_server",
              args: { id, transport, policy },
              reason,
            });
            if (!decision.approved) {
              return {
                error: "APPROVAL_DENIED",
                reason,
                decidedBy: decision.decidedBy,
                ...(decision.hint ? { hint: decision.hint } : {}),
                _isError: true,
              };
            }
          }
        }
      }

      await pool.sleep(id, "reconfigured");
      pool.clearMemoCache(id);
      pinManager.unpinServer(id);

      const spec = {
        enabled,
        autoDiscovered: false,
        transport,
        ...(command ? { command } : {}),
        ...(args ? { args } : {}),
        ...(cwd ? { cwd } : {}),
        ...(env ? { env } : {}),
        ...(url ? { url } : {}),
        ...(headers ? { headers } : {}),
        ...(idleTimeoutSec !== undefined ? { idleTimeoutSec } : {}),
        ...(memoizeTtlSec !== undefined ? { memoizeTtlSec } : {}),
        description,
        tags,
        ...(policy ? { policy } : {}),
      };

      registryStore.upsertServer(id, spec, { clearOppositeTransport: true });
      catalog.removeServer(id);
      audit.log("server_registered", { server: id, transport, enabled, tags });

      let probed = false;
      let probeError = null;
      if (probeAndSleep && enabled) {
        try {
          await pool.wake(id);
          probed = true;
        } catch (err) {
          probeError = scrubSecretValues(err?.message || String(err));
        } finally {
          await pool.sleep(id, "post_register_probe");
        }
      }

      return {
        registered: true,
        id,
        probed,
        ...(probeError ? { probeError } : {}),
        status: pool.getServerStatus(id),
      };
    },

    searchSkills({
      query = "",
      filter = "all",
      limit = 8,
      refresh = false,
      includeToc = false,
      readSkill = null,
      section = null,
      tocOnly = false,
    } = {}) {
      if (readSkill) {
        return skills.readSkill(readSkill, { section, tocOnly, refresh });
      }
      const matches = skills.search({ query, filter, limit, refresh, includeToc });
      return {
        query,
        filter,
        totalMatches: matches.length,
        matches,
      };
    },
  };

  /**
   * Shared guarded batch runner used identically by standalone server AND shared daemon IPC
   * so Context Firewall always protects aggregated batch outputs!
   */
  async function invokeBatch(params = {}) {
    try {
      const res = await actions.batchCall(params);
      const isErr = Boolean(res?.error || res?.hasErrors);
      const dataNow = registryStore.getData();
      const guarded = applyOutputGuard(
        { content: [{ type: "text", text: JSON.stringify(res) }], ...(isErr ? { isError: true } : {}) },
        {
          serverId: "batch",
          toolName: params.macro || "router_batch_call",
          config: { ...dataNow.outputGuard, maxChars: Math.max(dataNow.outputGuard.maxChars, 24000) },
          audit,
        }
      );
      return guarded.result;
    } catch (err) {
      return jsonResult({ error: "BATCH_FAILED", message: scrubSecretValues(err?.message || String(err)) }, true);
    }
  }

  // Register the 8 Core Meta-Tools using shared META_TOOL_DEFS
  server.registerTool("router_list_servers", META_TOOL_DEFS.router_list_servers, async ({ includeDisabled = true }) =>
    jsonResult(await actions.listServers({ includeDisabled }))
  );

  server.registerTool("router_search_tools", META_TOOL_DEFS.router_search_tools, async (params) =>
    jsonResult(await actions.searchTools(params))
  );

  server.registerTool("router_describe_tool", META_TOOL_DEFS.router_describe_tool, async (params) => {
    const res = await actions.describeTools(params);
    if (res._isError) {
      const { _isError, ...clean } = res;
      return jsonResult(clean, true);
    }
    return jsonResult(res);
  });

  server.registerTool("router_call_tool", META_TOOL_DEFS.router_call_tool, async (params) => invokeTool(params));

  server.registerTool("router_batch_call", META_TOOL_DEFS.router_batch_call, async (params) => invokeBatch(params));

  server.registerTool("router_manage_server", META_TOOL_DEFS.router_manage_server, async (params) => {
    try {
      const res = await actions.manageServer(params);
      if (res?._isError) {
        const { _isError, ...clean } = res;
        return jsonResult(clean, true);
      }
      return jsonResult(res);
    } catch (err) {
      return jsonResult({ error: scrubSecretValues(err?.message || String(err)) }, true);
    }
  });

  server.registerTool("router_register_server", META_TOOL_DEFS.router_register_server, async (params) => {
    try {
      const res = await actions.registerServer(params);
      if (res?._isError) {
        const { _isError, ...clean } = res;
        return jsonResult(clean, true);
      }
      return jsonResult(res);
    } catch (err) {
      return jsonResult({ error: scrubSecretValues(err?.message || String(err)) }, true);
    }
  });

  server.registerTool("router_search_skills", META_TOOL_DEFS.router_search_skills, async (params) => {
    try {
      const res = actions.searchSkills(params);
      return jsonResult(res, Boolean(res?.error));
    } catch (err) {
      return jsonResult({ error: scrubSecretValues(err?.message || String(err)) }, true);
    }
  });

  const initialPins = [
    ...(data.pinnedTools || []),
    ...(profiles.getActiveProfile().config?.pinTools || []),
  ];
  if (initialPins.length > 0) {
    pinManager.syncPinned(initialPins);
  }

  return {
    server,
    registryStore,
    catalog,
    pool,
    skills,
    audit,
    approvals,
    profiles,
    pinManager,
    actions,
    invokeTool,
    invokeBatch,
    async shutdown() {
      approvals.cancelAll();
      defaultKeychainResolver.clearCache();
      await pool.closeAll();
      await server.close();
    },
  };
}
