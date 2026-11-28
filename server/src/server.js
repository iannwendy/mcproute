import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { AuditLogger } from "./audit.js";
import { ToolCatalog, validateToolArgs } from "./catalog.js";
import { RegistryStore } from "./config.js";
import { applyOutputGuard } from "./firewall.js";
import { executeBatch, executeMacro } from "./macros.js";
import { DynamicPinManager } from "./pinning.js";
import { ApprovalManager, evaluateToolPolicy, isToolReadOnly } from "./policy.js";
import { BackendPool } from "./pool.js";
import { ProfileManager, detectWorkspaceProfile } from "./profiles.js";
import { SkillIndexer } from "./skills.js";
import { probeMissingServers, syncDiscoveredSources } from "./sync.js";

function jsonResult(data, isError = false) {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
    ...(isError ? { isError: true } : {}),
  };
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
  const pool = new BackendPool({ registryStore, catalog, audit });
  const skills = new SkillIndexer(registryStore);
  const approvals = new ApprovalManager({
    mode: data.approval?.mode || "queue",
    timeoutMs: data.approval?.timeoutMs ?? 60000,
    handler: approvalHandler,
  });

  if (autoSyncOnBoot) {
    try {
      syncDiscoveredSources({ registryStore, catalog, audit });
    } catch (err) {
      audit.log("boot_sync_error", { error: err?.message || String(err) });
    }
  }

  const server = new McpServer({
    name: "mcp-router",
    version: "2.0.0",
  });

  let profiles;
  let pinManager;

  // Unified invocation pipeline shared by router_call_tool, router_batch_call, pinned tools, daemon IPC, and Dashboard
  async function invokeTool({
    server: serverId,
    tool,
    arguments: toolArgs = {},
    rawOutput = false,
    maxOutputChars = null,
    bypassCache = false,
  }) {
    const rawServerConfig = registryStore.getServer(serverId);
    const serverConfig = profiles.resolveEffectiveServerConfig(rawServerConfig);
    const toolMeta = catalog.getTool(serverId, tool);

    // 1. Policy & Guardrails 2.0 check (annotations + SQL guard + argumentRules + askTools)
    const verdict = evaluateToolPolicy(serverConfig, tool, pool.getCallCount(serverId), {
      toolArgs,
      toolMeta,
    });

    if (!verdict.allowed) {
      if (verdict.action === "ask") {
        audit.log("approval_requested", { server: serverId, tool, reason: verdict.reason });
        const dataNow = registryStore.getData();
        approvals.configure({ mode: dataNow.approval?.mode, timeoutMs: dataNow.approval?.timeoutMs });
        const decision = await approvals.requestApproval({
          server: serverId,
          tool,
          args: toolArgs,
          reason: verdict.reason,
        });
        audit.log("approval_decided", {
          server: serverId,
          tool,
          approved: decision.approved,
          decidedBy: decision.decidedBy,
        });
        if (!decision.approved) {
          return jsonResult(
            {
              error: "APPROVAL_DENIED",
              server: serverId,
              tool,
              reason: verdict.reason,
              decidedBy: decision.decidedBy,
            },
            true
          );
        }
      } else {
        audit.log("policy_denied", { server: serverId, tool, reason: verdict.reason });
        return jsonResult(
          {
            error: "POLICY_DENIED",
            server: serverId,
            tool,
            reason: verdict.reason,
          },
          true
        );
      }
    }

    // 2. 0ms Client-Side JSON Schema Argument Validation (before waking sleeping backend!)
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

    // 3. Lazy-spawn + Retry + TTL Memoization execution
    try {
      const readOnly = isToolReadOnly(tool, toolMeta);
      const result = await pool.callTool(serverId, tool, toolArgs, { bypassCache, readOnly });

      // 4. Context Firewall (spill oversized payloads to 0600 file with preview)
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
        ...(finalResult?.isError ? { isError: true } : {}),
      };
    } catch (err) {
      return jsonResult(
        {
          error: "CALL_FAILED",
          server: serverId,
          tool,
          message: err?.message || String(err),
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

  // Auto-detect .mcproute.json workspace profile if provided
  if (workspaceDir) {
    const detected = detectWorkspaceProfile(workspaceDir);
    if (detected?.profile && profiles.getAllProfiles()[detected.profile]) {
      profiles.activeProfileName = detected.profile;
      audit.log("workspace_profile_detected", detected);
    }
  }

  // Reusable engine actions (invoked identically by MCP tools, Daemon IPC, and Control Center Dashboard)
  const actions = {
    async listServers({ includeDisabled = true, includeProcessMetrics = false } = {}) {
      await pool.reconcileWithRegistry();
      const dataNow = registryStore.getData();
      const statuses = pool.listStatuses({ includeProcessMetrics }).map((s) => {
        const eff = profiles.resolveEffectiveServerConfig(dataNow.servers[s.id]);
        return {
          ...s,
          effectiveReadOnly: Boolean(eff?.policy?.readOnly),
        };
      });
      const filtered = includeDisabled ? statuses : statuses.filter((s) => s.enabled);
      const totalCachedToolsManaged = statuses.reduce((acc, s) => acc + s.cachedToolCount, 0);
      const tokenSavings = catalog.estimateTokenSavings(dataNow);
      return {
        registryPath: registryStore.registryPath,
        version: "2.0.0",
        metaToolsExposed: 8,
        activeProfile: profiles.getActiveProfile().name,
        pinnedTools: pinManager.listPinned(),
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
      const dataNow = registryStore.getData();
      const usageStats = dataNow.search?.telemetryBoost !== false ? audit.getUsageStats({ maxEvents: 1000 }) : null;

      let matches = catalog.search(dataNow, {
        query,
        server: serverFilter,
        includeDisabled: false,
        limit,
        includeSchema,
        topSchemas,
        mode,
        usageStats,
      });

      // Optional on-demand auto-probe when search hits unprobed (0-tool) servers
      const probedServers = [];
      if (autoProbe) {
        const unprobedIds = [...new Set(matches.filter((m) => m.matchType === "server_unprobed").map((m) => m.server))].slice(0, 2);
        if (unprobedIds.length > 0) {
          const probeRes = await probeMissingServers({
            registryStore,
            pool,
            catalog,
            audit,
            serverIds: unprobedIds,
          });
          probedServers.push(...probeRes.probed);
          matches = catalog.search(dataNow, {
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
      };

      if (includeSkills && query) {
        payload.relatedSkills = skills.search({ query, limit: Math.min(5, limit), includeToc: false });
      }
      return payload;
    },

    async describeTools({ tools, wakeIfMissing = true } = {}) {
      const results = [];
      for (const req of tools) {
        let found = catalog.getTool(req.server, req.tool);
        if (!found && wakeIfMissing) {
          const cfg = registryStore.getServer(req.server);
          if (cfg?.enabled) {
            try {
              await pool.wake(req.server);
              found = catalog.getTool(req.server, req.tool);
            } catch (err) {
              results.push({
                server: req.server,
                tool: req.tool,
                error: err?.message || String(err),
              });
              continue;
            }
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
      return { tools: results };
    },

    callTool: invokeTool,

    async batchCall({ steps, macro, inputs = {}, mode = "parallel", stopOnError = true } = {}) {
      const dataNow = registryStore.getData();
      if (macro) {
        const macroDef = dataNow.macros?.[macro];
        if (!macroDef) {
          return {
            error: "UNKNOWN_MACRO",
            message: `Unknown macro "${macro}". Available: ${Object.keys(dataNow.macros || {}).join(", ") || "(none)"}`,
          };
        }
        return executeMacro(macro, macroDef, inputs, { executeStep: invokeTool });
      }
      return executeBatch({
        steps,
        mode,
        stopOnError,
        inputs,
        executeStep: invokeTool,
      });
    },

    async manageServer({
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
    } = {}) {
      if (action === "status") {
        if (serverId && serverId !== "all") {
          if (!registryStore.getServer(serverId)) {
            return { error: `Unknown server "${serverId}"`, _isError: true };
          }
          return pool.getServerStatus(serverId, null, { includeProcessMetrics: true });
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
        const slept = await pool.sleep(target, "agent_requested");
        return { action: "sleep", target, slept, servers: pool.listStatuses() };
      }

      if (action === "refresh_catalog") {
        const { data: freshData } = registryStore.load(true);
        const sleptDisabled = await pool.reconcileWithRegistry();
        catalog.reseedFromRegistry(freshData);
        if (live && serverId && serverId !== "all") {
          await pool.wake(serverId);
        }
        return { action: "refresh_catalog", sleptDisabled, servers: pool.listStatuses() };
      }

      if (action === "sync_discovered") {
        const syncReport = syncDiscoveredSources({ registryStore, catalog, audit });
        const sleptDisabled = await pool.reconcileWithRegistry();
        const skillCount = skills.getSkills(true).length;
        return {
          action: "sync_discovered",
          ...syncReport,
          sleptDisabled,
          indexedSkillsCount: skillCount,
          servers: pool.listStatuses(),
        };
      }

      if (action === "probe_missing") {
        const targetIds = serverId && serverId !== "all" ? [serverId] : null;
        const report = await probeMissingServers({ registryStore, pool, catalog, audit, serverIds: targetIds });
        return { action: "probe_missing", ...report, servers: pool.listStatuses() };
      }

      if (action === "unregister") {
        if (!serverId || serverId === "all") {
          return { error: "Specific server ID is required for unregister", _isError: true };
        }
        await pool.sleep(serverId, "unregistered");
        const removed = registryStore.removeServer(serverId);
        audit.log("server_unregistered", { server: serverId, removed });
        return { action: "unregister", server: serverId, removed, servers: pool.listStatuses() };
      }

      if (action === "set_profile") {
        if (!profile) return { error: "profile name is required for set_profile", _isError: true };
        const res = await profiles.setProfile(profile, { prewarm, persist });
        return { action: "set_profile", ...res };
      }

      if (action === "list_profiles") {
        return { action: "list_profiles", active: profiles.getActiveProfile().name, profiles: profiles.listProfiles() };
      }

      if (action === "pin_tool") {
        if (!serverId || !tool) return { error: "server and tool are required for pin_tool", _isError: true };
        if (!catalog.getTool(serverId, tool)) {
          await pool.wake(serverId);
        }
        const res = pinManager.pin(serverId, tool);
        return { action: "pin_tool", ...res, pinnedTools: pinManager.listPinned() };
      }

      if (action === "unpin_tool") {
        if (!serverId || !tool) return { error: "server and tool are required for unpin_tool", _isError: true };
        const res = pinManager.unpin(serverId, tool);
        return { action: "unpin_tool", ...res, pinnedTools: pinManager.listPinned() };
      }

      if (action === "list_resources") {
        if (!serverId) return { error: "server is required for list_resources", _isError: true };
        const res = await pool.listResources(serverId);
        return { action: "list_resources", server: serverId, ...res };
      }

      if (action === "read_resource") {
        if (!serverId || !uri) return { error: "server and uri are required for read_resource", _isError: true };
        const res = await pool.readResource(serverId, uri);
        return { action: "read_resource", server: serverId, uri, ...res };
      }

      if (action === "list_prompts") {
        if (!serverId) return { error: "server is required for list_prompts", _isError: true };
        const res = await pool.listPrompts(serverId);
        return { action: "list_prompts", server: serverId, ...res };
      }

      if (action === "get_prompt") {
        if (!serverId || !promptName) {
          return { error: "server and promptName are required for get_prompt", _isError: true };
        }
        const res = await pool.getPrompt(serverId, promptName, promptArgs || {});
        return { action: "get_prompt", server: serverId, promptName, ...res };
      }

      if (action === "metrics") {
        const dataNow = registryStore.getData();
        const stats = audit.getUsageStats();
        return {
          action: "metrics",
          activeProfile: profiles.getActiveProfile().name,
          tokenSavings: catalog.estimateTokenSavings(dataNow),
          usage: {
            totalCalls: stats.totalCalls,
            totalErrors: stats.totalErrors,
            totalDenied: stats.totalDenied,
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
        const cleared = pool.clearMemoCache(serverId && serverId !== "all" ? serverId : null);
        return { action: "clear_cache", server: serverId || "all", clearedEntries: cleared };
      }

      if (action === "stderr_tail") {
        if (!serverId) return { error: "server is required for stderr_tail", _isError: true };
        return { action: "stderr_tail", server: serverId, lines: pool.getStderrTail(serverId) };
      }

      return { error: `Unsupported action: ${action}`, _isError: true };
    },

    async registerServer({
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
    } = {}) {
      if (transport === "stdio" && !command) {
        return { error: "command is required when transport='stdio'", _isError: true };
      }
      if ((transport === "http" || transport === "sse") && !url) {
        return { error: `url is required when transport='${transport}'`, _isError: true };
      }

      await pool.sleep(id, "reconfigured");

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

      registryStore.upsertServer(id, spec);
      audit.log("server_registered", { server: id, transport, enabled, tags });

      let probed = false;
      let probeError = null;
      if (probeAndSleep && enabled) {
        try {
          await pool.wake(id);
          probed = true;
        } catch (err) {
          probeError = err?.message || String(err);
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
        return skills.readSkill(readSkill, { section, tocOnly });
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

  // --- Register the 8 Core Meta-Tools ---

  // 1. router_list_servers
  server.registerTool(
    "router_list_servers",
    {
      description:
        "List all backend MCP servers, sleeping/running/disabled states, active profile, pinned tools, cached tool counts, policies, and estimated context token savings.",
      inputSchema: {
        includeDisabled: z
          .boolean()
          .optional()
          .describe("Include servers with enabled=false in registry.json (default: true)."),
      },
    },
    async ({ includeDisabled = true }) => jsonResult(await actions.listServers({ includeDisabled }))
  );

  // 2. router_search_tools
  server.registerTool(
    "router_search_tools",
    {
      description:
        "Search tools across sleeping & running MCP backends using hybrid BM25 + bilingual EN/VI synonyms + fuzzy + local semantic ranking (0ms offline). Supports includeSchema=true (1-hop fast path), includeSkills=true (unified tools+skills), and autoProbe=true for 0-tool servers.",
      inputSchema: {
        query: z
          .string()
          .describe("Intent or keywords (EN or VI, e.g., 'electron asar', 'chụp ảnh trang web', 'bigquery sql')."),
        server: z.string().optional().describe("Optional backend server ID to restrict search."),
        limit: z.number().int().min(1).max(25).optional().describe("Max matches to return (default: 8)."),
        includeSchema: z
          .boolean()
          .optional()
          .describe("Inline minified inputSchema for top matches to skip router_describe_tool (default: false)."),
        topSchemas: z
          .number()
          .int()
          .min(1)
          .max(5)
          .optional()
          .describe("How many top results receive inline schemas when includeSchema=true (default: 3)."),
        includeSkills: z
          .boolean()
          .optional()
          .describe("Also return related SKILL.md runbooks alongside tools (default: false)."),
        autoProbe: z
          .boolean()
          .optional()
          .describe("Auto-probe matched servers that have 0 cached tools (default: false)."),
        mode: z
          .enum(["hybrid", "bm25"])
          .optional()
          .describe("Ranking mode: 'hybrid' (BM25 + semantic RRF, default) or pure 'bm25'."),
      },
    },
    async (params) => jsonResult(await actions.searchTools(params))
  );

  // 3. router_describe_tool
  server.registerTool(
    "router_describe_tool",
    {
      description:
        "Fetch full description, MCP annotations, and JSON inputSchema for 1-5 backend MCP tools. Uses cached catalog instantly; optionally wakes server on cache miss.",
      inputSchema: {
        tools: z
          .array(
            z.object({
              server: z.string().describe("Backend server ID."),
              tool: z.string().describe("Exact tool name from router_search_tools."),
            })
          )
          .min(1)
          .max(5)
          .describe("List of 1-5 (server, tool) pairs to inspect."),
        wakeIfMissing: z
          .boolean()
          .optional()
          .describe("Wake the server to fetch live schemas if not in cache (default: true)."),
      },
    },
    async (params) => jsonResult(await actions.describeTools(params))
  );

  // 4. router_call_tool
  server.registerTool(
    "router_call_tool",
    {
      description:
        "Invoke a tool on a backend MCP server. Enforces Guardrails 2.0 (policy/annotations/SQL/arg rules/approval), 0ms schema validation, lazy-spawn with retry/memoization, Context Firewall spill-to-file, and redacted audit logging.",
      inputSchema: {
        server: z.string().describe("Backend server ID."),
        tool: z.string().describe("Exact tool name to call."),
        arguments: z.record(z.any()).optional().describe("JSON arguments matching inputSchema."),
        rawOutput: z
          .boolean()
          .optional()
          .describe("Bypass Context Firewall spill-to-file and return full output inline (default: false)."),
        maxOutputChars: z
          .number()
          .int()
          .min(500)
          .max(200000)
          .optional()
          .describe("Custom Context Firewall max character threshold for this call."),
        bypassCache: z
          .boolean()
          .optional()
          .describe("Bypass read-only TTL memoization cache for fresh live data (default: false)."),
      },
    },
    async (params) => invokeTool(params)
  );

  // 5. router_batch_call
  server.registerTool(
    "router_batch_call",
    {
      description:
        "Execute multiple backend MCP tool calls in parallel or sequentially (with {{steps.0.json.field}} / {{input.x}} piping), OR run a named reusable workflow macro from registry.json. Every step enforces full policy, validation, firewall, and audit.",
      inputSchema: {
        macro: z.string().optional().describe("Named macro from registry.json to execute."),
        inputs: z.record(z.any()).optional().describe("Input variables for {{input.<key>}} template interpolation."),
        mode: z.enum(["parallel", "sequential"]).optional().describe("Execution mode for ad-hoc steps (default: parallel)."),
        stopOnError: z.boolean().optional().describe("Stop sequential execution on first error (default: true)."),
        steps: z
          .array(
            z.object({
              id: z.string().optional(),
              server: z.string(),
              tool: z.string(),
              arguments: z.record(z.any()).optional(),
              rawOutput: z.boolean().optional(),
              bypassCache: z.boolean().optional(),
            })
          )
          .min(1)
          .max(20)
          .optional()
          .describe("Ad-hoc list of 1-20 tool call steps (required unless macro is specified)."),
      },
    },
    async (params) => {
      try {
        const res = await actions.batchCall(params);
        return jsonResult(res, Boolean(res?.error || res?.hasErrors));
      } catch (err) {
        return jsonResult({ error: "BATCH_FAILED", message: err?.message || String(err) }, true);
      }
    }
  );

  // 6. router_manage_server
  server.registerTool(
    "router_manage_server",
    {
      description:
        "Control backend lifecycle & router features: status, wake, sleep, refresh_catalog, sync_discovered, probe_missing, unregister, set_profile, list_profiles, pin_tool, unpin_tool, list_resources, read_resource, list_prompts, get_prompt, metrics, clear_cache, stderr_tail.",
      inputSchema: {
        action: z
          .enum([
            "status",
            "wake",
            "sleep",
            "refresh_catalog",
            "sync_discovered",
            "probe_missing",
            "unregister",
            "set_profile",
            "list_profiles",
            "pin_tool",
            "unpin_tool",
            "list_resources",
            "read_resource",
            "list_prompts",
            "get_prompt",
            "metrics",
            "clear_cache",
            "stderr_tail",
          ])
          .describe("Management action to execute."),
        server: z.string().optional().describe("Target backend server ID (or 'all' for sleep/status/clear_cache)."),
        live: z.boolean().optional().describe("For refresh_catalog: wake server to sync live tool list."),
        profile: z.string().optional().describe("For set_profile: profile name (e.g. 'data-gcp', 'safe-readonly', 'reverse-eng')."),
        prewarm: z.boolean().optional().describe("For set_profile: also pre-warm profile servers (default: false)."),
        persist: z.boolean().optional().describe("For set_profile: save activeProfile to registry.json (default: false)."),
        tool: z.string().optional().describe("For pin_tool / unpin_tool: exact backend tool name."),
        uri: z.string().optional().describe("For read_resource: MCP resource URI."),
        promptName: z.string().optional().describe("For get_prompt: MCP prompt name."),
        promptArgs: z.record(z.string()).optional().describe("For get_prompt: prompt arguments."),
      },
    },
    async (params) => {
      try {
        const res = await actions.manageServer(params);
        const isErr = Boolean(res?._isError);
        if (isErr) {
          const { _isError, ...clean } = res;
          return jsonResult(clean, true);
        }
        return jsonResult(res);
      } catch (err) {
        return jsonResult({ error: err?.message || String(err) }, true);
      }
    }
  );

  // 7. router_register_server
  server.registerTool(
    "router_register_server",
    {
      description:
        "Register or update a backend MCP server (stdio, http, or sse) in registry.json. Set probeAndSleep=true to cache schemas immediately and put it back to sleep.",
      inputSchema: {
        id: z
          .string()
          .regex(/^[a-z0-9][a-z0-9_-]{0,63}$/)
          .describe("Unique lowercase server ID."),
        transport: z.enum(["stdio", "http", "sse"]).describe("MCP transport type."),
        command: z.string().optional().describe("For stdio: executable path."),
        args: z.array(z.string()).optional().describe("For stdio: command arguments."),
        cwd: z.string().optional().describe("For stdio: working directory."),
        env: z.record(z.string()).optional().describe("For stdio: env vars (supports ${ENV_VAR} and ${keychain:svc/acct})."),
        url: z.string().optional().describe("For http/sse: endpoint URL."),
        headers: z.record(z.string()).optional().describe("For http/sse: headers (supports ${ENV_VAR} and ${keychain:svc/acct})."),
        enabled: z.boolean().optional().describe("Whether server can be auto-woken (default: true)."),
        idleTimeoutSec: z.number().min(0).max(86400).optional().describe("Idle seconds before auto-sleep (default: 300)."),
        memoizeTtlSec: z.number().min(0).max(3600).optional().describe("Read-only tool result cache TTL in seconds (default: 0)."),
        description: z.string().describe("Concise 1-2 sentence description."),
        tags: z.array(z.string()).optional().describe("EN/VI search keywords."),
        policy: z
          .object({
            readOnly: z.boolean().optional(),
            readOnlySqlGuard: z.boolean().optional(),
            allowTools: z.array(z.string()).optional(),
            denyTools: z.array(z.string()).optional(),
            askTools: z.array(z.string()).optional(),
            argumentRules: z
              .array(
                z.object({
                  tool: z.string().optional(),
                  arg: z.string().optional(),
                  denyPattern: z.string().optional(),
                  allowPattern: z.string().optional(),
                  action: z.enum(["deny", "ask"]).optional(),
                  reason: z.string().optional(),
                })
              )
              .optional(),
            maxCallsPerSession: z.number().int().min(1).optional(),
          })
          .optional()
          .describe("Guardrails 2.0 policy configuration."),
        probeAndSleep: z.boolean().optional().describe("Wake once to cache schemas then sleep (default: true)."),
      },
    },
    async (params) => {
      const res = await actions.registerServer(params);
      if (res?._isError) {
        const { _isError, ...clean } = res;
        return jsonResult(clean, true);
      }
      return jsonResult(res);
    }
  );

  // 8. router_search_skills
  server.registerTool(
    "router_search_skills",
    {
      description:
        "Search SKILL.md runbooks (frontmatter + headings) across plugins and ~/agent-library/skills with instant file-level mtime detection, OR read a specific skill section/TOC directly without dumping the full file.",
      inputSchema: {
        query: z.string().optional().describe("Keywords or Vietnamese/English intent describing the workflow needed."),
        filter: z.enum(["all", "disabled-plugins", "plugins", "library"]).optional().describe("Scope filter (default: all)."),
        limit: z.number().int().min(1).max(25).optional().describe("Max skills to return (default: 8)."),
        refresh: z.boolean().optional().describe("Force rescan (default: false; file mtime changes auto-detected)."),
        includeToc: z.boolean().optional().describe("Include Markdown headings list per matched skill (default: false)."),
        readSkill: z.string().optional().describe("Exact skill name or path to read directly (returns TOC or section)."),
        section: z.string().optional().describe("When readSkill is set: return only the matching Markdown heading section."),
        tocOnly: z.boolean().optional().describe("When readSkill is set: return only heading TOC and line numbers."),
      },
    },
    async (params) => {
      const res = actions.searchSkills(params);
      return jsonResult(res, Boolean(res?.error));
    }
  );

  // Apply initial pinned tools from registry/profile if already cached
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
    async shutdown() {
      approvals.cancelAll();
      await pool.closeAll();
      await server.close();
    },
  };
}
