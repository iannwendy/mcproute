import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { AuditLogger } from "./audit.js";
import { ToolCatalog } from "./catalog.js";
import { RegistryStore } from "./config.js";
import { evaluateToolPolicy } from "./policy.js";
import { BackendPool } from "./pool.js";
import { SkillIndexer } from "./skills.js";
import { syncDiscoveredSources } from "./sync.js";

function jsonResult(data, isError = false) {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
    ...(isError ? { isError: true } : {}),
  };
}

export function createRouterRuntime({ registryPath, cachePath, auditPath, autoSyncOnBoot = true }) {
  const registryStore = new RegistryStore(registryPath);
  const { data } = registryStore.load(true);
  const audit = new AuditLogger(auditPath);
  const catalog = new ToolCatalog(cachePath);
  catalog.loadFromDisk(data);
  const pool = new BackendPool({ registryStore, catalog, audit });
  const skills = new SkillIndexer(registryStore);

  if (autoSyncOnBoot) {
    try {
      syncDiscoveredSources({ registryStore, catalog, audit });
    } catch (err) {
      audit.log("boot_sync_error", { error: err?.message || String(err) });
    }
  }

  const server = new McpServer({
    name: "mcp-router",
    version: "1.1.0",
  });

  // 1. List backend MCP servers and their live sleeping/running state
  server.registerTool(
    "router_list_servers",
    {
      description:
        "List all backend MCP servers managed by mcp-router, their capabilities/tags, sleeping or running state, cached tool count, and active policy.",
      inputSchema: {
        includeDisabled: z
          .boolean()
          .optional()
          .describe("Include servers with enabled=false in registry.json (default: true)."),
      },
    },
    async ({ includeDisabled = true }) => {
      await pool.reconcileWithRegistry();
      const statuses = pool.listStatuses();
      const filtered = includeDisabled ? statuses : statuses.filter((s) => s.enabled);
      const totalCachedToolsManaged = statuses.reduce((acc, s) => acc + s.cachedToolCount, 0);
      return jsonResult({
        registryPath: registryStore.registryPath,
        metaToolsExposed: 7,
        totalCachedToolsManaged,
        totalServers: filtered.length,
        servers: filtered,
      });
    }
  );

  // 2. Search across all backend MCP tools (0ms offline search even while servers sleep)
  server.registerTool(
    "router_search_tools",
    {
      description:
        "Search tools across sleeping and running backend MCP servers (e.g., rea, chrome-devtools) using BM25 ranking without waking servers up. Call this before router_describe_tool.",
      inputSchema: {
        query: z
          .string()
          .describe(
            "Intent or keywords describing the capability needed (e.g., 'electron asar', 'chrome network trace', 'decompile apk')."
          ),
        server: z
          .string()
          .optional()
          .describe("Optional backend server ID to restrict search (e.g., 'rea' or 'chrome-devtools')."),
        limit: z
          .number()
          .int()
          .min(1)
          .max(25)
          .optional()
          .describe("Maximum number of tool matches to return (default: 8)."),
      },
    },
    async ({ query, server: serverFilter, limit = 8 }) => {
      const dataNow = registryStore.getData();
      const matches = catalog.search(dataNow, {
        query,
        server: serverFilter,
        includeDisabled: false,
        limit,
      });

      const enriched = matches.map((m) => ({
        ...m,
        serverState: pool.getServerStatus(m.server).state,
      }));

      return jsonResult({
        query,
        serverFilter: serverFilter || null,
        totalMatches: enriched.length,
        matches: enriched,
      });
    }
  );

  // 3. Describe exact JSON inputSchema for selected backend tools
  server.registerTool(
    "router_describe_tool",
    {
      description:
        "Fetch full description and JSON inputSchema for one or more backend MCP tools. Uses cached catalog instantly; optionally wakes server if cache misses.",
      inputSchema: {
        tools: z
          .array(
            z.object({
              server: z.string().describe("Backend server ID (e.g., 'rea')."),
              tool: z.string().describe("Exact tool name from router_search_tools."),
            })
          )
          .min(1)
          .max(5)
          .describe("List of 1-5 (server, tool) pairs to inspect."),
        wakeIfMissing: z
          .boolean()
          .optional()
          .describe("Wake the server to fetch live schemas if the tool is not in cache (default: true)."),
      },
    },
    async ({ tools, wakeIfMissing = true }) => {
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
      return jsonResult({ tools: results });
    }
  );

  // 4. Policy-checked lazy-spawning tool invocation
  server.registerTool(
    "router_call_tool",
    {
      description:
        "Invoke a tool on a backend MCP server. Automatically checks policy, lazy-spawns the server if sleeping, executes the tool, logs sanitized audit trail, and resets idle auto-sleep timer.",
      inputSchema: {
        server: z.string().describe("Backend server ID (e.g., 'rea', 'chrome-devtools')."),
        tool: z.string().describe("Exact tool name to call."),
        arguments: z
          .record(z.any())
          .optional()
          .describe("JSON arguments matching the tool's inputSchema from router_describe_tool."),
      },
    },
    async ({ server: serverId, tool, arguments: toolArgs = {} }) => {
      const serverConfig = registryStore.getServer(serverId);
      const verdict = evaluateToolPolicy(serverConfig, tool, pool.getCallCount(serverId));
      if (!verdict.allowed) {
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

      try {
        const result = await pool.callTool(serverId, tool, toolArgs);
        return {
          content: Array.isArray(result?.content)
            ? result.content
            : [{ type: "text", text: JSON.stringify(result) }],
          ...(result?.isError ? { isError: true } : {}),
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
  );

  // 5. Explicit lifecycle management (wake / sleep / status / refresh_catalog / sync_discovered)
  server.registerTool(
    "router_manage_server",
    {
      description:
        "Control backend MCP server lifecycle: wake, sleep (or 'all'), status, refresh_catalog, or sync_discovered (auto-ingest newly disabled global/plugin MCP servers via sourceRef without duplicating secrets).",
      inputSchema: {
        action: z
          .enum(["status", "wake", "sleep", "refresh_catalog", "sync_discovered", "unregister"])
          .describe("Lifecycle action to run."),
        server: z
          .string()
          .optional()
          .describe("Target backend server ID, or 'all' for sleep/status."),
        live: z
          .boolean()
          .optional()
          .describe("For refresh_catalog: if true and server is specified, wake server to sync live tool list."),
      },
    },
    async ({ action, server: serverId, live = false }) => {
      try {
        if (action === "status") {
          if (serverId && serverId !== "all") {
            if (!registryStore.getServer(serverId)) {
              return jsonResult({ error: `Unknown server "${serverId}"` }, true);
            }
            return jsonResult(pool.getServerStatus(serverId));
          }
          return jsonResult({ servers: pool.listStatuses() });
        }

        if (action === "wake") {
          if (!serverId) return jsonResult({ error: "server is required for wake" }, true);
          const status = await pool.wake(serverId);
          return jsonResult({ action: "wake", status });
        }

        if (action === "sleep") {
          const target = serverId || "all";
          const slept = await pool.sleep(target, "agent_requested");
          return jsonResult({
            action: "sleep",
            target,
            slept,
            servers: pool.listStatuses(),
          });
        }

        if (action === "refresh_catalog") {
          const { data: freshData } = registryStore.load(true);
          const sleptDisabled = await pool.reconcileWithRegistry();
          catalog.reseedFromRegistry(freshData);
          if (live && serverId && serverId !== "all") {
            await pool.wake(serverId);
          }
          return jsonResult({
            action: "refresh_catalog",
            sleptDisabled,
            servers: pool.listStatuses(),
          });
        }

        if (action === "sync_discovered") {
          const syncReport = syncDiscoveredSources({ registryStore, catalog, audit });
          const sleptDisabled = await pool.reconcileWithRegistry();
          const skillCount = skills.getSkills(true).length;
          return jsonResult({
            action: "sync_discovered",
            ...syncReport,
            sleptDisabled,
            indexedSkillsCount: skillCount,
            servers: pool.listStatuses(),
          });
        }

        if (action === "unregister") {
          if (!serverId || serverId === "all") {
            return jsonResult({ error: "Specific server ID is required for unregister" }, true);
          }
          await pool.sleep(serverId, "unregistered");
          const removed = registryStore.removeServer(serverId);
          audit.log("server_unregistered", { server: serverId, removed });
          return jsonResult({
            action: "unregister",
            server: serverId,
            removed,
            servers: pool.listStatuses(),
          });
        }

        return jsonResult({ error: `Unsupported action: ${action}` }, true);
      } catch (err) {
        return jsonResult({ error: err?.message || String(err) }, true);
      }
    }
  );

  // 6. Auto-register or update a backend MCP server in registry.json (with optional probe-and-sleep!)
  server.registerTool(
    "router_register_server",
    {
      description:
        "Register or update a backend MCP server in mcp-router/server/registry.json automatically when installing a new MCP server. Set probeAndSleep=true to wake once, cache all tool schemas for 0ms offline search, and immediately put it back to sleep.",
      inputSchema: {
        id: z
          .string()
          .regex(/^[a-z0-9][a-z0-9_-]{0,63}$/)
          .describe("Unique lowercase server ID (e.g., 'stripe', 'postgres', 'notion')."),
        transport: z.enum(["stdio", "http"]).describe("MCP transport type."),
        command: z.string().optional().describe("For stdio: executable path (prefer absolute path)."),
        args: z.array(z.string()).optional().describe("For stdio: command arguments."),
        cwd: z.string().optional().describe("For stdio: optional working directory."),
        env: z.record(z.string()).optional().describe("For stdio: optional env vars (supports ${ENV_VAR})."),
        url: z.string().optional().describe("For http: Streamable HTTP endpoint URL."),
        headers: z.record(z.string()).optional().describe("For http: headers (prefer ${ENV_VAR} interpolation over literals)."),
        enabled: z.boolean().optional().describe("Whether server can be auto-woken (default: true)."),
        idleTimeoutSec: z.number().min(0).max(86400).optional().describe("Idle seconds before auto-sleep (default: 300)."),
        description: z.string().describe("Clear 1-2 sentence description of what this MCP server does."),
        tags: z.array(z.string()).optional().describe("Search keywords (EN/VI) to boost BM25 discovery."),
        policy: z
          .object({
            readOnly: z.boolean().optional(),
            allowTools: z.array(z.string()).optional(),
            denyTools: z.array(z.string()).optional(),
            maxCallsPerSession: z.number().int().min(1).optional(),
          })
          .optional()
          .describe("Optional access guardrails for this backend."),
        probeAndSleep: z
          .boolean()
          .optional()
          .describe("If true and enabled, wake server once to cache live tool schemas then sleep immediately (default: true)."),
      },
    },
    async ({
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
      description,
      tags = [],
      policy,
      probeAndSleep = true,
    }) => {
      if (transport === "stdio" && !command) {
        return jsonResult({ error: "command is required when transport='stdio'" }, true);
      }
      if (transport === "http" && !url) {
        return jsonResult({ error: "url is required when transport='http'" }, true);
      }

      // If replacing an active server, sleep old instance so next wake uses new config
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

      return jsonResult({
        registered: true,
        id,
        probed,
        ...(probeError ? { probeError } : {}),
        status: pool.getServerStatus(id),
      });
    }
  );

  // 7. Dynamic Skill Search across installed/disabled plugins and external skill libraries (instant mtime invalidation)
  server.registerTool(
    "router_search_skills",
    {
      description:
        "Search SKILL.md runbooks across all installed plugins (including disabled plugins), ~/agent-library/skills, and ~/.agents/skills with automatic instant mtime detection. Returns exact SKILL.md paths so you can read_file them on demand.",
      inputSchema: {
        query: z
          .string()
          .optional()
          .describe(
            "Keywords describing the workflow/domain needed (e.g., 'bigquery optimization', 'reverse engineer', 'vietnam law'). Leave empty to browse."
          ),
        filter: z
          .enum(["all", "disabled-plugins", "plugins", "library"])
          .optional()
          .describe("Scope of skills to search (default: 'all')."),
        limit: z
          .number()
          .int()
          .min(1)
          .max(25)
          .optional()
          .describe("Max skills to return (default: 8)."),
        refresh: z
          .boolean()
          .optional()
          .describe("Force re-scan of skill directories on disk (default: false — mtime changes are auto-detected)."),
      },
    },
    async ({ query = "", filter = "all", limit = 8, refresh = false }) => {
      const matches = skills.search({ query, filter, limit, refresh });
      return jsonResult({
        query,
        filter,
        totalMatches: matches.length,
        matches,
      });
    }
  );

  return {
    server,
    registryStore,
    catalog,
    pool,
    skills,
    audit,
  };
}
