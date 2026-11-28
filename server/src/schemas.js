import { z } from "zod";

export const VALID_SERVER_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const RESERVED_SERVER_IDS = new Set(["all", "__proto__", "constructor", "prototype"]);

export const POLICY_SCHEMA = z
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
          optional: z.boolean().optional(),
          reason: z.string().optional(),
        })
      )
      .optional(),
    maxCallsPerSession: z.number().int().min(0).optional(),
  })
  .optional()
  .describe("Guardrails 2.0 policy configuration.");

export const META_TOOL_DEFS = {
  router_list_servers: {
    description:
      "List backend MCP servers, sleeping/running/disabled states, active profile, pinned tools, cached tool counts, policies, and estimated context token savings.",
    inputSchema: {
      includeDisabled: z.boolean().optional().describe("Include disabled servers (default: true)."),
    },
  },
  router_search_tools: {
    description:
      "Search tools across sleeping & running MCP backends using hybrid BM25 + bilingual EN/VI synonyms + fuzzy + local semantic ranking (0ms offline). Supports includeSchema=true (1-hop fast path), includeSkills=true (unified tools+skills), and autoProbe=true for 0-tool servers.",
    inputSchema: {
      query: z.string().optional().describe("Intent or keywords (EN/VI). Omit or leave empty to browse."),
      server: z.string().optional().describe("Optional backend server ID filter."),
      limit: z.number().int().min(1).max(25).optional().describe("Max matches (default: 8)."),
      includeSchema: z.boolean().optional().describe("Inline minified inputSchema for top matches (default: false)."),
      topSchemas: z.number().int().min(1).max(5).optional().describe("Top results with inline schemas (default: 3)."),
      includeSkills: z.boolean().optional().describe("Also return related SKILL.md runbooks (default: false)."),
      autoProbe: z.boolean().optional().describe("Auto-probe matched 0-tool servers (default: false)."),
      mode: z.enum(["hybrid", "bm25"]).optional().describe("Ranking mode (default: hybrid)."),
    },
  },
  router_describe_tool: {
    description:
      "Fetch full description, MCP annotations, and JSON inputSchema for 1-5 backend MCP tools. Uses cached catalog instantly; wakes server on cache miss.",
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
      wakeIfMissing: z.boolean().optional().describe("Wake server if not in cache (default: true)."),
    },
  },
  router_call_tool: {
    description:
      "Invoke a backend MCP tool with Guardrails 2.0 (policy/annotations/SQL/arg rules/approval), 0ms schema validation, lazy-spawn with retry/memoization, Context Firewall spill-to-file, and redacted audit logging.",
    inputSchema: {
      server: z.string().describe("Backend server ID."),
      tool: z.string().describe("Exact tool name."),
      arguments: z.record(z.any()).optional().describe("JSON arguments matching inputSchema."),
      rawOutput: z.boolean().optional().describe("Bypass Context Firewall spill-to-file (default: false)."),
      maxOutputChars: z.number().int().min(500).max(200000).optional().describe("Custom max char threshold."),
      bypassCache: z.boolean().optional().describe("Bypass read-only TTL memoization cache (default: false)."),
    },
  },
  router_batch_call: {
    description:
      "Execute multiple backend MCP tool calls in parallel or sequentially (with {{steps.0.json.field}} / {{input.x}} piping), OR run a named workflow macro from registry.json. Every step enforces full policy, validation, firewall, and audit.",
    inputSchema: {
      macro: z.string().optional().describe("Named macro from registry.json."),
      inputs: z.record(z.any()).optional().describe("Input variables for {{input.<key>}} interpolation."),
      mode: z.enum(["parallel", "sequential"]).optional().describe("Execution mode (default: parallel)."),
      stopOnError: z.boolean().optional().describe("Stop sequential run on first error (default: true)."),
      steps: z
        .array(
          z.object({
            id: z.string().optional(),
            server: z.string(),
            tool: z.string(),
            arguments: z.record(z.any()).optional(),
            rawOutput: z.boolean().optional(),
            maxOutputChars: z.number().int().min(500).max(200000).optional(),
            bypassCache: z.boolean().optional(),
          })
        )
        .min(1)
        .max(20)
        .optional()
        .describe("Ad-hoc list of 1-20 steps (required unless macro is specified)."),
    },
  },
  router_manage_server: {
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
      server: z.string().optional().describe("Target backend server ID (or 'all')."),
      live: z.boolean().optional().describe("For refresh_catalog: wake servers to sync live schemas."),
      profile: z.string().optional().describe("For set_profile: profile name."),
      prewarm: z.boolean().optional().describe("For set_profile: pre-warm profile servers (default: false)."),
      persist: z.boolean().optional().describe("For set_profile: persist activeProfile to registry.json."),
      tool: z.string().optional().describe("For pin_tool / unpin_tool: exact tool name."),
      uri: z.string().optional().describe("For read_resource: MCP resource URI."),
      promptName: z.string().optional().describe("For get_prompt: MCP prompt name."),
      promptArgs: z.record(z.string()).optional().describe("For get_prompt: prompt arguments."),
    },
  },
  router_register_server: {
    description:
      "Register or update a backend MCP server (stdio, http, or sse) in registry.json. Set probeAndSleep=true to cache schemas immediately and put it back to sleep.",
    inputSchema: {
      id: z.string().regex(VALID_SERVER_ID_RE).describe("Unique lowercase server ID (cannot be 'all')."),
      transport: z.enum(["stdio", "http", "sse"]).describe("MCP transport type."),
      command: z.string().optional().describe("For stdio: executable path."),
      args: z.array(z.string()).optional().describe("For stdio: command arguments."),
      cwd: z.string().optional().describe("For stdio: working directory."),
      env: z.record(z.string()).optional().describe("For stdio: env vars (${ENV_VAR} / ${keychain:svc/acct})."),
      url: z.string().optional().describe("For http/sse: endpoint URL."),
      headers: z.record(z.string()).optional().describe("For http/sse: headers (${ENV_VAR} / ${keychain:svc/acct})."),
      enabled: z.boolean().optional().describe("Enable auto-wake (default: true)."),
      idleTimeoutSec: z.number().min(0).max(86400).optional().describe("Idle seconds before auto-sleep (default: 300)."),
      memoizeTtlSec: z.number().min(0).max(3600).optional().describe("Read-only result cache TTL in seconds."),
      description: z.string().describe("Concise 1-2 sentence description."),
      tags: z.array(z.string()).optional().describe("EN/VI search keywords."),
      policy: POLICY_SCHEMA,
      probeAndSleep: z.boolean().optional().describe("Wake once to cache schemas then sleep (default: true)."),
    },
  },
  router_search_skills: {
    description:
      "Search SKILL.md runbooks (frontmatter + headings) across plugins and ~/agent-library/skills with instant file-level mtime detection, OR read a specific skill section/TOC directly without dumping the full file.",
    inputSchema: {
      query: z.string().optional().describe("Keywords or EN/VI intent describing the workflow needed."),
      filter: z.enum(["all", "disabled-plugins", "plugins", "library"]).optional().describe("Scope filter (default: all)."),
      limit: z.number().int().min(1).max(25).optional().describe("Max skills to return (default: 8)."),
      refresh: z.boolean().optional().describe("Force rescan (default: false; file mtime changes auto-detected)."),
      includeToc: z.boolean().optional().describe("Include Markdown headings list per matched skill (default: false)."),
      readSkill: z.string().optional().describe("Exact skill name or path to read directly (returns TOC or section)."),
      section: z.string().optional().describe("When readSkill is set: return only the matching Markdown heading section."),
      tocOnly: z.boolean().optional().describe("When readSkill is set: return only heading TOC and line numbers."),
    },
  },
};
