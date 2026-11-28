---
name: mcp-router
description: >-
  Dynamically discover, inspect, lazy-spawn, batch-execute, pin, auto-register, and sleep backend MCP servers
  (stdio, Streamable HTTP, legacy SSE) and progressively read SKILL.md runbooks across plugins and ~/agent-library/skills
  with Guardrails 2.0, Context Firewall spill-to-file, Work Profiles, Shared Daemon Hub, and Control Center Dashboard.
  Use whenever a task needs tools/skills not directly mounted, OR whenever the user asks to install, add, migrate,
  configure, profile, or disable an MCP server or skill.
---

# `mcproute` v2 — Dynamic MCP Gateway, Shared Hub & Skill OS

`mcproute` keeps heavy MCP servers and niche skills asleep behind **8 lightweight meta-tools**, slashing per-turn context bloat by ~90%+ while adding production guardrails, output spill protection, and multi-agent sharing.

## 1. Fast On-Demand Tool & Skill Flow

1. **1-Hop Unified Discovery:**
   `router_search_tools({ query, includeSchema: true, topSchemas: 3, includeSkills: true })`
   - 0ms offline hybrid ranking: BM25 + Vietnamese accent-folding + EN/VI phrase synonyms + typo fuzzy + local semantic RRF + personal telemetry boost.
   - Zero-blindspot: servers with `0` cached tools surface as `server_unprobed` (pass `autoProbe: true` or call `router_manage_server({ action: "probe_missing" })`).
2. **Exact Schema (on cache miss or complex params):**
   `router_describe_tool({ tools: [{ server, tool }] })`
3. **Protected Execution:**
   `router_call_tool({ server, tool, arguments, rawOutput?, maxOutputChars?, bypassCache? })`
   - Enforces Guardrails 2.0 (MCP `readOnlyHint`/`destructiveHint`, dual-dialect SQL mutation lexer, custom `argumentRules`, `askTools` interactive approval).
   - 0ms client-side JSON Schema argument validation BEFORE waking sleeping servers.
   - Automatic Context Firewall: oversized responses spill scrubbed full text to `0600` files in `~/.mcproute/spill/` and return a clean head+tail preview.
4. **Batch & Workflow Macros:**
   `router_batch_call({ mode: "parallel" | "sequential", steps })` or `{ macro: "<name>", inputs: { ... } }` with `{{steps.0.json.field}}` / `{{input.key}}` piping.
5. **Progressive Skill Reading (No 500-Line Dumps):**
   - Search: `router_search_skills({ query, filter?, includeToc: true })`
   - Read 1 section: `router_search_skills({ readSkill: "<skill-name>", section: "<heading>" })` or `{ readSkill: "<name>", tocOnly: true }`.
6. **Lifecycle, Profiles, Pinning, Resources & Prompts:**
   `router_manage_server({ action: "sleep" | "wake" | "status" | "probe_missing" | "sync_discovered" | "set_profile" | "list_profiles" | "pin_tool" | "unpin_tool" | "list_resources" | "read_resource" | "list_prompts" | "get_prompt" | "metrics" | "clear_cache" | "stderr_tail", ... })`

## 2. Auto-Onboarding New MCPs & Skills

- **MCP Server:** Call `router_register_server` (`transport: "stdio" | "http" | "sse"`, `probeAndSleep: true`, `${keychain:service/account}` or `${ENV_VAR}` secrets, EN/VI tags, Guardrails 2.0 `policy`) — or from terminal run `mcproute add <npm-pkg | url | sse-url | uvx:pkg | docker:img | ./script.js>`.
- **Skill:** Drop `<skill-name>/SKILL.md` into `~/agent-library/skills/` — file-level `mtime` is detected immediately.
- **Sync disabled configs:** `router_manage_server({ action: "sync_discovered" })` ingests disabled global/plugin MCPs via zero-secret `sourceRef`.

## 3. Power-User CLI, Shared Daemon Hub & Control Center

```bash
mcproute status                                      # Live daemon status, tools, skills & token savings
mcproute probe-missing                               # Cache schemas for all 0-tool servers (probe-and-sleep)
mcproute add @modelcontextprotocol/server-postgres --readonly
mcproute migrate                                     # Audit direct-MCP token bloat across AI clients
mcproute migrate --apply --server <key>              # Migrate with automatic 0600 backup & sourceRef
mcproute attach claude-code                          # Share ONE mcprouted hub across Antigravity/Claude/Cursor
mcproute daemon start --dashboard                    # Start shared hub + Control Center (127.0.0.1:4319)
mcproute dashboard                                   # Open Control Center with one-time login code
mcproute daemon plist --install                      # Auto-start mcprouted via macOS LaunchAgent
mcproute profile use data-gcp --persist              # Lock GCP data backends to readOnly + SQL guard
mcproute keychain set mcproute-figma token           # Store secret in macOS Keychain (hidden TTY input)
mcproute approvals list                              # Review/approve pending askTools from terminal
mcproute audit --stats                               # View call counts, cache hit rate, spills & latencies
```
