---
name: mcp-router
description: >-
  Dynamically discover, inspect, lazy-spawn, invoke, auto-register, and sleep backend MCP servers
  (REA, Chrome DevTools, Figma, or newly installed stdio/HTTP MCPs) and auto-discover SKILL.md
  runbooks across plugins and ~/agent-library/skills without bloating default context.
  Use whenever a task needs tools/skills not directly mounted, OR whenever the user asks to
  install, add, configure, or disable an MCP server or skill.
---

# Dynamic MCP & Skill Router (`mcp-router`)

`mcp-router` keeps heavy MCP servers and niche skills asleep out of the default context behind 7 lightweight meta-tools with BM25 search, policy guardrails, idle auto-sleep, sanitized audit logging, and **automatic onboarding** for newly installed MCPs and skills.

## 1. Using Sleeping MCP Tools On Demand

1. `router_search_tools({ query, server?, limit? })` — 0ms offline BM25 search while backends sleep.
2. `router_describe_tool({ tools: [{ server, tool }] })` — fetch exact JSON schema only for the 1–3 tools you will invoke.
3. `router_call_tool({ server, tool, arguments })` — policy check + lazy-spawn + sanitized audit + idle timer reset.
4. `router_manage_server({ action: "sleep", server })` — release RAM/child processes immediately when finished.

## 2. Discovering Skills On Demand (Instant Auto-Index)

Call `router_search_skills({ query, filter?: "all" | "disabled-plugins" | "plugins" | "library" })` and `read_file` the returned `SKILL.md` path. Directory `mtime` changes across `~/.gemini/config/plugins/*/skills/`, `~/agent-library/skills/`, and `~/.agents/skills/` are detected instantaneously with zero manual refresh.

## 3. Auto-Onboarding Workflow (When Installing New MCPs or Skills)

### Installing a New MCP Server
1. Decide placement:
   - Universal ultra-light MCP (`<= 5` tools used almost every session) → global `~/.gemini/config/mcp_config.json`.
   - Everything else (default) → register directly into `mcp-router`.
2. Install the package/binary if needed, resolving absolute paths (`which node` / `which npx`) so non-interactive spawns never miss PATH.
3. Call `router_register_server`:
   - Provide `id`, `transport` (`stdio` or `http`), `command`/`args` or `url`/`headers` (prefer `${ENV_VAR}` over literals), `description`, bilingual `tags`, `policy`, and `probeAndSleep: true`.
   - `probeAndSleep: true` wakes the server once, caches all tool schemas into `catalog-cache.json` for 0ms offline search, and immediately puts it back to sleep.
4. Verify with `router_search_tools({ server: "<id>", query: "" })`.

### Installing a New Specialized Skill
1. Place the skill directory at `~/agent-library/skills/<skill-name>/SKILL.md` (with optional `scripts/`, `references/`).
2. Verify immediate discovery via `router_search_skills({ query: "<skill-name>", filter: "library" })`.

### Syncing Externally Installed / Disabled Plugins & MCPs
Call `router_manage_server({ action: "sync_discovered" })` (also runs automatically on router startup) to ingest newly disabled global `mcp_config.json` servers and disabled plugin MCPs via `sourceRef` (zero secret duplication; servers requiring Antigravity built-in `authProviderType` are safely flagged `enabled: false`).

## 4. CLI Fallback (Outside MCP Calls)

```bash
node ~/.gemini/config/plugins/mcp-router/server/src/cli.js status
node ~/.gemini/config/plugins/mcp-router/server/src/cli.js sync
```
