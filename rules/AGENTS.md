# Dynamic MCP & Skill Routing + Auto-Onboarding (`mcp-router`)

Heavy or specialized MCP servers and niche skills stay asleep outside the default context so conversations remain fast and clean. Follow these rules automatically in every session:

## 1. On-Demand Tool & Skill Use
- **Need a specialized MCP tool not directly mounted** (e.g., `rea`, `chrome-devtools`, or any newly onboarded MCP)? Use `mcp-router_router`:
  1. `router_search_tools(query)` (0ms offline BM25 search while backends sleep)
  2. `router_describe_tool(tools)` (load exact JSON schema only for chosen tools)
  3. `router_call_tool(server, tool, arguments)` (policy-checked lazy-spawn + auto idle-sleep)
  4. `router_manage_server(action: "sleep", server)` when finished with a heavy task.
- **Need a specialized workflow/runbook from a disabled plugin or `~/agent-library/skills`**?
  - Call `router_search_skills(query)` to get the exact `SKILL.md` path, then `read_file` it on demand.

## 2. Mandatory Auto-Onboarding Trigger (Whenever Installing New MCPs or Skills)
Because the user relies on you to install new MCP servers and skills, **ALWAYS route new installations through `mcp-router` automatically without asking the user to edit `registry.json` manually**:
- **New MCP server:**
  - Only place ultra-light universal MCPs (`<= 5` tools used in most sessions, e.g. `context7`) directly in `~/.gemini/config/mcp_config.json`.
  - For **all other MCP servers (specialized or `> 5` tools — the default)**: install the package/binary if needed, then immediately call `router_register_server` with `probeAndSleep: true`, a clear description, EN/VI search tags, and appropriate `policy`. Do **not** leave it enabled in global `mcp_config.json`.
  - If an MCP tool requires Antigravity built-in OAuth (`authProviderType`), keep it packaged as a toggleable plugin instead and inform the user.
- **New Skill:**
  - Only place universal daily skills in `~/.gemini/config/skills/` or an always-on plugin.
  - For **specialized, domain-specific, or heavy skills (the default)**: install the skill folder into `~/agent-library/skills/<skill-name>/` (or inside a plugin with `"disabled": true`). `mcp-router` auto-detects new skills instantaneously via directory mtime — confirm with `router_search_skills(query: "<skill-name>")`.
- **After disabling any global MCP or plugin:**
  - Call `router_manage_server(action: "sync_discovered")` so `mcp-router` automatically links it via `sourceRef` (no secret duplication) and refreshes the skill index.
