# Dynamic MCP & Skill Routing + Auto-Onboarding (`mcproute` v2)

Heavy or specialized MCP servers and niche skills stay asleep outside the default context so conversations remain fast, safe, and clean. Follow these rules automatically in every session:

## 1. On-Demand Tool & Skill Use (8 Meta-Tools)
- **Fast 1-Hop Discovery:** Call `router_search_tools({ query, includeSchema: true, includeSkills: true })` (0ms offline hybrid BM25 + EN/VI synonyms + fuzzy + semantic ranking). Use `autoProbe: true` if a matched server shows `server_unprobed` (0 cached tools).
- **Inspect Exact Schema (if needed):** `router_describe_tool({ tools: [{ server, tool }] })` for full JSON schema & MCP annotations.
- **Execute Safely:** `router_call_tool({ server, tool, arguments })` — enforces Guardrails 2.0 (annotations, dual-dialect SQL guard, argument rules, approval gate), 0ms client-side arg validation, lazy-spawn with LRU cap + retry + TTL memoization, Context Firewall spill-to-file (`rawOutput: true` only when full inline text is required), and scrubbed audit trail.
- **Batch & Macros:** Use `router_batch_call({ mode: "parallel" | "sequential", steps })` or `{ macro, inputs }` to run multiple steps in 1 turn with `{{steps.0.json.field}}` piping.
- **Resources, Prompts, Profiles & Pinning:** Use `router_manage_server` for `sleep`, `wake`, `probe_missing`, `set_profile` (`safe-readonly`, `data-gcp`, `reverse-eng`, `web-debug`, `minimal`), `pin_tool` (0-hop direct tool promotion), `list_resources`/`read_resource`, `list_prompts`/`get_prompt`, and `metrics`.
- **Progressive Skill Reading:** Call `router_search_skills({ query, includeToc: true })`, then pull only the needed heading with `router_search_skills({ readSkill: "<name>", section: "<heading>" })` instead of dumping entire long files.
- **Release RAM when done:** `router_manage_server({ action: "sleep", server })`.

## 2. Mandatory Auto-Onboarding Trigger (Whenever Installing New MCPs or Skills)
Always route new installations through `mcproute` automatically without asking the user to hand-edit `registry.json`:
- **New MCP server:**
  - Only place ultra-light universal MCPs (`<= 5` tools used in most sessions, e.g. `context7`) directly in `~/.gemini/config/mcp_config.json`.
  - For **all other MCP servers (specialized or `> 5` tools — the default)**: install/resolve binary if needed, then call `router_register_server` (or `mcproute add <target>`) with `probeAndSleep: true`, clear description, EN/VI tags, `${keychain:service/account}` or `${ENV_VAR}` secret refs, and safe `policy`. Do **not** leave it enabled in global `mcp_config.json`.
  - If an MCP tool requires Antigravity built-in OAuth (`authProviderType`), keep it packaged as a toggleable plugin and inform the user.
- **New Skill:**
  - Only place universal daily skills in `~/.gemini/config/skills/` or an always-on plugin.
  - For **specialized or heavy skills (the default)**: place in `~/agent-library/skills/<skill-name>/SKILL.md`. `mcproute` auto-detects file-level `mtime` changes instantaneously — confirm with `router_search_skills({ query: "<skill-name>" })`.
- **After disabling any global MCP or plugin:**
  - Call `router_manage_server({ action: "sync_discovered" })` (and `probe_missing` if needed) to link via zero-secret `sourceRef`.
