# mcproute v2.0 — Dynamic MCP Gateway, Shared Daemon Hub, Control Center & Skill OS

A local **MCP Gateway, Shared Daemon Hub, Control Center Web UI, Context Firewall & Skill Indexer** (packaged as an Antigravity plugin and multi-client hub for Claude Code, Claude Desktop, Cursor, and Codex). Keeps hundreds of heavy MCP tools and niche skills **asleep outside default context** behind **8 ultra-lean meta-tools**, slashing per-turn context bloat by ~90%+.

```mermaid
flowchart LR
    A1["Antigravity / Claude / Cursor / Codex"] --> Bridge["Thin Stdio Bridge (8 meta-tools + pinned)"]
    Bridge <--> Daemon["mcprouted Shared Hub (0600 Unix Socket)"]
    UI["Control Center UI (127.0.0.1:4319 + SSE)"] <--> Daemon
    Daemon --> Search["Search 2.0 (BM25 + EN/VI + Fuzzy + Local Vector RRF)"]
    Daemon --> Guard["Guardrails 2.0 (SQL Lexer + Arg Rules + Approval Gate)"]
    Daemon --> Firewall["Context Firewall (Scrubbed 0600 Spill-to-File)"]
    Daemon --> Skills["Skill Indexer (File-mtime + Section Reader)"]
    Guard --> Pool["Self-Healing Pool (LRU Cap + Retry + Circuit Breaker + TTL Memo)"]
    Pool -. "stdio / Streamable HTTP / SSE" .-> Backends["Sleeping MCP Backends (Zero-Secret sourceRef & Keychain)"]
    Daemon --> Audit["Key+Value Redacted audit.jsonl"]
```

## What's New in v2.0

- **8 Meta-Tools + Adaptive 0-Hop Dynamic Pinning:**
  | Meta-Tool | Purpose |
  | :--- | :--- |
  | `router_list_servers` | Live states (`sleeping`/`running`/`disabled`/`circuit_open`), active profile, pinned tools, and **exact context token savings**. |
  | `router_search_tools` | **0ms offline hybrid search** (BM25 + Vietnamese accent-folding + EN/VI phrase synonyms + fuzzy + local vector RRF + telemetry boost), **1-hop `includeSchema: true`**, **unified `includeSkills: true`**, and **zero-blindspot `autoProbe: true`** for 0-tool servers. |
  | `router_describe_tool` | Fetch full `inputSchema` & MCP tool `annotations` for 1–5 tools. |
  | `router_call_tool` | **Guardrails 2.0** + **0ms client-side arg validation** + lazy-spawn with retry/memoization + **Context Firewall spill-to-file**. |
  | `router_batch_call` | Parallel (bounded) or sequential piped (`{{steps.0.json.field}}`, `{{input.x}}`) batch execution & reusable named **Workflow Macros**. |
  | `router_manage_server` | Lifecycle (`wake`/`sleep`/`probe_missing`/`sync_discovered`), **Work Profiles**, **Dynamic Pinning** (`pin_tool`/`unpin_tool`), **MCP Resources & Prompts forwarding**, `metrics`, `clear_cache`, `stderr_tail`. |
  | `router_register_server` | Auto-onboard `stdio`, `http`, or `sse` backends with `probeAndSleep: true` and anti-self-escalation protection. |
  | `router_search_skills` | File-level `mtime` skill indexer (frontmatter + headings) + **progressive `readSkill(section)` / `tocOnly`** reader. |
- **Shared Local Daemon Hub (`mcprouted`):** One `0600` Unix socket daemon with exclusive lockfile and privilege-separated admin token — share warm backend PIDs across Antigravity, Claude Code, Cursor, and Codex with zero duplicate RAM or port conflicts, plus live pinned-tool push sync.
- **Control Center Local Web Dashboard (`127.0.0.1:4319`):** Live SSE topology, RAM/PID metrics, token savings KPIs, 1-click Wake/Sleep/Probe/ReadOnly toggles, Work Profile switcher, Unified Search Playground, Live Audit & Stderr Inspector, Direct MCP Migration Audit, and real-time Interactive Approval Queue — hardened with Host anti-DNS-rebinding, Origin + `X-Mcproute-Csrf` guards, single-use 30s login codes, and per-request CSP script nonces.
- **Guardrails 2.0 & macOS Keychain Vault:**
  - `${keychain:service/account}` resolved via `/usr/bin/security` (stored via `-i` hex stdin — never on `argv` or plaintext JSON).
  - Dual-dialect SQL mutation lexer (blocks ANSI/PostgreSQL `\'`, BigQuery/MySQL `#` comments, `/*!...*/` executable comments, stacked `;`, and DML/DDL while allowing safe quoted literals & scalar functions).
  - Argument-level `denyPattern`/`allowPattern` rules, `askTools` interactive approval queue / macOS native dialog, key+value secret scrubbing across audit logs, stderr, errors, and spill files, and strict child-process `PATH`/env allowlisting.
- **Context Firewall:** Oversized tool/resource/batch responses are scrubbed and spilled to `0600` files in `~/.mcproute/spill/` (auto-pruned by count & TTL) while returning a crisp head+tail preview + file path.
- **Self-Healing Pool & Work Profiles:** LRU `maxRunningServers` eviction, descendant process-tree cleanup, read-only crash auto-retry, HTTP/SSE/stdio circuit breaker, bounded read-only TTL memoization with write invalidation, built-in safety profiles (`safe-readonly`, `data-gcp`, `reverse-eng`, `web-debug`, `minimal`), and `.mcproute.json` workspace profile detection (anti-downgrade).

## Quick Install

Requires **Node.js >= 20**.

```bash
git clone https://github.com/iannwendy/mcproute.git
cd mcproute
chmod +x install.sh
./install.sh            # Standalone plugin mode (+ links ~/.local/bin/mcproute)
./install.sh --daemon   # Shared mcprouted daemon hub mode (recommended for multi-client)
```

## CLI Reference (`mcproute`)

```bash
mcproute status                                      # Live status, servers, cached tools, skills & token savings
mcproute sync                                        # Zero-secret sourceRef auto-sync of disabled MCPs/plugins
mcproute probe-missing [serverId]                    # Probe all 0-tool servers & cache schemas (probe-and-sleep)
mcproute search "chụp ảnh trang web" --skills        # Test hybrid EN/VI tool + skill search
mcproute add @modelcontextprotocol/server-postgres --readonly
mcproute add https://mcp.example.com/v1/sse          # Auto-detects npm, http, sse, uvx:, docker:, local scripts
mcproute migrate                                     # Audit direct-MCP token bloat across Antigravity/Claude/Cursor
mcproute migrate --apply --server <key>              # Migrate with automatic 0600 backup & sourceRef
mcproute attach claude-code                          # Wire mcproute shared bridge into Claude Code / Cursor / Desktop
mcproute profile list                                # List built-in & custom work profiles
mcproute profile use data-gcp --persist              # Lock all GCP data backends to readOnly + SQL guard
mcproute daemon start --dashboard                    # Start shared mcprouted hub + Control Center UI
mcproute dashboard                                   # Attach/open Control Center with one-time login code
mcproute daemon plist --install                      # Install macOS LaunchAgent (Umask 0077, crash-only KeepAlive)
mcproute keychain set mcproute-figma token           # Hidden TTY secret entry into macOS Keychain
mcproute approvals list                              # View or approve/deny queued askTools from CLI
mcproute audit --stats                               # Call counts, cache hit %, spills, denied & p50/p95 latencies
```

## Development & Tests

```bash
cd server
npm install
npm test
```

## License

[MIT](LICENSE)
