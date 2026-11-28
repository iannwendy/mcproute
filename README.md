# mcproute — Dynamic MCP & Skill Router

A lightweight local **MCP Gateway & Skill Indexer** (built as an Antigravity plugin) that keeps heavy backend MCP servers and specialized skills **asleep outside the default context**, exposing only **7 meta-tools** with BM25 offline search, policy guardrails, idle auto-sleep, sanitized audit logging, and automatic onboarding.

## Why mcproute?

Mounting 10+ MCP servers directly can dump **500+ tool definitions** into every conversation turn — inflating token cost, crowding out skills, and hurting tool selection accuracy.

`mcproute` replaces static always-on MCP bloat with **on-demand progressive disclosure**:

```mermaid
flowchart LR
    Agent["AI Agent (7 meta-tools)"] --> Router["mcproute (Stdio MCP Server)"]
    Router --> Catalog["Offline BM25 Catalog (0ms search)"]
    Router --> Policy["Policy Engine (allow/deny/readOnly/cap)"]
    Router --> Skills["Skill Indexer (instant mtime watch)"]
    Policy --> Pool["Lazy Process Pool (single-flight + idle reaper)"]
    Pool -. "wake on demand / auto-sleep" .-> S1["Stdio MCP Backends"]
    Pool -. "wake on demand / auto-sleep" .-> S2["Streamable HTTP Backends"]
    Router --> Audit["Redacted audit.jsonl"]
```

## Key Features

- **7 Meta-Tools instead of 500+ tools:**
  | Meta-Tool | Purpose |
  | :--- | :--- |
  | `router_list_servers` | List registered backends, `sleeping`/`running`/`disabled` states, cached tool counts, and policies. |
  | `router_search_tools` | 0ms offline BM25 search across all sleeping and running backends without spawning processes. |
  | `router_describe_tool` | Fetch full `inputSchema` only for the exact 1–5 tools about to be called. |
  | `router_call_tool` | Policy-checked invocation with single-flight lazy-spawning, timeout protection, and idle timer reset. |
  | `router_manage_server` | Explicit `wake`, `sleep` (or `"all"`), `status`, `refresh_catalog`, `sync_discovered`, and `unregister`. |
  | `router_register_server` | Auto-onboard a new stdio or Streamable HTTP MCP server (`probeAndSleep: true` caches schemas then sleeps). |
  | `router_search_skills` | Search `SKILL.md` runbooks across disabled plugins and `~/agent-library/skills` with instant `mtime` detection. |
- **Zero-Secret `sourceRef` Auto-Sync:** Automatically links disabled global `mcp_config.json` servers and disabled plugin MCPs by reference without copying tokens or credentials into `registry.json`.
- **Policy Guardrails:** Per-server `enabled`, `denyTools` (always wins over `allowTools`), glob patterns, `readOnly` mode, and `maxCallsPerSession`.
- **Sanitized Audit Trail:** Appends structured JSONL records to `server/audit.jsonl` while automatically redacting `token`, `secret`, `password`, `apiKey`, `authorization`, and `cookie` fields.
- **Clean Lifecycle & No Zombies:** Single-flight startup deduplication, per-server idle auto-sleep timers, hot-reload reconciliation when `registry.json` changes, and graceful child teardown on `SIGINT`/`SIGTERM`/stdin close.

## Quick Install (Antigravity Plugin)

Requires **Node.js >= 20**.

```bash
git clone https://github.com/iannwendy/mcproute.git
cd mcproute
chmod +x install.sh
./install.sh
```

`install.sh` will:
1. Install the plugin into `~/.gemini/config/plugins/mcp-router/` and create `~/agent-library/skills/`.
2. Generate `~/.gemini/config/plugins/mcp-router/mcp_config.json` using your exact absolute `node` binary path.
3. Initialize `server/registry.json` from [server/registry.example.json](server/registry.example.json) (preserving any existing `registry.json`).
4. Install npm dependencies and run the automated test suite.

## Configuration (`server/registry.json`)

Edit `server/registry.json` directly (hot-reloaded automatically) or let your agent call `router_register_server`:

```json
{
  "servers": {
    "my-stdio-mcp": {
      "enabled": true,
      "transport": "stdio",
      "command": "/path/to/node",
      "args": ["/path/to/server.js"],
      "idleTimeoutSec": 300,
      "description": "Concise description for discovery",
      "tags": ["domain", "keywords"],
      "policy": {
        "readOnly": false,
        "allowTools": [],
        "denyTools": ["delete_*"],
        "maxCallsPerSession": 200
      }
    },
    "my-remote-mcp": {
      "enabled": true,
      "transport": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "Authorization": "Bearer ${MY_API_TOKEN}"
      },
      "policy": {
        "readOnly": true
      }
    }
  }
}
```

## CLI Helpers & Tests

```bash
cd server
npm install
npm test

# Inspect status or run sourceRef sync from terminal
node src/cli.js status
node src/cli.js sync
```

## License

[MIT](LICENSE)
