#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="${MCP_ROUTER_INSTALL_DIR:-$HOME/.gemini/config/plugins/mcp-router}"
SKILL_LIB_DIR="$HOME/agent-library/skills"
LOCAL_BIN_DIR="$HOME/.local/bin"
NODE_BIN="$(command -v node)"
USE_DAEMON=0

for arg in "$@"; do
  case "$arg" in
    --daemon|--shared) USE_DAEMON=1 ;;
  esac
done

if [ -z "$NODE_BIN" ]; then
  echo "Error: node is required (>= 20) but not found on PATH." >&2
  exit 1
fi

echo "==> Installing mcproute v2.0 into $TARGET_DIR"
mkdir -p \
  "$TARGET_DIR/server/src/ui" \
  "$TARGET_DIR/server/test/fixtures" \
  "$TARGET_DIR/rules" \
  "$TARGET_DIR/skills/mcp-router" \
  "$SKILL_LIB_DIR" \
  "$LOCAL_BIN_DIR"

cp "$REPO_DIR/plugin.json" "$TARGET_DIR/plugin.json"
cp "$REPO_DIR/README.md" "$TARGET_DIR/README.md"
cp "$REPO_DIR/rules/AGENTS.md" "$TARGET_DIR/rules/AGENTS.md"
cp "$REPO_DIR/skills/mcp-router/SKILL.md" "$TARGET_DIR/skills/mcp-router/SKILL.md"
cp "$REPO_DIR/server/package.json" "$TARGET_DIR/server/package.json"
cp "$REPO_DIR/server/package-lock.json" "$TARGET_DIR/server/package-lock.json"
cp "$REPO_DIR/server/registry.example.json" "$TARGET_DIR/server/registry.example.json"
cp -R "$REPO_DIR/server/src/." "$TARGET_DIR/server/src/"
cp -R "$REPO_DIR/server/test/." "$TARGET_DIR/server/test/"
chmod +x "$TARGET_DIR/server/src/cli.js" "$TARGET_DIR/server/src/daemon-entry.js"

# Link `mcproute` CLI into ~/.local/bin for direct terminal use
ln -sf "$TARGET_DIR/server/src/cli.js" "$LOCAL_BIN_DIR/mcproute"
echo "==> Linked CLI at $LOCAL_BIN_DIR/mcproute"

# Generate machine-local mcp_config.json using the detected absolute node path
if [ "$USE_DAEMON" -eq 1 ]; then
  cat > "$TARGET_DIR/mcp_config.json" <<EOF
{
  "mcpServers": {
    "router": {
      "command": "${NODE_BIN}",
      "args": [
        "${TARGET_DIR}/server/src/index.js",
        "--daemon"
      ],
      "env": {
        "MCP_ROUTER_MODE": "daemon"
      }
    }
  }
}
EOF
  echo "==> Configured Antigravity plugin in shared daemon mode (mcprouted)"
else
  cat > "$TARGET_DIR/mcp_config.json" <<EOF
{
  "mcpServers": {
    "router": {
      "command": "${NODE_BIN}",
      "args": [
        "${TARGET_DIR}/server/src/index.js"
      ]
    }
  }
}
EOF
fi

# Seed registry.json only if not already present (preserves existing user backends)
if [ ! -f "$TARGET_DIR/server/registry.json" ]; then
  cp "$TARGET_DIR/server/registry.example.json" "$TARGET_DIR/server/registry.json"
  chmod 600 "$TARGET_DIR/server/registry.json"
  echo "==> Created initial registry.json from registry.example.json"
else
  echo "==> Preserving existing $TARGET_DIR/server/registry.json"
fi

echo "==> Installing Node dependencies"
(cd "$TARGET_DIR/server" && npm install --no-audit --no-fund)

echo "==> Running full automated test suite"
(cd "$TARGET_DIR/server" && npm test)

echo "==> Done! mcproute v2.0 is ready at $TARGET_DIR"
echo "    Try: $LOCAL_BIN_DIR/mcproute status"
echo "         $LOCAL_BIN_DIR/mcproute dashboard"
