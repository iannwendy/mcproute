#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="${MCP_ROUTER_INSTALL_DIR:-$HOME/.gemini/config/plugins/mcp-router}"
SKILL_LIB_DIR="$HOME/agent-library/skills"
NODE_BIN="$(command -v node)"

if [ -z "$NODE_BIN" ]; then
  echo "Error: node is required (>= 20) but not found on PATH." >&2
  exit 1
fi

echo "==> Installing mcproute into $TARGET_DIR"
mkdir -p "$TARGET_DIR/server/src" "$TARGET_DIR/server/test/fixtures" "$TARGET_DIR/rules" "$TARGET_DIR/skills/mcp-router" "$SKILL_LIB_DIR"

cp "$REPO_DIR/plugin.json" "$TARGET_DIR/plugin.json"
cp "$REPO_DIR/README.md" "$TARGET_DIR/README.md"
cp "$REPO_DIR/rules/AGENTS.md" "$TARGET_DIR/rules/AGENTS.md"
cp "$REPO_DIR/skills/mcp-router/SKILL.md" "$TARGET_DIR/skills/mcp-router/SKILL.md"
cp "$REPO_DIR/server/package.json" "$TARGET_DIR/server/package.json"
cp "$REPO_DIR/server/package-lock.json" "$TARGET_DIR/server/package-lock.json"
cp "$REPO_DIR/server/registry.example.json" "$TARGET_DIR/server/registry.example.json"
cp -R "$REPO_DIR/server/src/." "$TARGET_DIR/server/src/"
cp -R "$REPO_DIR/server/test/." "$TARGET_DIR/server/test/"
chmod +x "$TARGET_DIR/server/src/cli.js"

# Generate machine-local mcp_config.json using the detected absolute node path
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

echo "==> Running test suite"
(cd "$TARGET_DIR/server" && npm test)

echo "==> Done! mcproute is ready at $TARGET_DIR"
