import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createBridgeServer, ensureDaemonRunning } from "./bridge.js";
import { getDefaultDaemonPaths } from "./daemon.js";
import { createRouterRuntime } from "./server.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverRoot = path.resolve(__dirname, "..");

const registryPath = process.env.MCP_ROUTER_REGISTRY || path.join(serverRoot, "registry.json");
const exampleRegistryPath = path.join(serverRoot, "registry.example.json");
const cachePath = process.env.MCP_ROUTER_CACHE || path.join(serverRoot, "catalog-cache.json");
const auditPath = process.env.MCP_ROUTER_AUDIT || path.join(serverRoot, "audit.jsonl");
const workspaceDir = process.env.MCP_ROUTER_WORKSPACE || process.cwd();
const useSharedDaemon =
  process.env.MCP_ROUTER_MODE === "daemon" ||
  process.env.MCP_ROUTER_DAEMON === "1" ||
  process.argv.includes("--daemon") ||
  process.argv.includes("--shared");

if (!fs.existsSync(registryPath) && fs.existsSync(exampleRegistryPath)) {
  fs.mkdirSync(path.dirname(registryPath), { recursive: true, mode: 0o700 });
  fs.copyFileSync(exampleRegistryPath, registryPath);
  fs.chmodSync(registryPath, 0o600);
}

let activeHandle = null;
let shuttingDown = false;

async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  try {
    await activeHandle?.shutdown();
  } catch (err) {
    process.stderr.write(`[mcp-router] shutdown error (${signal}): ${err?.message || err}\n`);
  }
  process.exit(0);
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.stdin.on("close", () => shutdown("stdin_close"));
process.on("unhandledRejection", (err) => {
  process.stderr.write(`[mcp-router] unhandledRejection: ${err?.stack || err}\n`);
});

async function main() {
  const transport = new StdioServerTransport();

  if (useSharedDaemon) {
    try {
      const socketPath = process.env.MCP_ROUTER_SOCKET || getDefaultDaemonPaths().socketPath;
      await ensureDaemonRunning({ socketPath, registryPath, cachePath, auditPath });
      activeHandle = await createBridgeServer({ socketPath });
      await activeHandle.server.connect(transport);
      process.stderr.write(`[mcp-router] v2.0 bridge ready (shared daemon: ${socketPath})\n`);
      return;
    } catch (err) {
      process.stderr.write(`[mcp-router] daemon bridge failed (${err?.message}); falling back to standalone\n`);
    }
  }

  activeHandle = createRouterRuntime({
    registryPath,
    cachePath,
    auditPath,
    workspaceDir,
  });
  await activeHandle.server.connect(transport);
  process.stderr.write(`[mcp-router] v2.0 standalone ready (registry: ${registryPath})\n`);
}

main().catch(async (err) => {
  process.stderr.write(`[mcp-router] fatal startup error: ${err?.stack || err}\n`);
  await activeHandle?.shutdown().catch(() => {});
  process.exit(1);
});
