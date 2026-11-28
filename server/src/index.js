import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createRouterRuntime } from "./server.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverRoot = path.resolve(__dirname, "..");

const registryPath = process.env.MCP_ROUTER_REGISTRY || path.join(serverRoot, "registry.json");
const exampleRegistryPath = path.join(serverRoot, "registry.example.json");
const cachePath = process.env.MCP_ROUTER_CACHE || path.join(serverRoot, "catalog-cache.json");
const auditPath = process.env.MCP_ROUTER_AUDIT || path.join(serverRoot, "audit.jsonl");

if (!fs.existsSync(registryPath) && fs.existsSync(exampleRegistryPath)) {
  fs.mkdirSync(path.dirname(registryPath), { recursive: true });
  fs.copyFileSync(exampleRegistryPath, registryPath);
  fs.chmodSync(registryPath, 0o600);
}

const runtime = createRouterRuntime({
  registryPath,
  cachePath,
  auditPath,
});

let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  try {
    await runtime.pool.closeAll();
    await runtime.server.close();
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
  await runtime.server.connect(transport);
  process.stderr.write(`[mcp-router] ready (registry: ${registryPath})\n`);
}

main().catch(async (err) => {
  process.stderr.write(`[mcp-router] fatal startup error: ${err?.stack || err}\n`);
  await runtime.pool.closeAll().catch(() => {});
  process.exit(1);
});
