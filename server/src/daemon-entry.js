#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getDefaultDaemonPaths, startDaemon } from "./daemon.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverRoot = path.resolve(__dirname, "..");

const registryPath = process.env.MCP_ROUTER_REGISTRY || path.join(serverRoot, "registry.json");
const exampleRegistryPath = path.join(serverRoot, "registry.example.json");
const cachePath = process.env.MCP_ROUTER_CACHE || path.join(serverRoot, "catalog-cache.json");
const auditPath = process.env.MCP_ROUTER_AUDIT || path.join(serverRoot, "audit.jsonl");
const defaults = getDefaultDaemonPaths();
const socketPath = process.env.MCP_ROUTER_SOCKET || defaults.socketPath;

if (!fs.existsSync(registryPath) && fs.existsSync(exampleRegistryPath)) {
  fs.mkdirSync(path.dirname(registryPath), { recursive: true, mode: 0o700 });
  fs.copyFileSync(exampleRegistryPath, registryPath);
  fs.chmodSync(registryPath, 0o600);
}

const enableDashboard = process.env.MCP_ROUTER_DASHBOARD === "1" || process.argv.includes("--dashboard");
const dashboardPort = Number(process.env.MCP_ROUTER_DASHBOARD_PORT || 4319);

let onStartDashboard = null;
if (enableDashboard) {
  onStartDashboard = async (runtime, adminToken) => {
    const { startDashboard } = await import("./dashboard.js");
    return startDashboard({ runtime, port: dashboardPort, authToken: adminToken });
  };
}

let daemon = null;
let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  try {
    await daemon?.stop();
  } catch (err) {
    process.stderr.write(`[mcprouted] shutdown error (${signal}): ${err?.message || err}\n`);
  }
  process.exit(0);
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("unhandledRejection", (err) => {
  process.stderr.write(`[mcprouted] unhandledRejection: ${err?.stack || err}\n`);
});

startDaemon({
  socketPath,
  registryPath,
  cachePath,
  auditPath,
  onStartDashboard,
})
  .then((d) => {
    daemon = d;
    process.stderr.write(`[mcprouted] ready on ${d.socketPath} (pid ${process.pid})\n`);
    if (d.dashboardInfo?.url) {
      process.stderr.write(`[mcprouted] dashboard at ${d.dashboardInfo.url}\n`);
    }
  })
  .catch((err) => {
    process.stderr.write(`[mcprouted] failed to start: ${err?.message || err}\n`);
    process.exit(1);
  });
