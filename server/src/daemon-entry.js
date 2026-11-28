#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ensureRegistrySeeded } from "./config.js";
import { getDefaultDaemonPaths, startDaemon } from "./daemon.js";
import { auditDirectMcps } from "./onboarding.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverRoot = path.resolve(__dirname, "..");

const registryPath = process.env.MCP_ROUTER_REGISTRY || path.join(serverRoot, "registry.json");
const exampleRegistryPath = path.join(serverRoot, "registry.example.json");
const cachePath = process.env.MCP_ROUTER_CACHE || path.join(serverRoot, "catalog-cache.json");
const auditPath = process.env.MCP_ROUTER_AUDIT || path.join(serverRoot, "audit.jsonl");
const defaults = getDefaultDaemonPaths();
const socketPath = process.env.MCP_ROUTER_SOCKET || defaults.socketPath;

ensureRegistrySeeded(registryPath, exampleRegistryPath);

const enableDashboard = process.env.MCP_ROUTER_DASHBOARD === "1" || process.argv.includes("--dashboard");
const rawPort = Number(process.env.MCP_ROUTER_DASHBOARD_PORT || 4319);
const dashboardPort = Number.isInteger(rawPort) && rawPort >= 0 && rawPort <= 65535 ? rawPort : 4319;

let onStartDashboard = null;
if (enableDashboard) {
  onStartDashboard = async (runtime) => {
    const { startDashboard } = await import("./dashboard.js");
    // Decoupled dashboard token (never reuses daemon adminToken!)
    return startDashboard({
      runtime,
      port: dashboardPort,
      migrationAuditFn: () =>
        auditDirectMcps({ schemaCacheRoot: runtime.registryStore.getData().autoSync?.schemaCacheRoot }),
    });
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
  onStopped: () => {
    if (!shuttingDown) {
      shuttingDown = true;
      process.exit(0);
    }
  },
})
  .then((d) => {
    daemon = d;
    process.stderr.write(`[mcprouted] ready on ${d.socketPath} (pid ${process.pid})\n`);
    if (d.dashboardInfo?.baseUrl) {
      // Never print auth tokens to stderr/log files!
      process.stderr.write(`[mcprouted] dashboard listening at ${d.dashboardInfo.baseUrl}\n`);
    }
  })
  .catch((err) => {
    process.stderr.write(`[mcprouted] failed to start: ${err?.message || err}\n`);
    process.exit(1);
  });
