#!/usr/bin/env node
import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AuditLogger, scrubSecretValues } from "./audit.js";
import { DaemonIpcClient, ensureDaemonRunning } from "./bridge.js";
import { ToolCatalog } from "./catalog.js";
import { RegistryStore, ensureRegistrySeeded } from "./config.js";
import { getDefaultDaemonPaths, probeUnixSocket } from "./daemon.js";
import { startDashboard } from "./dashboard.js";
import {
  attachToClient,
  auditDirectMcps,
  generateLaunchAgentPlist,
  generateMetadataFromTools,
  migrateDirectMcp,
  parseAddTarget,
} from "./onboarding.js";
import { BackendPool } from "./pool.js";
import { ProfileManager } from "./profiles.js";
import { KeychainResolver } from "./secrets.js";
import { createRouterRuntime } from "./server.js";
import { SkillIndexer } from "./skills.js";
import { probeMissingServers, syncDiscoveredSources } from "./sync.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverRoot = path.resolve(__dirname, "..");

const registryPath = process.env.MCP_ROUTER_REGISTRY || path.join(serverRoot, "registry.json");
const exampleRegistryPath = path.join(serverRoot, "registry.example.json");
const cachePath = process.env.MCP_ROUTER_CACHE || path.join(serverRoot, "catalog-cache.json");
const auditPath = process.env.MCP_ROUTER_AUDIT || path.join(serverRoot, "audit.jsonl");
const daemonPaths = getDefaultDaemonPaths();

const VALUE_FLAGS = new Set([
  "id",
  "runtime",
  "header",
  "env",
  "config",
  "port",
  "tail",
  "limit",
  "server",
  "client",
  "mode",
]);

export function parseFlags(argv) {
  const positionals = [];
  const flags = {};
  let afterDoubleDash = false;

  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (afterDoubleDash) {
      positionals.push(tok);
      continue;
    }
    if (tok === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (tok === "-h") {
      flags.help = true;
      continue;
    }
    if (tok.startsWith("--")) {
      const eq = tok.indexOf("=");
      if (eq !== -1) {
        const k = tok.slice(2, eq);
        const v = tok.slice(eq + 1);
        flags[k] = flags[k] ? (Array.isArray(flags[k]) ? [...flags[k], v] : [flags[k], v]) : v;
      } else {
        const k = tok.slice(2);
        if (VALUE_FLAGS.has(k)) {
          const next = argv[i + 1];
          if (next === undefined || next.startsWith("--")) {
            throw new Error(`Flag --${k} requires a value.`);
          }
          flags[k] = flags[k] ? (Array.isArray(flags[k]) ? [...flags[k], next] : [flags[k], next]) : next;
          i += 1;
        } else {
          flags[k] = true;
        }
      }
    } else {
      positionals.push(tok);
    }
  }
  return { positionals, flags };
}

function parseIntFlag(raw, name, { min = 0, max = 65535, fallback }) {
  if (raw === undefined) return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new Error(`Invalid --${name} value "${raw}" (must be integer ${min}..${max}).`);
  }
  return n;
}

function printOut(data, asJson, formatter) {
  if (asJson) {
    console.log(JSON.stringify(data, null, 2));
  } else if (formatter) {
    console.log(formatter(data));
  } else {
    console.log(JSON.stringify(data, null, 2));
  }
}

function pad(str, len) {
  const s = String(str ?? "");
  return s.length > len ? `${s.slice(0, len - 1)}…` : s + " ".repeat(len - s.length);
}

function printUsage() {
  console.log(`mcproute v2.0 — Dynamic MCP Gateway, Skill Indexer & Control Center

Usage: mcproute <command> [options]

Commands:
  status [--json]                                       Show daemon status, servers, tools, skills & token savings
  sync [--json]                                         Auto-sync disabled global/plugin MCPs via zero-secret sourceRef
  probe-missing [serverId] [--json]                     Probe enabled 0-tool servers & cache schemas (probe-and-sleep)
  search <query> [--skills] [--schema] [--server id] [--mode hybrid|bm25] [--limit N] [--json]
  add <target> [--id name] [--runtime uvx|docker|sse] [--env K=V] [--header "K: V"] [--readonly] [--no-probe] [--json]
  migrate [--apply] [--server key] [--client name] [--json]
  attach <antigravity|claude-code|claude-desktop|cursor> [--standalone] [--config path] [--json]
  profile list | use <name> [--persist] [--prewarm] [--json]
  approvals [list | approve <id> | deny <id>] [--json]  Inspect/resolve pending approvals on running daemon
  daemon start|stop|status|plist [--dashboard] [--no-dashboard] [--port 4319] [--install] [--json]
  dashboard [--port 4319] [--standalone] [--no-open]    Open Control Center (attaches to live daemon if running)
  keychain set|test <service> [account] [--json]        Store/verify secrets in macOS Keychain (hidden TTY input)
  audit [--tail 30] [--server id] [--stats] [--json]    Inspect redacted audit events or telemetry statistics
`);
}

function parseKeyValList(raw, sep = "=") {
  const out = {};
  const arr = !raw ? [] : Array.isArray(raw) ? raw : [raw];
  for (const item of arr) {
    const idx = String(item).indexOf(sep);
    if (idx === -1) continue;
    const k = String(item).slice(0, idx).trim();
    const v = String(item).slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

/**
 * Read secret from piped stdin OR hidden raw-mode TTY input (never echoes secret characters!).
 */
async function readSecretHidden(promptText) {
  if (!process.stdin.isTTY) {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    return Buffer.concat(chunks).toString("utf8").replace(/\r?\n$/, "");
  }
  process.stderr.write(promptText);
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    let buf = "";
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");

    const cleanup = () => {
      stdin.off("data", onData);
      stdin.setRawMode(false);
      stdin.pause();
    };

    const onData = (chunk) => {
      for (const ch of String(chunk)) {
        if (ch === "\r" || ch === "\n") {
          cleanup();
          process.stderr.write("\n");
          resolve(buf);
          return;
        }
        if (ch === "\u0003") {
          cleanup();
          process.stderr.write("\n");
          reject(new Error("Aborted by user"));
          return;
        }
        if (ch === "\u0004") {
          cleanup();
          process.stderr.write("\n");
          resolve(buf);
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          buf = buf.slice(0, -1);
        } else {
          buf += ch;
        }
      }
    };
    stdin.on("data", onData);
  });
}

async function callRunningDaemon(method, params = {}, { useAdminToken = false } = {}) {
  if (!(await probeUnixSocket(daemonPaths.socketPath))) return null;
  const ipc = new DaemonIpcClient({ socketPath: daemonPaths.socketPath });
  try {
    await ipc.connect();
    return await ipc.call(method, params, { useAdminToken });
  } finally {
    ipc.close();
  }
}

function loadLocalContext() {
  ensureRegistrySeeded(registryPath, exampleRegistryPath);
  const registryStore = new RegistryStore(registryPath);
  const { data } = registryStore.load(true);
  const audit = new AuditLogger(auditPath);
  const catalog = new ToolCatalog(cachePath);
  catalog.loadFromDisk(data);
  const skills = new SkillIndexer(registryStore);
  return { registryStore, data, audit, catalog, skills };
}

async function main() {
  const { positionals, flags } = parseFlags(process.argv.slice(2));
  const cmd = positionals[0] || (flags.help ? "help" : "status");
  const asJson = Boolean(flags.json);

  if (flags.help || cmd === "help") {
    printUsage();
    return;
  }

  // Commands that do NOT require loading local registry.json up front:
  if (cmd === "keychain") {
    const sub = positionals[1];
    const service = positionals[2];
    const account = positionals[3] || "";
    if (process.platform !== "darwin") {
      console.error("Warning: macOS Keychain is only supported on darwin.");
      process.exitCode = 1;
      return;
    }
    const kc = new KeychainResolver();
    if (sub === "set" && service) {
      const secret = await readSecretHidden(`Enter secret for ${service}${account ? `/${account}` : ""}: `);
      const res = kc.setSecret(service, account || null, secret);
      printOut({ saved: true, ...res, ref: `\${keychain:${res.service}/${res.account}}` }, asJson, (r) =>
        `Saved in macOS Keychain. Reference in registry.json as: ${r.ref}`
      );
      return;
    }
    if (sub === "test" && service) {
      const ref = account ? `${service}/${account}` : service;
      const val = kc.getSecret(ref);
      const found = Boolean(val);
      if (!found) process.exitCode = 1;
      printOut({ found, length: val.length, ref }, asJson, (r) =>
        r.found ? `Found Keychain secret for "${r.ref}" (${r.length} chars).` : `No Keychain secret found for "${r.ref}".`
      );
      return;
    }
    console.error("Usage: mcproute keychain set|test <service> [account]");
    process.exitCode = 1;
    return;
  }

  if (cmd === "attach") {
    const clientName = positionals[1];
    if (!clientName) {
      console.error("Usage: mcproute attach <antigravity|claude-code|claude-desktop|cursor> [--standalone]");
      process.exitCode = 1;
      return;
    }
    const indexPath = path.join(__dirname, "index.js");
    const res = attachToClient(clientName, {
      indexPath,
      sharedDaemon: !flags.standalone,
      configPathOverride: typeof flags.config === "string" ? flags.config : null,
      socketPath: daemonPaths.socketPath,
    });
    printOut(res, asJson, (r) =>
      `Attached mcproute (${r.sharedDaemon ? "shared daemon mode" : "standalone"}) to ${r.client} -> ${r.configPath}${r.backupPath ? ` (backup: ${r.backupPath})` : ""}`
    );
    return;
  }

  if (cmd === "approvals") {
    const sub = positionals[1] || "list";
    if (!(await probeUnixSocket(daemonPaths.socketPath))) {
      console.error("mcprouted is not running. Approvals CLI requires a running shared daemon.");
      process.exitCode = 1;
      return;
    }
    if (sub === "list") {
      const res = await callRunningDaemon("list_approvals", {}, { useAdminToken: true });
      printOut(res, asJson, (r) =>
        r.pending.length === 0
          ? "No pending approvals."
          : r.pending.map((a) => `  [${a.id}] ${a.server}/${a.tool} — ${a.reason}`).join("\n")
      );
      return;
    }
    if ((sub === "approve" || sub === "deny") && positionals[2]) {
      const id = positionals[2];
      const res = await callRunningDaemon(
        "resolve_approval",
        { id, approved: sub === "approve", decidedBy: "cli" },
        { useAdminToken: true }
      );
      if (!res?.resolved) process.exitCode = 1;
      printOut(res, asJson, (r) => (r.resolved ? `Approval ${id}: ${sub}d.` : `Approval ${id} not found or expired.`));
      return;
    }
    console.error("Usage: mcproute approvals [list | approve <id> | deny <id>]");
    process.exitCode = 1;
    return;
  }

  if (cmd === "daemon") {
    const sub = positionals[1] || "status";
    if (sub === "status") {
      const ping = await callRunningDaemon("ping");
      if (!ping) {
        printOut({ running: false, socketPath: daemonPaths.socketPath }, asJson, () =>
          `mcprouted is stopped (${daemonPaths.socketPath})`
        );
        return;
      }
      printOut({ running: true, ...ping }, asJson, (r) =>
        `mcprouted running (pid ${r.pid}, uptime ${r.uptimeSec}s, clients ${r.connectedClients}, profile ${r.activeProfile})${r.dashboardBaseUrl ? `\nDashboard: ${r.dashboardBaseUrl} (run \`mcproute dashboard\` to open authenticated)` : ""}`
      );
      return;
    }
    if (sub === "start") {
      const port = parseIntFlag(flags.port, "port", { min: 0, max: 65535, fallback: 4319 });
      ensureRegistrySeeded(registryPath, exampleRegistryPath);
      const res = await ensureDaemonRunning({
        socketPath: daemonPaths.socketPath,
        registryPath,
        cachePath,
        auditPath,
        dashboard: Boolean(flags.dashboard),
        dashboardPort: port,
      });
      let dashLogin = null;
      if (flags.dashboard) {
        dashLogin = await callRunningDaemon("start_dashboard", { port }, { useAdminToken: true });
      }
      printOut({ ...res, ...(dashLogin ? { dashboard: dashLogin } : {}) }, asJson, (r) => {
        const lines = [
          r.started
            ? `mcprouted started on ${r.socketPath} (pid ${r.pid})`
            : `mcprouted already running on ${r.socketPath}`,
        ];
        if (r.dashboard?.loginUrl) {
          lines.push(`Dashboard (one-time login, ${r.dashboard.expiresInSec}s): ${r.dashboard.loginUrl}`);
        }
        return lines.join("\n");
      });
      return;
    }
    if (sub === "stop") {
      const res = await callRunningDaemon("shutdown", {}, { useAdminToken: true });
      if (!res) {
        printOut({ stopped: false, reason: "not_running" }, asJson, () => "mcprouted is not running.");
        return;
      }
      // Wait up to 3s for BOTH daemon socket AND lockfile to cleanly disappear (safe for `daemon stop && daemon start`)
      const lockPath = `${daemonPaths.socketPath}.lock`;
      const deadline = Date.now() + 3000;
      while (Date.now() < deadline && ((await probeUnixSocket(daemonPaths.socketPath, 150)) || fs.existsSync(lockPath))) {
        await new Promise((r) => setTimeout(r, 80));
      }
      printOut({ stopped: true, ...res }, asJson, () => "mcprouted stopped cleanly.");
      return;
    }
    if (sub === "plist") {
      const port = parseIntFlag(flags.port, "port", { min: 1, max: 65535, fallback: 4319 });
      const logDir = path.join(os.homedir(), ".mcproute", "logs");
      const plist = generateLaunchAgentPlist({
        daemonEntryPath: path.join(__dirname, "daemon-entry.js"),
        registryPath,
        cachePath,
        auditPath,
        socketPath: daemonPaths.socketPath,
        dashboardPort: port,
        enableDashboard: !flags["no-dashboard"],
        logDir,
      });
      if (flags.install) {
        const dest = path.join(os.homedir(), "Library", "LaunchAgents", "com.mcproute.daemon.plist");
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.mkdirSync(logDir, { recursive: true, mode: 0o700 });
        try {
          fs.chmodSync(logDir, 0o700);
        } catch {
          // ignore
        }
        const tmp = `${dest}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
        fs.writeFileSync(tmp, plist, { mode: 0o600, flag: "wx" });
        fs.renameSync(tmp, dest);
        printOut({ installed: true, path: dest }, asJson, () =>
          `Installed LaunchAgent plist at ${dest}\nLoad with: launchctl load -w "${dest}"`
        );
      } else {
        console.log(plist);
      }
      return;
    }
    console.error("Usage: mcproute daemon start|stop|status|plist");
    process.exitCode = 1;
    return;
  }

  if (cmd === "dashboard") {
    const port = parseIntFlag(flags.port, "port", { min: 0, max: 65535, fallback: 4319 });
    // Attach directly to running mcprouted daemon unless --standalone is explicitly requested!
    if (!flags.standalone && (await probeUnixSocket(daemonPaths.socketPath))) {
      const dashInfo = await callRunningDaemon("start_dashboard", { port }, { useAdminToken: true });
      printOut({ attachedToDaemon: true, ...dashInfo }, asJson, (d) =>
        [
          `mcproute Control Center attached to live mcprouted at ${d.baseUrl}`,
          `One-time login URL (valid ${d.expiresInSec}s): ${d.loginUrl}`,
        ].join("\n")
      );
      if (!flags["no-open"] && !asJson && process.platform === "darwin") {
        execFile("/usr/bin/open", [dashInfo.loginUrl], () => {});
      }
      return;
    }

    ensureRegistrySeeded(registryPath, exampleRegistryPath);
    const runtime = createRouterRuntime({ registryPath, cachePath, auditPath, autoSyncOnBoot: false });
    let dash;
    try {
      dash = await startDashboard({
        runtime,
        port,
        migrationAuditFn: () =>
          auditDirectMcps({ schemaCacheRoot: runtime.registryStore.getData().autoSync?.schemaCacheRoot }),
      });
    } catch (err) {
      await runtime.shutdown();
      if (err?.code === "EADDRINUSE") {
        throw new Error(`Port ${port} is already in use. Retry with \`mcproute dashboard --port ${port + 1}\`.`);
      }
      throw err;
    }

    const login = dash.mintLoginCode();
    console.log(`mcproute Control Center (standalone) listening on ${dash.baseUrl}`);
    console.log(`One-time login URL (valid ${login.expiresInSec}s): ${login.loginUrl}`);
    console.log(`Press Ctrl+C to stop.`);
    if (!flags["no-open"] && process.platform === "darwin") {
      execFile("/usr/bin/open", [login.loginUrl], () => {});
    }

    let stopping = false;
    const stop = async () => {
      if (stopping) return;
      stopping = true;
      await dash.close().catch(() => {});
      await runtime.shutdown().catch(() => {});
      process.exit(0);
    };
    process.on("SIGINT", stop);
    process.on("SIGTERM", stop);
    return;
  }

  // Remaining commands need registry/catalog/audit context
  const { registryStore, data, audit, catalog, skills } = loadLocalContext();

  if (cmd === "status") {
    const daemonPing = await callRunningDaemon("ping");
    const liveServers = daemonPing ? await callRunningDaemon("list_servers", { includeDisabled: true }) : null;
    const fresh = registryStore.getData();
    const servers = liveServers
      ? liveServers.servers.map((s) => ({
          id: s.id,
          enabled: s.enabled,
          state: s.state,
          transport: s.transport,
          cachedTools: s.cachedToolCount,
          readOnly: Boolean(s.effectiveReadOnly),
          sourceRef: fresh.servers[s.id]?.sourceRef
            ? `${fresh.servers[s.id].sourceRef.kind}:${fresh.servers[s.id].sourceRef.key}`
            : "inline",
        }))
      : Object.values(fresh.servers).map((s) => ({
          id: s.id,
          enabled: s.enabled,
          state: s.enabled ? "sleeping" : "disabled",
          transport: s.transport,
          cachedTools: catalog.getToolCount(s.id),
          readOnly: Boolean(s.policy?.readOnly),
          sourceRef: s.sourceRef ? `${s.sourceRef.kind}:${s.sourceRef.key}` : "inline",
        }));

    const savings = catalog.estimateTokenSavings(fresh);
    const payload = {
      version: "2.0.0",
      registryPath,
      activeProfile: daemonPing?.activeProfile || fresh.activeProfile || "default",
      daemon: daemonPing ? { running: true, ...daemonPing } : { running: false, socketPath: daemonPaths.socketPath },
      tokenSavings: {
        totalManagedTools: savings.totalManagedTools,
        savedTokensPerTurn: savings.savedTokensPerTurn,
        savedPercent: savings.savedPercent,
      },
      indexedSkills: skills.getSkills(true).length,
      servers,
    };
    printOut(payload, asJson, (p) => {
      const lines = [
        `mcproute v${p.version} | profile=${p.activeProfile} | daemon=${p.daemon.running ? `running (pid ${p.daemon.pid})` : "stopped"}`,
        `Managed: ${p.servers.length} servers · ${p.tokenSavings.totalManagedTools} tools · ${p.indexedSkills} skills · ~${p.tokenSavings.savedTokensPerTurn.toLocaleString()} tokens saved/turn (${p.tokenSavings.savedPercent}%)`,
        "",
        `${pad("SERVER", 34)} ${pad("STATE", 10)} ${pad("TRANS", 7)} ${pad("TOOLS", 7)} ${pad("RO", 5)} SOURCE`,
        "-".repeat(82),
        ...p.servers.map(
          (s) =>
            `${pad(s.id, 34)} ${pad(s.state, 10)} ${pad(s.transport, 7)} ${pad(s.cachedTools, 7)} ${pad(s.readOnly ? "yes" : "no", 5)} ${s.sourceRef}`
        ),
      ];
      return lines.join("\n");
    });
    return;
  }

  if (cmd === "sync") {
    const liveRes = await callRunningDaemon("manage_server", { action: "sync_discovered" }, { useAdminToken: true });
    const report = liveRes || { ...syncDiscoveredSources({ registryStore, catalog, audit }), indexedSkillsCount: skills.getSkills(true).length };
    printOut({ ...report, totalSkills: report.indexedSkillsCount }, asJson, (r) =>
      `Synced sources: +${(r.added || []).length} added, ${(r.skipped || []).length} skipped, ${r.totalServers} total servers, ${r.totalSkills} skills.`
    );
    return;
  }

  if (cmd === "probe-missing") {
    const targetId = positionals[1] || null;
    const liveRes = await callRunningDaemon(
      "manage_server",
      { action: "probe_missing", ...(targetId ? { server: targetId } : {}) },
      { useAdminToken: true }
    );
    let report = liveRes;
    if (!report) {
      const pool = new BackendPool({ registryStore, catalog, audit });
      try {
        report = await probeMissingServers({
          registryStore,
          pool,
          catalog,
          audit,
          serverIds: targetId ? [targetId] : null,
        });
      } finally {
        await pool.closeAll();
      }
    }
    printOut(report, asJson, (r) => {
      const lines = [`Probed ${(r.probed || []).length}/${r.totalAttempted ?? 0} servers (${(r.failed || []).length} failed):`];
      for (const ok of r.probed || []) lines.push(`  ✓ ${ok.id}: ${ok.cachedTools} tools cached`);
      for (const f of r.failed || []) lines.push(`  ✗ ${f.id}: ${scrubSecretValues(f.error)}`);
      return lines.join("\n");
    });
    return;
  }

  if (cmd === "search") {
    const query = positionals.slice(1).join(" ");
    const limit = parseIntFlag(flags.limit, "limit", { min: 1, max: 50, fallback: 10 });
    const mode = flags.mode === "bm25" ? "bm25" : "hybrid";
    const fresh = registryStore.getData();
    const matches = await catalog.searchAsync(fresh, {
      query,
      server: typeof flags.server === "string" ? flags.server : undefined,
      includeSchema: Boolean(flags.schema),
      limit,
      mode,
      usageStats: audit.getUsageStats(),
    });
    const relatedSkills = flags.skills ? skills.search({ query, limit: 5 }) : undefined;
    printOut({ query, mode, matches, ...(relatedSkills ? { relatedSkills } : {}) }, asJson, (r) => {
      const lines = [`Search (${r.mode}): "${r.query}" (${r.matches.length} tool matches)`];
      for (const m of r.matches) {
        lines.push(`  [${m.score}] ${m.server}${m.tool ? `/${m.tool}` : " (unprobed)"} — ${m.summary || m.hint || ""}`);
        if (flags.schema && m.inputSchema) {
          lines.push(`       schema: ${JSON.stringify(m.inputSchema)}`);
        }
      }
      if (r.relatedSkills?.length) {
        lines.push("\nRelated Skills:");
        for (const sk of r.relatedSkills) lines.push(`  [${sk.score ?? "-"}] ${sk.name} (${sk.source}) — ${sk.path}`);
      }
      return lines.join("\n");
    });
    return;
  }

  if (cmd === "add") {
    const target = positionals[1];
    if (!target) {
      console.error("Usage: mcproute add <npm-pkg | url | script | uvx:pkg | docker:img> [--id name] [--readonly] [--no-probe]");
      process.exitCode = 1;
      return;
    }
    const spec = parseAddTarget(target, {
      id: typeof flags.id === "string" ? flags.id : null,
      runtime: typeof flags.runtime === "string" ? flags.runtime : null,
      headers: parseKeyValList(flags.header, ":"),
      env: parseKeyValList(flags.env, "="),
      readOnly: Boolean(flags.readonly),
    });

    const liveReg = await callRunningDaemon(
      "register_server",
      { ...spec, enabled: true, probeAndSleep: !flags["no-probe"] },
      { useAdminToken: true }
    );
    if (liveReg && !liveReg._isError) {
      const out = {
        added: true,
        id: spec.id,
        transport: spec.transport,
        probed: Boolean(liveReg.probed),
        cachedTools: liveReg.status?.cachedToolCount || 0,
        ...(liveReg.probeError ? { probeError: scrubSecretValues(liveReg.probeError) } : {}),
      };
      printOut(out, asJson, (r) =>
        `Added "${r.id}" (${r.transport}) via live daemon · probed=${r.probed} · cachedTools=${r.cachedTools}${r.probeError ? ` · warning: ${r.probeError}` : ""}`
      );
      return;
    }

    registryStore.upsertServer(spec.id, { enabled: true, autoDiscovered: false, ...spec }, { clearOppositeTransport: true });
    let probed = false;
    let probeError = null;
    let cachedTools = 0;

    if (!flags["no-probe"]) {
      const pool = new BackendPool({ registryStore, catalog, audit });
      try {
        await pool.wake(spec.id);
        probed = true;
        cachedTools = catalog.getToolCount(spec.id);
        const tools = [...(catalog.servers.get(spec.id)?.tools?.values() || [])];
        const meta = generateMetadataFromTools(spec.id, tools, spec.description);
        registryStore.upsertServer(spec.id, { description: meta.description, tags: meta.tags });
      } catch (err) {
        probeError = scrubSecretValues(err?.message || String(err));
      } finally {
        await pool.closeAll();
      }
    }

    const out = { added: true, id: spec.id, transport: spec.transport, probed, cachedTools, ...(probeError ? { probeError } : {}) };
    printOut(out, asJson, (r) =>
      `Added "${r.id}" (${r.transport}) · probed=${r.probed} · cachedTools=${r.cachedTools}${r.probeError ? ` · warning: ${r.probeError}` : ""}`
    );
    return;
  }

  if (cmd === "migrate") {
    const report = auditDirectMcps({ schemaCacheRoot: data.autoSync?.schemaCacheRoot });
    const serverFilter = flags.server ? (Array.isArray(flags.server) ? flags.server : [flags.server]) : null;
    const clientFilter = typeof flags.client === "string" ? flags.client : null;

    const filteredServers = report.servers.filter(
      (s) => (!serverFilter || serverFilter.includes(s.serverKey)) && (!clientFilter || s.client === clientFilter)
    );
    const migrated = [];
    const errors = [];

    if (flags.apply) {
      if (serverFilter && filteredServers.length === 0) {
        errors.push({ serverKey: serverFilter.join(","), error: "No matching active direct MCP server found." });
        process.exitCode = 1;
      }
      for (const item of filteredServers) {
        if (!serverFilter && item.recommendedAction !== "migrate_to_mcproute") continue;
        try {
          migrated.push(
            migrateDirectMcp({
              configPath: item.configPath,
              serverKey: item.serverKey,
              clientName: item.client,
              registryStore,
              audit,
            })
          );
        } catch (err) {
          errors.push({ serverKey: item.serverKey, error: scrubSecretValues(err?.message || String(err)) });
          process.exitCode = 1;
        }
      }
      if (migrated.length > 0) {
        await callRunningDaemon("manage_server", { action: "refresh_catalog" }, { useAdminToken: true }).catch(() => {});
      }
    }

    printOut({ ...report, servers: filteredServers, applied: Boolean(flags.apply), migrated, errors }, asJson, (r) => {
      const lines = [
        `Direct MCP Token Audit: ${r.servers.length} active direct servers (~${r.totalEstimatedTokensPerTurn.toLocaleString()} tokens/turn)`,
        `Migratable: ${r.migratableCount} servers (~${r.migratableTokensPerTurn.toLocaleString()} tokens/turn savings)`,
        "",
        ...r.servers.map(
          (s) => `  [${s.client}] ${pad(s.serverKey, 24)} ~${pad(s.estimatedTokensPerTurn, 6)} tok/turn  -> ${s.recommendedAction}`
        ),
      ];
      if (r.applied) {
        lines.push(`\nMigrated ${r.migrated.length} servers (${r.errors.length} errors).`);
        for (const m of r.migrated) {
          lines.push(`  ✓ ${m.serverKey} -> id="${m.id}" (${m.transport}) [backup: ${m.backupPath}]`);
          if (m.note) lines.push(`    ${m.note}`);
        }
        for (const e of r.errors) lines.push(`  ✗ ${e.serverKey}: ${e.error}`);
        if (r.migrated.length > 0) lines.push(`\nNext: run \`mcproute probe-missing\` to cache schemas for offline search.`);
      } else if (r.migratableCount > 0) {
        lines.push(`\nRun \`mcproute migrate --apply [--server <key>]\` to migrate with automatic 0600 backups.`);
      }
      return lines.join("\n");
    });
    return;
  }

  if (cmd === "profile") {
    const sub = positionals[1] || "list";
    if (sub === "list") {
      const live = await callRunningDaemon("manage_server", { action: "list_profiles" }, { useAdminToken: true });
      if (live && !live._isError) {
        printOut(live, asJson, (r) =>
          r.profiles.map((p) => `${p.active ? "*" : " "} ${pad(p.name, 16)} ${p.readOnlyAll ? "[RO] " : "     "}${p.description}`).join("\n")
        );
        return;
      }
      const pool = new BackendPool({ registryStore, catalog, audit });
      const profiles = new ProfileManager({ registryStore, pool, audit });
      const list = profiles.listProfiles();
      printOut({ active: profiles.getActiveProfile().name, profiles: list }, asJson, (r) =>
        r.profiles.map((p) => `${p.active ? "*" : " "} ${pad(p.name, 16)} ${p.readOnlyAll ? "[RO] " : "     "}${p.description}`).join("\n")
      );
      return;
    }
    if (sub === "use") {
      const name = positionals[2];
      if (!name) {
        console.error("Usage: mcproute profile use <name> [--persist] [--prewarm]");
        process.exitCode = 1;
        return;
      }
      const persist = Boolean(flags.persist);
      const prewarm = Boolean(flags.prewarm);
      const live = await callRunningDaemon(
        "manage_server",
        { action: "set_profile", profile: name, persist, prewarm },
        { useAdminToken: true }
      );
      if (live) {
        if (live._isError) throw new Error(live.error || live.reason);
        printOut({ ...live, updatedDaemon: true, persisted: persist }, asJson, (r) =>
          `Live daemon profile switched to "${r.profile}"${r.persisted ? " (persisted to registry.json)" : " (session-only; pass --persist to save)"}.`
        );
        return;
      }
      if (!persist) {
        console.error(`mcprouted is not running. Pass \`--persist\` to save default profile "${name}" into registry.json.`);
        process.exitCode = 1;
        return;
      }
      const pool = new BackendPool({ registryStore, catalog, audit });
      const profiles = new ProfileManager({ registryStore, pool, audit });
      const res = await profiles.setProfile(name, { persist: true });
      printOut({ ...res, updatedDaemon: false, persisted: true }, asJson, (r) =>
        `Default profile persisted to registry.json: "${r.profile}" (${r.description})`
      );
      return;
    }
  }

  if (cmd === "audit") {
    if (flags.stats) {
      const stats = audit.getUsageStats();
      const { byTool, ...serializable } = stats;
      printOut(serializable, asJson, (s) =>
        [
          `Audit Stats: ${s.totalCalls} calls · ${s.totalErrors} errors · ${s.totalDenied} policy denied · ${s.totalCacheHits} cache hits · ${s.totalSpills} firewall spills`,
          ...s.topTools.slice(0, 10).map((t) => `  ${pad(`${t.server}/${t.tool}`, 42)} ${pad(t.calls, 5)} calls  avg ${t.avgDurationMs}ms`),
        ].join("\n")
      );
      return;
    }
    const tail = parseIntFlag(flags.tail, "tail", { min: 1, max: 2000, fallback: 30 });
    const events = audit.readEvents({ limit: tail, server: typeof flags.server === "string" ? flags.server : null });
    printOut({ count: events.length, events }, asJson, (r) =>
      r.events.length === 0
        ? "No audit events recorded yet."
        : r.events.map((e) => `${(e.ts || "").slice(0, 19)}  ${pad(e.event, 22)} ${e.server || ""}${e.tool ? `/${e.tool}` : ""} ${e.reason || e.error || ""}`).join("\n")
    );
    return;
  }

  printUsage();
  process.exitCode = 1;
}

function isDirectEntry() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  }
}

if (isDirectEntry()) {
  main().catch((err) => {
    console.error(`mcproute error: ${scrubSecretValues(err?.message || String(err))}`);
    process.exit(1);
  });
}
