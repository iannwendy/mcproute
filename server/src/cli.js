#!/usr/bin/env node
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { AuditLogger } from "./audit.js";
import { DaemonIpcClient, ensureDaemonRunning } from "./bridge.js";
import { ToolCatalog } from "./catalog.js";
import { RegistryStore } from "./config.js";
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

function ensureRegistrySeeded() {
  if (!fs.existsSync(registryPath) && fs.existsSync(exampleRegistryPath)) {
    fs.mkdirSync(path.dirname(registryPath), { recursive: true, mode: 0o700 });
    fs.copyFileSync(exampleRegistryPath, registryPath);
    fs.chmodSync(registryPath, 0o600);
  }
}

function parseFlags(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok.startsWith("--")) {
      const eq = tok.indexOf("=");
      if (eq !== -1) {
        const k = tok.slice(2, eq);
        const v = tok.slice(eq + 1);
        flags[k] = flags[k] ? (Array.isArray(flags[k]) ? [...flags[k], v] : [flags[k], v]) : v;
      } else {
        const k = tok.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith("--") && !["json", "apply", "readonly", "no-probe", "skills", "schema", "stats", "persist", "standalone", "dashboard", "no-open"].includes(k)) {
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
  return s.length >= len ? `${s.slice(0, len - 1)}…` : s + " ".repeat(len - s.length);
}

function printUsage() {
  console.log(`mcproute v2.0 — Dynamic MCP Gateway, Skill Indexer & Control Center

Usage: mcproute <command> [options]

Commands:
  status [--json]                         Show daemon status, servers, cached tools, skills & token savings
  sync [--json]                           Auto-sync disabled global/plugin MCPs via zero-secret sourceRef
  probe-missing [serverId] [--json]       Probe all enabled 0-tool servers & cache schemas (probe-and-sleep)
  search <query> [--skills] [--schema]    Test hybrid EN/VI BM25 + semantic search from terminal
  add <target> [--id name] [--readonly]   Auto-onboard npm/url/sse/uvx/docker/script MCP with probe-and-sleep
  migrate [--apply] [--json]              Audit directly-mounted MCP token bloat & optionally migrate to mcproute
  attach <client> [--standalone]          Attach mcproute to antigravity | claude-code | claude-desktop | cursor
  profile list | use <name> [--persist]   List or switch active work profiles (e.g. data-gcp, safe-readonly)
  daemon start|stop|status|plist          Manage shared local mcprouted hub & macOS LaunchAgent
  dashboard [--port 4319] [--no-open]     Launch Control Center local web dashboard (127.0.0.1)
  keychain set|test <service> [account]   Store/verify secrets in macOS Keychain (\${keychain:service/account})
  audit [--tail 30] [--stats] [--json]    Inspect redacted audit events or call/latency/spill statistics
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

async function readSecretFromStdinOrPrompt(promptText) {
  if (!process.stdin.isTTY) {
    const chunks = [];
    for await (const chunk of process.stdin) chunks.push(chunk);
    return Buffer.concat(chunks).toString("utf8").replace(/\r?\n$/, "");
  }
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  return new Promise((resolve) => {
    rl.question(promptText, (ans) => {
      rl.close();
      resolve(ans.trim());
    });
  });
}

async function main() {
  const { positionals, flags } = parseFlags(process.argv.slice(2));
  const cmd = positionals[0] || "status";
  const asJson = Boolean(flags.json);

  if (cmd === "help" || cmd === "-h" || cmd === "--help") {
    printUsage();
    return;
  }

  ensureRegistrySeeded();
  const registryStore = new RegistryStore(registryPath);
  const { data } = registryStore.load(true);
  const audit = new AuditLogger(auditPath);
  const catalog = new ToolCatalog(cachePath);
  catalog.loadFromDisk(data);
  const skills = new SkillIndexer(registryStore);

  if (cmd === "status") {
    const daemonAlive = await probeUnixSocket(daemonPaths.socketPath);
    let daemonInfo = null;
    if (daemonAlive) {
      try {
        const ipc = new DaemonIpcClient({ socketPath: daemonPaths.socketPath });
        await ipc.connect();
        daemonInfo = await ipc.call("ping");
        ipc.close();
      } catch {
        daemonInfo = null;
      }
    }
    const fresh = registryStore.getData();
    const servers = Object.values(fresh.servers).map((s) => ({
      id: s.id,
      enabled: s.enabled,
      autoDiscovered: s.autoDiscovered,
      transport: s.transport,
      cachedTools: catalog.getToolCount(s.id),
      readOnly: Boolean(s.policy?.readOnly),
      sourceRef: s.sourceRef ? `${s.sourceRef.kind}:${s.sourceRef.key}` : "inline",
    }));
    const savings = catalog.estimateTokenSavings(fresh);
    const payload = {
      version: "2.0.0",
      registryPath,
      activeProfile: fresh.activeProfile || "default",
      daemon: daemonInfo || { running: false, socketPath: daemonPaths.socketPath },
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
        `mcproute v${p.version} | profile=${p.activeProfile} | daemon=${p.daemon.ok ? `running (pid ${p.daemon.pid})` : "stopped"}`,
        `Managed: ${p.servers.length} servers · ${p.tokenSavings.totalManagedTools} tools · ${p.indexedSkills} skills · ~${p.tokenSavings.savedTokensPerTurn.toLocaleString()} tokens saved/turn (${p.tokenSavings.savedPercent}%)`,
        "",
        `${pad("SERVER", 34)} ${pad("STATE", 10)} ${pad("TRANS", 7)} ${pad("TOOLS", 7)} ${pad("RO", 5)} SOURCE`,
        "-".repeat(82),
        ...p.servers.map(
          (s) =>
            `${pad(s.id, 34)} ${pad(s.enabled ? "enabled" : "disabled", 10)} ${pad(s.transport, 7)} ${pad(s.cachedTools, 7)} ${pad(s.readOnly ? "yes" : "no", 5)} ${s.sourceRef}`
        ),
      ];
      return lines.join("\n");
    });
    return;
  }

  if (cmd === "sync") {
    const report = syncDiscoveredSources({ registryStore, catalog, audit });
    const totalSkills = skills.getSkills(true).length;
    printOut({ ...report, totalSkills }, asJson, (r) =>
      `Synced sources: +${r.added.length} added, ${r.skipped.length} skipped, ${r.totalServers} total servers, ${r.totalSkills} skills.`
    );
    return;
  }

  if (cmd === "probe-missing") {
    const target = positionals[1] ? [positionals[1]] : null;
    const pool = new BackendPool({ registryStore, catalog, audit });
    try {
      const report = await probeMissingServers({ registryStore, pool, catalog, audit, serverIds: target });
      printOut(report, asJson, (r) => {
        const lines = [`Probed ${r.probed.length}/${r.totalAttempted} servers (${r.failed.length} failed):`];
        for (const ok of r.probed) lines.push(`  ✓ ${ok.id}: ${ok.cachedTools} tools cached`);
        for (const f of r.failed) lines.push(`  ✗ ${f.id}: ${f.error}`);
        return lines.join("\n");
      });
    } finally {
      await pool.closeAll();
    }
    return;
  }

  if (cmd === "search") {
    const query = positionals.slice(1).join(" ");
    const fresh = registryStore.getData();
    const matches = await catalog.searchAsync(fresh, {
      query,
      includeSchema: Boolean(flags.schema),
      limit: Number(flags.limit || 10),
      usageStats: audit.getUsageStats(),
    });
    const relatedSkills = flags.skills ? skills.search({ query, limit: 5 }) : undefined;
    printOut({ query, matches, ...(relatedSkills ? { relatedSkills } : {}) }, asJson, (r) => {
      const lines = [`Search: "${r.query}" (${r.matches.length} tool matches)`];
      for (const m of r.matches) {
        lines.push(`  [${m.score}] ${m.server}${m.tool ? `/${m.tool}` : " (unprobed)"} — ${m.summary}`);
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
      process.exit(1);
    }
    const spec = parseAddTarget(target, {
      id: typeof flags.id === "string" ? flags.id : null,
      runtime: typeof flags.runtime === "string" ? flags.runtime : null,
      headers: parseKeyValList(flags.header, ":"),
      env: parseKeyValList(flags.env, "="),
      readOnly: Boolean(flags.readonly),
    });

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
        probeError = err?.message || String(err);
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
    const migrated = [];
    const errors = [];
    if (flags.apply) {
      for (const item of report.servers) {
        if (item.recommendedAction !== "migrate_to_mcproute") continue;
        try {
          migrated.push(migrateDirectMcp({ configPath: item.configPath, serverKey: item.serverKey, registryStore, audit }));
        } catch (err) {
          errors.push({ serverKey: item.serverKey, error: err?.message || String(err) });
        }
      }
    }
    printOut({ ...report, applied: Boolean(flags.apply), migrated, errors }, asJson, (r) => {
      const lines = [
        `Direct MCP Token Audit: ${r.totalActiveDirectServers} active direct servers (~${r.totalEstimatedTokensPerTurn.toLocaleString()} tokens/turn)`,
        `Migratable: ${r.migratableCount} servers (~${r.migratableTokensPerTurn.toLocaleString()} tokens/turn savings)`,
        "",
        ...r.servers.map(
          (s) => `  [${s.client}] ${pad(s.serverKey, 24)} ~${pad(s.estimatedTokensPerTurn, 6)} tok/turn  -> ${s.recommendedAction}`
        ),
      ];
      if (r.applied) lines.push(`\nMigrated ${r.migrated.length} servers cleanly (${r.errors.length} errors).`);
      else if (r.migratableCount > 0) lines.push(`\nRun \`mcproute migrate --apply\` to migrate with automatic 0600 backups.`);
      return lines.join("\n");
    });
    return;
  }

  if (cmd === "attach") {
    const clientName = positionals[1];
    if (!clientName) {
      console.error("Usage: mcproute attach <antigravity|claude-code|claude-desktop|cursor> [--standalone]");
      process.exit(1);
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

  if (cmd === "profile") {
    const sub = positionals[1] || "list";
    const pool = new BackendPool({ registryStore, catalog, audit });
    const profiles = new ProfileManager({ registryStore, pool, audit });
    if (sub === "list") {
      const list = profiles.listProfiles();
      printOut({ active: profiles.getActiveProfile().name, profiles: list }, asJson, (r) =>
        r.profiles.map((p) => `${p.active ? "*" : " "} ${pad(p.name, 16)} ${p.readOnlyAll ? "[RO] " : "     "}${p.description}`).join("\n")
      );
      return;
    }
    if (sub === "use") {
      const name = positionals[2];
      if (!name) {
        console.error("Usage: mcproute profile use <name> [--persist]");
        process.exit(1);
      }
      const res = await profiles.setProfile(name, { persist: true });
      printOut(res, asJson, (r) => `Active profile set & persisted: ${r.profile} (${r.description})`);
      return;
    }
  }

  if (cmd === "daemon") {
    const sub = positionals[1] || "status";
    if (sub === "status") {
      const alive = await probeUnixSocket(daemonPaths.socketPath);
      if (!alive) {
        printOut({ running: false, socketPath: daemonPaths.socketPath }, asJson, () => `mcprouted is stopped (${daemonPaths.socketPath})`);
        return;
      }
      const ipc = new DaemonIpcClient({ socketPath: daemonPaths.socketPath });
      await ipc.connect();
      const ping = await ipc.call("ping");
      ipc.close();
      printOut({ running: true, ...ping }, asJson, (r) =>
        `mcprouted running (pid ${r.pid}, uptime ${r.uptimeSec}s, clients ${r.connectedClients}, profile ${r.activeProfile})${r.dashboardUrl ? `\nDashboard: ${r.dashboardUrl}` : ""}`
      );
      return;
    }
    if (sub === "start") {
      const port = Number(flags.port || 4319);
      const res = await ensureDaemonRunning({
        socketPath: daemonPaths.socketPath,
        registryPath,
        cachePath,
        auditPath,
        dashboard: Boolean(flags.dashboard),
        dashboardPort: port,
      });
      printOut(res, asJson, (r) =>
        r.started ? `mcprouted started on ${r.socketPath} (pid ${r.pid})` : `mcprouted already running on ${r.socketPath}`
      );
      return;
    }
    if (sub === "stop") {
      const alive = await probeUnixSocket(daemonPaths.socketPath);
      if (!alive) {
        printOut({ stopped: false, reason: "not_running" }, asJson, () => "mcprouted is not running.");
        return;
      }
      const ipc = new DaemonIpcClient({ socketPath: daemonPaths.socketPath });
      await ipc.connect();
      const res = await ipc.call("shutdown", {}, { useAdminToken: true });
      ipc.close();
      printOut({ stopped: true, ...res }, asJson, () => "mcprouted shutdown signal sent.");
      return;
    }
    if (sub === "plist") {
      const plist = generateLaunchAgentPlist({
        daemonEntryPath: path.join(__dirname, "daemon-entry.js"),
        registryPath,
        cachePath,
        auditPath,
        socketPath: daemonPaths.socketPath,
        dashboardPort: Number(flags.port || 4319),
      });
      if (flags.install) {
        const dest = path.join(os.homedir(), "Library", "LaunchAgents", "com.mcproute.daemon.plist");
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.mkdirSync(path.join(os.homedir(), ".mcproute", "logs"), { recursive: true, mode: 0o700 });
        fs.writeFileSync(dest, plist, { mode: 0o600 });
        printOut({ installed: true, path: dest }, asJson, () =>
          `Installed LaunchAgent plist at ${dest}\nLoad with: launchctl load -w "${dest}"`
        );
      } else {
        console.log(plist);
      }
      return;
    }
  }

  if (cmd === "dashboard") {
    const port = Number(flags.port || 4319);
    const runtime = createRouterRuntime({ registryPath, cachePath, auditPath, autoSyncOnBoot: false });
    const dash = await startDashboard({
      runtime,
      port,
      migrationAuditFn: () => auditDirectMcps({ schemaCacheRoot: data.autoSync?.schemaCacheRoot }),
    });
    console.log(`mcproute Control Center listening on ${dash.baseUrl}`);
    console.log(`Open URL (authenticated): ${dash.url}`);
    console.log(`Press Ctrl+C to stop.`);
    if (!flags["no-open"] && process.platform === "darwin") {
      execFile("/usr/bin/open", [dash.url], () => {});
    }
    const stop = async () => {
      await dash.close();
      await runtime.shutdown();
      process.exit(0);
    };
    process.on("SIGINT", stop);
    process.on("SIGTERM", stop);
    return;
  }

  if (cmd === "keychain") {
    const sub = positionals[1];
    const service = positionals[2];
    const account = positionals[3] || "";
    const kc = new KeychainResolver();
    if (sub === "set" && service) {
      const secret = await readSecretFromStdinOrPrompt(`Enter secret for ${service}${account ? `/${account}` : ""}: `);
      const res = kc.setSecret(service, account || null, secret);
      printOut({ saved: true, ...res, ref: `\${keychain:${res.service}${res.account ? `/${res.account}` : ""}}` }, asJson, (r) =>
        `Saved in macOS Keychain. Reference in registry.json as: ${r.ref}`
      );
      return;
    }
    if (sub === "test" && service) {
      const ref = account ? `${service}/${account}` : service;
      const val = kc.getSecret(ref);
      printOut({ found: Boolean(val), length: val.length, ref }, asJson, (r) =>
        r.found ? `Found Keychain secret for "${r.ref}" (${r.length} chars).` : `No Keychain secret found for "${r.ref}".`
      );
      return;
    }
    console.error("Usage: mcproute keychain set|test <service> [account]");
    process.exit(1);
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
    const tail = Number(flags.tail || 30);
    const events = audit.readEvents({ limit: tail, server: typeof flags.server === "string" ? flags.server : null });
    printOut({ count: events.length, events }, asJson, (r) =>
      r.events.map((e) => `${(e.ts || "").slice(0, 19)}  ${pad(e.event, 22)} ${e.server || ""}${e.tool ? `/${e.tool}` : ""} ${e.reason || e.error || ""}`).join("\n")
    );
    return;
  }

  printUsage();
  process.exit(1);
}

main().catch((err) => {
  console.error(`mcproute error: ${err?.message || err}`);
  process.exit(1);
});
