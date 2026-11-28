import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { expandHome, parseJsonc } from "./config.js";

function resolveExecutable(name) {
  try {
    const out = execFileSync("/usr/bin/which", [name], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    if (out) return out;
  } catch {
    // fallback to bare name
  }
  return name;
}

function slugifyId(raw) {
  let clean = String(raw || "")
    .toLowerCase()
    .replace(/^@[^/]+\//, "")
    .replace(/@[^@]+$/, "")
    .replace(/^mcp-server-|^server-|-mcp$/g, "")
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  if (!clean || !/^[a-z0-9]/.test(clean) || clean === "all") {
    clean = `mcp-${clean || "server"}`.slice(0, 48);
  }
  return clean;
}

/**
 * Smart target parser for `mcproute add <target>`:
 * Supports HTTP/SSE URLs, local .js/.py scripts, `uvx:<pkg>`, `docker:<image>`, or npm packages (`npx -y`).
 */
export function parseAddTarget(target, { id = null, runtime = null, headers = {}, env = {}, readOnly = false } = {}) {
  const raw = String(target || "").trim();
  if (!raw) throw new Error("Target is required (npm package, URL, local script, uvx:<pkg>, or docker:<image>).");

  if (/^https?:\/\//i.test(raw)) {
    const u = new URL(raw);
    const isSse = /\/sse(\?|$)/i.test(u.pathname) || runtime === "sse";
    const derivedId = id || slugifyId(u.hostname.replace(/^mcp\.|^api\./, "").split(".")[0]);
    return {
      id: derivedId,
      transport: isSse ? "sse" : "http",
      url: raw,
      headers,
      description: `Remote ${isSse ? "SSE" : "Streamable HTTP"} MCP server at ${u.hostname}.`,
      tags: [derivedId, u.hostname, isSse ? "sse" : "http"],
      policy: { readOnly: Boolean(readOnly), allowTools: [], denyTools: [] },
    };
  }

  if (raw.startsWith("uvx:") || runtime === "uvx") {
    const pkg = raw.startsWith("uvx:") ? raw.slice(4) : raw;
    const derivedId = id || slugifyId(pkg);
    return {
      id: derivedId,
      transport: "stdio",
      command: resolveExecutable("uvx"),
      args: [pkg],
      env,
      description: `Python uvx MCP server (${pkg}).`,
      tags: [derivedId, "python", "uvx"],
      policy: { readOnly: Boolean(readOnly), allowTools: [], denyTools: [] },
    };
  }

  if (raw.startsWith("docker:") || runtime === "docker") {
    const image = raw.startsWith("docker:") ? raw.slice(7) : raw;
    const derivedId = id || slugifyId(image.split("/").pop()?.split(":")[0] || "docker");
    return {
      id: derivedId,
      transport: "stdio",
      command: resolveExecutable("docker"),
      args: ["run", "-i", "--rm", image],
      env,
      description: `Docker MCP server (${image}).`,
      tags: [derivedId, "docker"],
      policy: { readOnly: Boolean(readOnly), allowTools: [], denyTools: [] },
    };
  }

  const expanded = expandHome(raw);
  if (fs.existsSync(expanded) && fs.statSync(expanded).isFile()) {
    const absPath = path.resolve(expanded);
    const ext = path.extname(absPath).toLowerCase();
    const derivedId = id || slugifyId(path.basename(absPath, ext));
    const command = ext === ".py" ? resolveExecutable("python3") : process.execPath;
    return {
      id: derivedId,
      transport: "stdio",
      command,
      args: [absPath],
      env,
      description: `Local script MCP server (${path.basename(absPath)}).`,
      tags: [derivedId, "local"],
      policy: { readOnly: Boolean(readOnly), allowTools: [], denyTools: [] },
    };
  }

  // Default: npm package executed via npx -y
  const derivedId = id || slugifyId(raw);
  return {
    id: derivedId,
    transport: "stdio",
    command: resolveExecutable("npx"),
    args: ["-y", raw],
    env,
    description: `NPM MCP server (${raw}).`,
    tags: [derivedId, "npm"],
    policy: { readOnly: Boolean(readOnly), allowTools: [], denyTools: [] },
  };
}

/**
 * Derive rich search description & keywords directly from probed live tool schemas.
 */
export function generateMetadataFromTools(id, tools = [], fallbackDescription = "") {
  if (!Array.isArray(tools) || tools.length === 0) {
    return { description: fallbackDescription || `MCP server "${id}"`, tags: [id] };
  }
  const sampleNames = tools.slice(0, 6).map((t) => t.name).join(", ");
  const description = `${fallbackDescription ? `${fallbackDescription} ` : ""}Provides ${tools.length} tools including ${sampleNames}.`.trim();

  const wordCounts = new Map();
  const stop = new Set(["the", "and", "for", "with", "from", "this", "that", "into", "get", "set", "use", "tool"]);
  for (const t of tools) {
    const words = `${t.name} ${t.description || ""}`
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((w) => w.length >= 3 && !stop.has(w));
    for (const w of words) {
      wordCounts.set(w, (wordCounts.get(w) || 0) + 1);
    }
  }
  const topTags = [...wordCounts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 10)
    .map(([w]) => w);
  return {
    description,
    tags: [...new Set([id, ...topTags])],
  };
}

export function getKnownClientConfigs() {
  const home = os.homedir();
  return [
    { client: "antigravity", path: path.join(home, ".gemini", "config", "mcp_config.json"), rootKey: "mcpServers" },
    { client: "claude-code", path: path.join(home, ".claude.json"), rootKey: "mcpServers" },
    {
      client: "claude-desktop",
      path: path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
      rootKey: "mcpServers",
    },
    { client: "cursor", path: path.join(home, ".cursor", "mcp.json"), rootKey: "mcpServers" },
  ];
}

function estimateDirectServerTokens(serverKey, schemaCacheRoot) {
  if (schemaCacheRoot) {
    const dir = path.join(expandHome(schemaCacheRoot), serverKey);
    if (fs.existsSync(dir)) {
      try {
        let chars = 0;
        let tools = 0;
        for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
          if (!ent.isFile() || !ent.name.endsWith(".json")) continue;
          chars += fs.statSync(path.join(dir, ent.name)).size;
          tools += 1;
        }
        if (tools > 0) return { tools, estimatedTokens: Math.ceil(chars / 4), source: "schema_cache" };
      } catch {
        // fallback
      }
    }
  }
  return { tools: null, estimatedTokens: 1800, source: "estimate" };
}

/**
 * Scan directly-mounted MCP configs across AI clients and quantify context token bloat.
 */
export function auditDirectMcps({ targets = null, schemaCacheRoot = "~/.gemini/antigravity/mcp" } = {}) {
  const configs = targets || getKnownClientConfigs();
  const findings = [];

  for (const cfg of configs) {
    const fullPath = expandHome(cfg.path);
    if (!fs.existsSync(fullPath)) continue;
    try {
      const parsed = parseJsonc(fs.readFileSync(fullPath, "utf8"));
      const map = parsed?.[cfg.rootKey || "mcpServers"] || {};
      for (const [key, entry] of Object.entries(map)) {
        if (!entry || typeof entry !== "object") continue;
        if (entry.disabled === true) continue;
        if (key === "router" || key === "mcp-router" || key === "mcproute") continue;
        const est = estimateDirectServerTokens(key, schemaCacheRoot);
        const requiresOAuth = Boolean(entry.authProviderType);
        findings.push({
          client: cfg.client,
          configPath: fullPath,
          serverKey: key,
          transport: entry.url || entry.serverUrl ? "http" : "stdio",
          requiresOAuth,
          tools: est.tools,
          estimatedTokensPerTurn: est.estimatedTokens,
          estimateSource: est.source,
          recommendedAction: requiresOAuth
            ? "keep_plugin_oauth"
            : est.tools !== null && est.tools <= 5
              ? "keep_lightweight"
              : "migrate_to_mcproute",
        });
      }
    } catch {
      // Skip unreadable client configs
    }
  }

  findings.sort((a, b) => b.estimatedTokensPerTurn - a.estimatedTokensPerTurn);
  const migratable = findings.filter((f) => f.recommendedAction === "migrate_to_mcproute");
  return {
    totalActiveDirectServers: findings.length,
    migratableCount: migratable.length,
    totalEstimatedTokensPerTurn: findings.reduce((acc, f) => acc + f.estimatedTokensPerTurn, 0),
    migratableTokensPerTurn: migratable.reduce((acc, f) => acc + f.estimatedTokensPerTurn, 0),
    servers: findings,
  };
}

/**
 * Safely migrate a directly-mounted MCP server into mcproute via zero-secret `sourceRef`:
 * creates a 0600 backup, sets `disabled: true` in source config, and adds a sourceRef entry to registry.json.
 */
export function migrateDirectMcp({ configPath, serverKey, registryStore, audit }) {
  const fullPath = expandHome(configPath);
  if (!fs.existsSync(fullPath)) throw new Error(`Config file not found: ${fullPath}`);

  const rawText = fs.readFileSync(fullPath, "utf8");
  const parsed = parseJsonc(rawText);
  const map = parsed.mcpServers;
  if (!map || !Object.prototype.hasOwnProperty.call(map, serverKey)) {
    throw new Error(`Server "${serverKey}" not found in ${fullPath}`);
  }
  const entry = map[serverKey];
  if (entry.authProviderType) {
    throw new Error(`Server "${serverKey}" requires host OAuth (${entry.authProviderType}) and should stay as a plugin.`);
  }

  const backupPath = `${fullPath}.mcproute-bak-${Date.now()}`;
  fs.writeFileSync(backupPath, rawText, { mode: 0o600 });

  map[serverKey] = { ...entry, disabled: true };
  const tmp = `${fullPath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(parsed, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, fullPath);

  const id = slugifyId(serverKey);
  registryStore.upsertServer(id, {
    enabled: true,
    autoDiscovered: false,
    sourceRef: { kind: "mcp_config", path: fullPath, key: serverKey },
    transport: entry.url || entry.serverUrl ? "http" : "stdio",
    description: `Migrated from ${path.basename(fullPath)} (${serverKey}) via zero-secret sourceRef.`,
    tags: [id, serverKey, "migrated"],
  });

  audit?.log("server_migrated", { id, serverKey, configPath: fullPath, backupPath });
  return { migrated: true, id, serverKey, backupPath };
}

/**
 * Attach mcproute into an AI client's MCP configuration file safely with automatic backup.
 */
export function attachToClient(
  clientName,
  { indexPath, sharedDaemon = true, configPathOverride = null, socketPath = null } = {}
) {
  const known = getKnownClientConfigs();
  let targetPath = configPathOverride ? expandHome(configPathOverride) : null;
  if (!targetPath) {
    const match = known.find((k) => k.client === clientName);
    if (!match) {
      throw new Error(`Unsupported client "${clientName}". Supported: ${known.map((k) => k.client).join(", ")}`);
    }
    targetPath = match.path;
  }

  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  let parsed = {};
  let backupPath = null;
  if (fs.existsSync(targetPath)) {
    const raw = fs.readFileSync(targetPath, "utf8");
    backupPath = `${targetPath}.mcproute-bak-${Date.now()}`;
    fs.writeFileSync(backupPath, raw, { mode: 0o600 });
    parsed = parseJsonc(raw);
  }

  parsed.mcpServers = parsed.mcpServers || {};
  const args = [path.resolve(indexPath)];
  if (sharedDaemon) args.push("--daemon");
  parsed.mcpServers.router = {
    command: process.execPath,
    args,
    ...(sharedDaemon
      ? {
          env: {
            MCP_ROUTER_MODE: "daemon",
            ...(socketPath ? { MCP_ROUTER_SOCKET: socketPath } : {}),
          },
        }
      : {}),
  };

  const tmp = `${targetPath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(parsed, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, targetPath);

  return { attached: true, client: clientName, configPath: targetPath, backupPath, sharedDaemon };
}

function escapeXml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/**
 * Generate a macOS LaunchAgent plist so `mcprouted` + Control Center auto-start on login.
 */
export function generateLaunchAgentPlist({
  nodeBin = process.execPath,
  daemonEntryPath,
  registryPath,
  cachePath,
  auditPath,
  socketPath,
  dashboardPort = 4319,
  enableDashboard = true,
  logDir = path.join(os.homedir(), ".mcproute", "logs"),
} = {}) {
  const args = [nodeBin, daemonEntryPath];
  if (enableDashboard) args.push("--dashboard");
  const envEntries = {
    MCP_ROUTER_REGISTRY: registryPath,
    MCP_ROUTER_CACHE: cachePath,
    MCP_ROUTER_AUDIT: auditPath,
    MCP_ROUTER_SOCKET: socketPath,
    ...(enableDashboard ? { MCP_ROUTER_DASHBOARD: "1", MCP_ROUTER_DASHBOARD_PORT: String(dashboardPort) } : {}),
  };

  const argsXml = args.map((a) => `      <string>${escapeXml(a)}</string>`).join("\n");
  const envXml = Object.entries(envEntries)
    .filter(([, v]) => v)
    .map(([k, v]) => `      <key>${escapeXml(k)}</key>\n      <string>${escapeXml(v)}</string>`)
    .join("\n");

  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>Label</key>
    <string>com.mcproute.daemon</string>
    <key>ProgramArguments</key>
    <array>
${argsXml}
    </array>
    <key>EnvironmentVariables</key>
    <dict>
${envXml}
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>${escapeXml(path.join(logDir, "mcprouted.out.log"))}</string>
    <key>StandardErrorPath</key>
    <string>${escapeXml(path.join(logDir, "mcprouted.err.log"))}</string>
  </dict>
</plist>
`;
}
