import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { expandHome, parseJsonc } from "./config.js";
import { RESERVED_SERVER_IDS, VALID_SERVER_ID_RE } from "./schemas.js";

const SAFE_PKG_RE = /^[A-Za-z0-9@._/:-]{1,200}$/;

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
  if (!clean || !/^[a-z0-9]/.test(clean) || RESERVED_SERVER_IDS.has(clean)) {
    clean = `mcp-${clean || "server"}`.slice(0, 48);
  }
  return clean;
}

function validateExplicitId(id) {
  if (!id) return null;
  const clean = String(id).trim();
  if (!VALID_SERVER_ID_RE.test(clean) || RESERVED_SERVER_IDS.has(clean)) {
    throw new Error(`Invalid or reserved server ID "${id}". Must match /^[a-z0-9][a-z0-9_-]{0,63}$/ and cannot be "all".`);
  }
  return clean;
}

function detectEntryTransport(entry) {
  const url = entry?.url || entry?.serverUrl;
  if (entry?.transport === "sse" || (typeof url === "string" && /\/sse(\?|$)/i.test(url))) {
    return "sse";
  }
  return url ? "http" : "stdio";
}

function assertSafePackageToken(pkg, label) {
  const clean = String(pkg || "").trim();
  if (!clean || clean.startsWith("-") || !SAFE_PKG_RE.test(clean)) {
    throw new Error(`Invalid ${label} target "${pkg}": cannot be empty, start with "-", or contain shell/whitespace characters.`);
  }
  return clean;
}

function atomicWritePrivateJson(targetPath, obj) {
  const tmp = `${targetPath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(obj, null, 2)}\n`, { mode: 0o600, flag: "wx" });
  fs.renameSync(tmp, targetPath);
}

function createBackup(fullPath, rawText, tag = "") {
  const suffix = `${Date.now()}-${tag ? `${slugifyId(tag)}-` : ""}${crypto.randomBytes(4).toString("hex")}`;
  const backupPath = `${fullPath}.mcproute-bak-${suffix}`;
  fs.writeFileSync(backupPath, rawText, { mode: 0o600, flag: "wx" });
  return backupPath;
}

/**
 * Smart target parser for `mcproute add <target>`:
 * Supports HTTP/SSE URLs, local .js/.py/executable scripts, `uvx:<pkg>`, `docker:<image>`, or npm packages (`npx -y`).
 */
export function parseAddTarget(target, { id = null, runtime = null, headers = {}, env = {}, readOnly = false } = {}) {
  const raw = String(target || "").trim();
  if (!raw) throw new Error("Target is required (npm package, URL, local script, uvx:<pkg>, or docker:<image>).");
  const explicitId = validateExplicitId(id);

  // Reject unsupported URI schemes like file://, ftp://, git+ssh:// explicitly!
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) && !/^https?:\/\//i.test(raw)) {
    throw new Error(`Unsupported URL scheme in "${raw}". Only http:// and https:// are supported.`);
  }

  if (/^https?:\/\//i.test(raw)) {
    const u = new URL(raw);
    const isSse = /\/sse(\?|$)/i.test(u.pathname) || runtime === "sse";
    const derivedId = explicitId || slugifyId(u.hostname.replace(/^mcp\.|^api\./, "").split(".")[0]);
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
    const pkg = assertSafePackageToken(raw.startsWith("uvx:") ? raw.slice(4) : raw, "uvx");
    const derivedId = explicitId || slugifyId(pkg);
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
    const image = assertSafePackageToken(raw.startsWith("docker:") ? raw.slice(7) : raw, "docker image");
    const derivedId = explicitId || slugifyId(image.split("/").pop()?.split(":")[0] || "docker");
    // Forward env variable NAMES via `-e KEY` (values remain in process env, off argv!)
    const envFlags = Object.keys(env || {}).flatMap((k) => (/^[A-Za-z_][A-Za-z0-9_]*$/.test(k) ? ["-e", k] : []));
    return {
      id: derivedId,
      transport: "stdio",
      command: resolveExecutable("docker"),
      args: ["run", "-i", "--rm", ...envFlags, image],
      env,
      description: `Docker MCP server (${image}).`,
      tags: [derivedId, "docker"],
      policy: { readOnly: Boolean(readOnly), allowTools: [], denyTools: [] },
    };
  }

  const looksLikeLocalPath = raw.startsWith("./") || raw.startsWith("../") || raw.startsWith("/") || raw.startsWith("~/");
  const expanded = expandHome(raw);
  if (fs.existsSync(expanded) && fs.statSync(expanded).isFile()) {
    const absPath = path.resolve(expanded);
    const ext = path.extname(absPath).toLowerCase();
    const derivedId = explicitId || slugifyId(path.basename(absPath, ext));
    let command;
    let args;
    if (ext === ".py") {
      command = resolveExecutable("python3");
      args = [absPath];
    } else if (ext === ".js" || ext === ".mjs" || ext === ".cjs") {
      command = process.execPath;
      args = [absPath];
    } else {
      // Direct executable binary or shell script
      command = absPath;
      args = [];
    }
    return {
      id: derivedId,
      transport: "stdio",
      command,
      args,
      env,
      description: `Local MCP server (${path.basename(absPath)}).`,
      tags: [derivedId, "local"],
      policy: { readOnly: Boolean(readOnly), allowTools: [], denyTools: [] },
    };
  }
  if (looksLikeLocalPath) {
    throw new Error(`Local MCP target file not found: "${expanded}".`);
  }

  const pkg = assertSafePackageToken(raw, "npm package");
  const derivedId = explicitId || slugifyId(pkg);
  return {
    id: derivedId,
    transport: "stdio",
    command: resolveExecutable("npx"),
    args: ["-y", pkg],
    env,
    description: `NPM MCP server (${pkg}).`,
    tags: [derivedId, "npm"],
    policy: { readOnly: Boolean(readOnly), allowTools: [], denyTools: [] },
  };
}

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
    { client: "antigravity", path: path.join(home, ".gemini", "config", "mcp_config.json"), rootKey: "mcpServers", supportsDisabled: true },
    { client: "claude-code", path: path.join(home, ".claude.json"), rootKey: "mcpServers", supportsDisabled: false },
    {
      client: "claude-desktop",
      path: path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
      rootKey: "mcpServers",
      supportsDisabled: false,
    },
    { client: "cursor", path: path.join(home, ".cursor", "mcp.json"), rootKey: "mcpServers", supportsDisabled: true },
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
          transport: detectEntryTransport(entry),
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

export function migrateDirectMcp({ configPath, serverKey, clientName = "", registryStore, audit }) {
  const fullPath = expandHome(configPath);
  if (!fs.existsSync(fullPath)) throw new Error(`Config file not found: ${fullPath}`);
  const realTarget = fs.lstatSync(fullPath).isSymbolicLink() ? fs.realpathSync(fullPath) : fullPath;

  const rawText = fs.readFileSync(realTarget, "utf8");
  const parsed = rawText.trim() ? parseJsonc(rawText) : {};
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Invalid JSON object in ${realTarget}`);
  }
  const map = parsed.mcpServers;
  if (!map || !Object.prototype.hasOwnProperty.call(map, serverKey)) {
    throw new Error(`Server "${serverKey}" not found in ${realTarget}`);
  }
  const entry = map[serverKey];
  if (entry.authProviderType) {
    throw new Error(`Server "${serverKey}" requires host OAuth (${entry.authProviderType}) and should stay as a plugin.`);
  }

  const backupPath = createBackup(realTarget, rawText, serverKey);

  // Disambiguate colliding server IDs cleanly so existing registry entries are never clobbered
  let id = slugifyId(serverKey);
  const existing = registryStore.getServer(id);
  if (existing && existing.sourceRef?.path !== realTarget) {
    id = slugifyId(clientName ? `${id}-${clientName}` : `${id}-migrated`);
  }

  const transport = detectEntryTransport(entry);
  map[serverKey] = { ...entry, disabled: true };
  atomicWritePrivateJson(realTarget, parsed);

  registryStore.upsertServer(id, {
    enabled: true,
    autoDiscovered: false,
    sourceRef: { kind: "mcp_config", path: realTarget, key: serverKey },
    transport,
    description: `Migrated from ${path.basename(realTarget)} (${serverKey}) via zero-secret sourceRef.`,
    tags: [id, serverKey, "migrated"],
  });

  audit?.log("server_migrated", { id, serverKey, configPath: realTarget, backupPath, transport });
  const clientInfo = getKnownClientConfigs().find((c) => c.client === clientName);
  const note =
    clientInfo && !clientInfo.supportsDisabled
      ? `Note: ${clientName} ignores "disabled: true" — you may remove "${serverKey}" from ${realTarget} once verified.`
      : undefined;
  return { migrated: true, id, serverKey, transport, backupPath, ...(note ? { note } : {}) };
}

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
  let realTarget = targetPath;
  let parsed = {};
  let backupPath = null;
  if (fs.existsSync(targetPath)) {
    if (fs.lstatSync(targetPath).isSymbolicLink()) {
      realTarget = fs.realpathSync(targetPath);
    }
    const raw = fs.readFileSync(realTarget, "utf8");
    backupPath = createBackup(realTarget, raw, `attach-${clientName}`);
    parsed = raw.trim() ? parseJsonc(raw) : {};
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`Existing config ${realTarget} is not a JSON object.`);
    }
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

  atomicWritePrivateJson(realTarget, parsed);
  return { attached: true, client: clientName, configPath: realTarget, backupPath, sharedDaemon };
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
 * Generate a hardened macOS LaunchAgent plist:
 * - Umask 0077 (63) so log files are created 0600
 * - KeepAlive on crash only (`SuccessfulExit: false`) so `mcproute daemon stop` stays stopped!
 * - Includes merged PATH so `uvx` / Homebrew / node toolchains resolve under launchd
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
  if (!Number.isInteger(dashboardPort) || dashboardPort < 1 || dashboardPort > 65535) {
    throw new Error(`Invalid dashboardPort "${dashboardPort}" (must be integer 1..65535).`);
  }
  const args = [nodeBin, daemonEntryPath];
  if (enableDashboard) args.push("--dashboard");
  const mergedPath = [
    path.dirname(nodeBin),
    path.join(os.homedir(), ".local", "bin"),
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
  ].join(":");

  const envEntries = {
    PATH: mergedPath,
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
    <key>Umask</key>
    <integer>63</integer>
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
    <dict>
      <key>SuccessfulExit</key>
      <false/>
    </dict>
    <key>StandardOutPath</key>
    <string>${escapeXml(path.join(logDir, "mcprouted.out.log"))}</string>
    <key>StandardErrorPath</key>
    <string>${escapeXml(path.join(logDir, "mcprouted.err.log"))}</string>
  </dict>
</plist>
`;
}
