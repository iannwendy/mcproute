import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { RegistryStore } from "../src/config.js";
import {
  attachToClient,
  auditDirectMcps,
  generateLaunchAgentPlist,
  generateMetadataFromTools,
  migrateDirectMcp,
  parseAddTarget,
} from "../src/onboarding.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cliPath = path.join(__dirname, "..", "src", "cli.js");
const mockBackendPath = path.join(__dirname, "fixtures", "mock-backend.js");

test("onboarding parses npm/http/sse/uvx/docker/script targets, audits direct MCPs, migrates with zero-secret sourceRef, attaches clients, and builds XML-escaped LaunchAgent plist", () => {
  const npmSpec = parseAddTarget("@modelcontextprotocol/server-postgres", { readOnly: true });
  assert.equal(npmSpec.id, "postgres");
  assert.equal(npmSpec.transport, "stdio");
  assert.equal(npmSpec.policy.readOnly, true);

  const sseSpec = parseAddTarget("https://mcp.example.com/v1/sse");
  assert.equal(sseSpec.transport, "sse");

  const httpSpec = parseAddTarget("https://mcp.figma.com/mcp");
  assert.equal(httpSpec.transport, "http");
  assert.equal(httpSpec.id, "figma");

  const uvxSpec = parseAddTarget("uvx:mcp-server-sqlite");
  assert.equal(uvxSpec.id, "sqlite");

  const dockerSpec = parseAddTarget("docker:ghcr.io/org/mcp-tool:latest");
  assert.equal(dockerSpec.args[0], "run");

  const meta = generateMetadataFromTools("demo", [
    { name: "query_bigquery", description: "Run SQL queries on BigQuery tables" },
    { name: "list_datasets", description: "List BigQuery datasets" },
  ]);
  assert.ok(meta.tags.includes("bigquery"));
  assert.ok(meta.description.includes("query_bigquery"));

  // Audit & migrate direct MCP with backup + zero-secret sourceRef
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-onboard-"));
  try {
    const clientCfg = path.join(tmpDir, "mcp_config.json");
    const regPath = path.join(tmpDir, "registry.json");
    fs.writeFileSync(
      clientCfg,
      JSON.stringify({
        mcpServers: {
          heavy: { command: "node", args: [mockBackendPath], env: { SECRET: "keep-out-of-registry" } },
          oauthOnly: { url: "https://g.co/mcp", authProviderType: "google_credentials" },
        },
      })
    );
    fs.writeFileSync(regPath, JSON.stringify({ version: 2, servers: {} }));

    const auditRes = auditDirectMcps({ targets: [{ client: "antigravity", path: clientCfg, rootKey: "mcpServers" }], schemaCacheRoot: path.join(tmpDir, "none") });
    assert.equal(auditRes.totalActiveDirectServers, 2);
    assert.equal(auditRes.migratableCount, 1);
    assert.equal(auditRes.servers.find((s) => s.serverKey === "oauthOnly")?.recommendedAction, "keep_plugin_oauth");

    const store = new RegistryStore(regPath);
    const mig = migrateDirectMcp({ configPath: clientCfg, serverKey: "heavy", registryStore: store });
    assert.equal(mig.migrated, true);
    assert.ok(fs.existsSync(mig.backupPath));
    assert.ok(!fs.readFileSync(regPath, "utf8").includes("keep-out-of-registry"), "Migration must not copy secrets");
    assert.equal(JSON.parse(fs.readFileSync(clientCfg, "utf8")).mcpServers.heavy.disabled, true);

    // Attach to a client config safely
    const attachCfg = path.join(tmpDir, "cursor.json");
    const attached = attachToClient("cursor", { indexPath: cliPath, sharedDaemon: true, configPathOverride: attachCfg });
    assert.equal(attached.attached, true);
    const written = JSON.parse(fs.readFileSync(attachCfg, "utf8"));
    assert.equal(written.mcpServers.router.env.MCP_ROUTER_MODE, "daemon");

    // LaunchAgent plist XML escaping
    const plist = generateLaunchAgentPlist({
      daemonEntryPath: "/tmp/a&b/daemon.js",
      registryPath: regPath,
      cachePath: path.join(tmpDir, "cache.json"),
      auditPath: path.join(tmpDir, "audit.jsonl"),
      socketPath: path.join(tmpDir, "s.sock"),
    });
    assert.ok(plist.includes("com.mcproute.daemon"));
    assert.ok(plist.includes("/tmp/a&amp;b/daemon.js"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI subprocess supports add (with live probe-and-sleep), status --json, search --json, profile list, and audit --stats", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-cli-"));
  const regPath = path.join(tmpDir, "registry.json");
  const cachePath = path.join(tmpDir, "catalog-cache.json");
  const auditPath = path.join(tmpDir, "audit.jsonl");

  fs.writeFileSync(regPath, JSON.stringify({ version: 2, autoSync: { enabled: false, hostConfigPath: null }, skillRoots: [], servers: {} }));
  const env = {
    ...process.env,
    MCP_ROUTER_REGISTRY: regPath,
    MCP_ROUTER_CACHE: cachePath,
    MCP_ROUTER_AUDIT: auditPath,
    MCP_ROUTER_SOCKET: path.join(tmpDir, "nonexistent.sock"),
  };

  try {
    // 1. mcproute add <local mock-backend.js> --id cli-mock --json
    const addOut = JSON.parse(
      execFileSync(process.execPath, [cliPath, "add", mockBackendPath, "--id", "cli-mock", "--json"], { env, encoding: "utf8" })
    );
    assert.equal(addOut.added, true);
    assert.equal(addOut.probed, true);
    assert.equal(addOut.cachedTools, 3);

    // 2. mcproute status --json
    const stOut = JSON.parse(execFileSync(process.execPath, [cliPath, "status", "--json"], { env, encoding: "utf8" }));
    assert.equal(stOut.servers[0]?.id, "cli-mock");
    assert.equal(stOut.servers[0]?.cachedTools, 3);

    // 3. mcproute search echo --json
    const searchOut = JSON.parse(execFileSync(process.execPath, [cliPath, "search", "echo", "--json"], { env, encoding: "utf8" }));
    assert.equal(searchOut.matches[0]?.tool, "echo_message");

    // 4. mcproute profile list --json
    const profOut = JSON.parse(execFileSync(process.execPath, [cliPath, "profile", "list", "--json"], { env, encoding: "utf8" }));
    assert.ok(profOut.profiles.some((p) => p.name === "data-gcp"));

    // 5. mcproute audit --stats --json
    const auditOut = JSON.parse(execFileSync(process.execPath, [cliPath, "audit", "--stats", "--json"], { env, encoding: "utf8" }));
    assert.equal(typeof auditOut.totalCalls, "number");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
