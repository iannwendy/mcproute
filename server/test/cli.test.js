import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { parseFlags } from "../src/cli.js";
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

test("parseFlags handles --help, boolean flags before queries, -- terminator, and rejects missing values", () => {
  const helpParsed = parseFlags(["--help"]);
  assert.equal(helpParsed.flags.help, true);

  const searchParsed = parseFlags(["search", "--skills", "bigquery", "--limit", "5"]);
  assert.deepEqual(searchParsed.positionals, ["search", "bigquery"]);
  assert.equal(searchParsed.flags.skills, true);
  assert.equal(searchParsed.flags.limit, "5");

  const installParsed = parseFlags(["daemon", "--install", "plist"]);
  assert.deepEqual(installParsed.positionals, ["daemon", "plist"]);
  assert.equal(installParsed.flags.install, true);

  assert.throws(() => parseFlags(["dashboard", "--port"]), /requires a value/);
});

test("onboarding parses targets safely (rejects flag injection/bad schemes/reserved IDs), migrates multi-server & SSE without clobbering backups, attaches empty configs, and builds hardened LaunchAgent plist", () => {
  const npmSpec = parseAddTarget("@modelcontextprotocol/server-postgres", { readOnly: true });
  assert.equal(npmSpec.id, "postgres");
  assert.equal(npmSpec.transport, "stdio");
  assert.equal(npmSpec.policy.readOnly, true);

  // Reject unsafe schemes, flag injection, empty prefixes, missing local path, reserved IDs
  assert.throws(() => parseAddTarget("file:///etc/passwd"), /Unsupported URL scheme/);
  assert.throws(() => parseAddTarget("uvx:--evil"), /Invalid uvx/);
  assert.throws(() => parseAddTarget("docker:"), /Invalid docker/);
  assert.throws(() => parseAddTarget("./does-not-exist-script.js"), /not found/);
  assert.throws(() => parseAddTarget("valid-pkg", { id: "all" }), /Invalid or reserved server ID/);

  const dockerSpec = parseAddTarget("docker:ghcr.io/org/mcp-tool:latest", { env: { API_TOKEN: "${keychain:svc/acct}" } });
  assert.ok(dockerSpec.args.includes("-e") && dockerSpec.args.includes("API_TOKEN"));
  assert.ok(!dockerSpec.args.includes("${keychain:svc/acct}"), "Docker args must pass env key name only, never value");

  const meta = generateMetadataFromTools("demo", [
    { name: "query_bigquery", description: "Run SQL queries on BigQuery tables" },
  ]);
  assert.ok(meta.tags.includes("bigquery"));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-onboard-"));
  try {
    const clientCfg = path.join(tmpDir, "mcp_config.json");
    const regPath = path.join(tmpDir, "registry.json");
    fs.writeFileSync(
      clientCfg,
      JSON.stringify({
        mcpServers: {
          heavy1: { command: "node", args: [mockBackendPath], env: { SECRET: "keep-out-of-registry" } },
          sseSrv: { url: "https://mcp.example.com/v1/sse" },
          oauthOnly: { url: "https://g.co/mcp", authProviderType: "google_credentials" },
        },
      })
    );
    fs.writeFileSync(regPath, JSON.stringify({ version: 2, servers: {} }));

    const auditRes = auditDirectMcps({
      targets: [{ client: "antigravity", path: clientCfg, rootKey: "mcpServers" }],
      schemaCacheRoot: path.join(tmpDir, "none"),
    });
    assert.equal(auditRes.totalActiveDirectServers, 3);
    assert.equal(auditRes.migratableCount, 2);

    const store = new RegistryStore(regPath);
    // Migrate 2 servers synchronously in <1ms -> BOTH get distinct backups AND SSE transport is preserved!
    const mig1 = migrateDirectMcp({ configPath: clientCfg, serverKey: "heavy1", clientName: "antigravity", registryStore: store });
    const mig2 = migrateDirectMcp({ configPath: clientCfg, serverKey: "sseSrv", clientName: "antigravity", registryStore: store });
    assert.notEqual(mig1.backupPath, mig2.backupPath, "Distinct backups must never overwrite each other");
    assert.ok(fs.existsSync(mig1.backupPath) && fs.existsSync(mig2.backupPath));
    assert.equal(mig2.transport, "sse");
    assert.equal(store.getServer("ssesrv").transport, "sse");
    assert.ok(!fs.readFileSync(regPath, "utf8").includes("keep-out-of-registry"));

    // Attach to an empty existing file succeeds cleanly
    const attachCfg = path.join(tmpDir, "empty.json");
    fs.writeFileSync(attachCfg, "   ");
    const attached = attachToClient("cursor", { indexPath: cliPath, sharedDaemon: true, configPathOverride: attachCfg });
    assert.equal(attached.attached, true);
    assert.equal(JSON.parse(fs.readFileSync(attachCfg, "utf8")).mcpServers.router.env.MCP_ROUTER_MODE, "daemon");

    // LaunchAgent plist has Umask 63 (0077), SuccessfulExit=false, PATH, and XML escaping
    const plist = generateLaunchAgentPlist({
      daemonEntryPath: "/tmp/a&b/daemon.js",
      registryPath: regPath,
      cachePath: path.join(tmpDir, "cache.json"),
      auditPath: path.join(tmpDir, "audit.jsonl"),
      socketPath: path.join(tmpDir, "s.sock"),
    });
    assert.ok(plist.includes("<key>Umask</key>"));
    assert.ok(plist.includes("<integer>63</integer>"));
    assert.ok(plist.includes("<key>SuccessfulExit</key>"));
    assert.ok(plist.includes("<key>PATH</key>"));
    assert.ok(plist.includes("/tmp/a&amp;b/daemon.js"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI subprocess supports --help, add, status, search --skills, profile use --persist, audit, and non-zero exit on invalid flags", () => {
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
    // --help prints usage instead of running status!
    const helpOut = execFileSync(process.execPath, [cliPath, "--help"], { env, encoding: "utf8" });
    assert.ok(helpOut.includes("Usage: mcproute"));

    // add + status + search --skills + human output + profile use --persist
    const addOut = JSON.parse(
      execFileSync(process.execPath, [cliPath, "add", mockBackendPath, "--id", "cli-mock", "--json"], { env, encoding: "utf8" })
    );
    assert.equal(addOut.added, true);
    assert.equal(addOut.probed, true);
    assert.equal(addOut.cachedTools, 3);

    const statusHuman = execFileSync(process.execPath, [cliPath, "status"], { env, encoding: "utf8" });
    assert.ok(statusHuman.includes("cli-mock"));

    const searchOut = JSON.parse(
      execFileSync(process.execPath, [cliPath, "search", "--skills", "echo", "--json"], { env, encoding: "utf8" })
    );
    assert.equal(searchOut.matches[0]?.tool, "echo_message");
    assert.ok(Array.isArray(searchOut.relatedSkills));

    // profile use without --persist when daemon is stopped must exit non-zero
    assert.throws(() => execFileSync(process.execPath, [cliPath, "profile", "use", "safe-readonly"], { env, stdio: "pipe" }));

    // profile use --persist persists cleanly
    const profSet = JSON.parse(
      execFileSync(process.execPath, [cliPath, "profile", "use", "safe-readonly", "--persist", "--json"], { env, encoding: "utf8" })
    );
    assert.equal(profSet.profile, "safe-readonly");
    assert.equal(JSON.parse(fs.readFileSync(regPath, "utf8")).activeProfile, "safe-readonly");

    // audit --stats --json
    const auditOut = JSON.parse(execFileSync(process.execPath, [cliPath, "audit", "--stats", "--json"], { env, encoding: "utf8" }));
    assert.equal(typeof auditOut.totalCalls, "number");

    // Symlinked entrypoint (e.g. ~/.local/bin/mcproute -> server/src/cli.js) executes main() properly!
    const binLink = path.join(tmpDir, "mcproute");
    fs.symlinkSync(cliPath, binLink);
    const linkHelp = execFileSync(process.execPath, [binLink, "--help"], { env, encoding: "utf8" });
    assert.ok(linkHelp.includes("Usage: mcproute"));
    const linkStatus = execFileSync(process.execPath, [binLink, "status"], { env, encoding: "utf8" });
    assert.ok(linkStatus.includes("cli-mock"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
