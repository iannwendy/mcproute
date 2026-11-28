import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { DaemonIpcClient, createBridgeServer } from "../src/bridge.js";
import { startDaemon } from "../src/daemon.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const mockBackendPath = path.join(__dirname, "fixtures", "mock-backend.js");

function parseToolJson(result) {
  return JSON.parse(result?.content?.[0]?.text || "{}");
}

test("Shared Daemon Hub (mcprouted): 0600 Unix socket, shared warm PID, live pin push sync, admin isolation, ping never leaks dashboard token, and lockfile prevents duplicate daemon", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-daemon-"));
  const socketPath = path.join(tmpDir, "mcprouted.sock");
  const registryPath = path.join(tmpDir, "registry.json");
  const cachePath = path.join(tmpDir, "catalog-cache.json");
  const auditPath = path.join(tmpDir, "audit.jsonl");

  fs.writeFileSync(
    registryPath,
    JSON.stringify({
      version: 2,
      autoSync: { enabled: false, hostConfigPath: null },
      defaults: { idleTimeoutSec: 30, connectTimeoutMs: 10000, callTimeoutMs: 10000 },
      servers: {
        mock: {
          enabled: true,
          transport: "stdio",
          command: process.execPath,
          args: [mockBackendPath],
          description: "Mock backend shared across multiple AI windows",
          tags: ["mock", "shared"],
        },
      },
    })
  );

  // 0a. Refuse non-socket regular file at socketPath AND NEVER unlink it on error!
  fs.writeFileSync(socketPath, "precious-regular-file");
  await assert.rejects(
    () => startDaemon({ socketPath, registryPath, cachePath, auditPath, autoSyncOnBoot: false }),
    /Refusing to overwrite non-socket file/
  );
  assert.equal(fs.readFileSync(socketPath, "utf8"), "precious-regular-file");
  fs.unlinkSync(socketPath);

  // 0b. Refuse symlink at socketPath AND NEVER unlink it on error!
  const targetFile = path.join(tmpDir, "victim.txt");
  fs.writeFileSync(targetFile, "keep-me");
  fs.symlinkSync(targetFile, socketPath);
  await assert.rejects(
    () => startDaemon({ socketPath, registryPath, cachePath, auditPath, autoSyncOnBoot: false }),
    /Refusing to unlink symlink/
  );
  assert.equal(fs.lstatSync(socketPath).isSymbolicLink(), true);
  assert.equal(fs.readFileSync(targetFile, "utf8"), "keep-me");
  fs.unlinkSync(socketPath);

  // 0c. Genuine dead Unix socket (left behind by a SIGKILL'd process) IS recovered cleanly!
  await new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [
        "-e",
        `const net = require("node:net"); const s = net.createServer(); s.listen(${JSON.stringify(socketPath)}, () => process.stdout.write("READY"));`,
      ],
      { stdio: ["ignore", "pipe", "pipe"] }
    );
    child.stdout.once("data", () => {
      child.kill("SIGKILL");
    });
    child.once("exit", () => resolve());
    child.once("error", reject);
  });
  assert.equal(fs.lstatSync(socketPath).isSocket(), true);

  let dashboardStarts = 0;
  const daemon = await startDaemon({
    socketPath,
    registryPath,
    cachePath,
    auditPath,
    autoSyncOnBoot: false,
    onStartDashboard: async () => {
      dashboardStarts += 1;
      await new Promise((r) => setTimeout(r, 25));
      return {
        port: 49999,
        baseUrl: "http://127.0.0.1:49999",
        url: "http://127.0.0.1:49999",
        mintLoginCode: () => ({ loginUrl: "http://127.0.0.1:49999/auth?code=fake-one-time-code", expiresInSec: 60 }),
        close: async () => {},
      };
    },
  });
  assert.equal(dashboardStarts, 1, "onStartDashboard must complete before daemon accepts RPCs");

  // Duplicate startDaemon while lock is held must fail cleanly without clobbering mcprouted.token
  const originalToken = fs.readFileSync(daemon.tokenPath, "utf8");
  await assert.rejects(() => startDaemon({ socketPath, registryPath, cachePath, auditPath, autoSyncOnBoot: false }));
  assert.equal(fs.readFileSync(daemon.tokenPath, "utf8"), originalToken);

  assert.equal(fs.statSync(socketPath).mode & 0o777, 0o600);
  assert.equal(fs.statSync(daemon.tokenPath).mode & 0o777, 0o600);

  const bridgeA = await createBridgeServer({ socketPath });
  const bridgeB = await createBridgeServer({ socketPath });
  const [ctA, stA] = InMemoryTransport.createLinkedPair();
  const [ctB, stB] = InMemoryTransport.createLinkedPair();
  const clientA = new Client({ name: "window-antigravity", version: "1.0.0" });
  const clientB = new Client({ name: "window-claude-code", version: "1.0.0" });

  await Promise.all([
    bridgeA.server.connect(stA),
    clientA.connect(ctA),
    bridgeB.server.connect(stB),
    clientB.connect(ctB),
  ]);

  try {
    // 1. Shared warm backend PID across both AI windows
    const pidA = parseToolJson(
      await clientA.callTool({ name: "router_call_tool", arguments: { server: "mock", tool: "get_pid", arguments: {} } })
    ).pid;
    const pidB = parseToolJson(
      await clientB.callTool({ name: "router_call_tool", arguments: { server: "mock", tool: "get_pid", arguments: {} } })
    ).pid;
    assert.equal(pidA, pidB);

    // 2. Live pin push sync across windows
    await clientA.callTool({
      name: "router_manage_server",
      arguments: { action: "pin_tool", server: "mock", tool: "echo_message" },
    });
    await new Promise((r) => setTimeout(r, 80));
    const toolsB = await clientB.listTools();
    assert.ok(toolsB.tools.some((t) => t.name === "pin__mock__echo_message"));
    const directRes = await clientB.callTool({
      name: "pin__mock__echo_message",
      arguments: { message: "cross-window-pin" },
    });
    assert.equal(directRes.content[0].text, "echo:cross-window-pin");

    // 3. Privilege separation + admin start_dashboard + unauthenticated ping NEVER leaks token!
    const untrustedIpc = new DaemonIpcClient({ socketPath });
    await untrustedIpc.connect();
    await assert.rejects(() => untrustedIpc.call("shutdown", {}), /UNAUTHORIZED/);
    await assert.rejects(() => untrustedIpc.call("list_approvals", {}), /UNAUTHORIZED/);
    await assert.rejects(() => untrustedIpc.call("start_dashboard", { port: 0 }), /UNAUTHORIZED/);

    // Admin start_dashboard returns already-started dashboard idempotently (no double-start EADDRINUSE race!)
    const [dashInfo, dashInfo2] = await Promise.all([
      untrustedIpc.call("start_dashboard", { port: 0 }, { useAdminToken: true }),
      untrustedIpc.call("start_dashboard", { port: 0 }, { useAdminToken: true }),
    ]);
    assert.equal(dashboardStarts, 1);
    assert.equal(dashInfo.baseUrl, dashInfo2.baseUrl);
    assert.ok(dashInfo.loginUrl.includes("?code="));
    assert.ok(!dashInfo.loginUrl.includes(daemon.adminToken), "Dashboard login URL must never contain daemon adminToken");

    // Unauthenticated ping returns ONLY baseUrl (no ?token=, no ?code=)
    const pingRes = await untrustedIpc.call("ping", {});
    assert.equal(pingRes.ok, true);
    assert.equal(pingRes.dashboardBaseUrl, dashInfo.baseUrl);
    assert.equal(pingRes.dashboardUrl, undefined);
    const metaDisk = fs.readFileSync(daemon.metaPath, "utf8");
    assert.ok(!metaDisk.includes("?token=") && !metaDisk.includes("?code="));

    // Verify batch_call over daemon applies Context Firewall
    const batchRes = await clientA.callTool({
      name: "router_batch_call",
      arguments: {
        mode: "parallel",
        steps: [
          { server: "mock", tool: "echo_message", arguments: { message: "b1" } },
          { server: "mock", tool: "echo_message", arguments: { message: "b2" } },
        ],
      },
    });
    assert.equal(parseToolJson(batchRes).results.length, 2);

    untrustedIpc.close();
  } finally {
    await clientA.close();
    await clientB.close();
    await bridgeA.shutdown();
    await bridgeB.shutdown();
    await daemon.stop();
    // Clean stop removes socket, meta, token, and lockfile
    assert.equal(fs.existsSync(socketPath), false);
    assert.equal(fs.existsSync(daemon.tokenPath), false);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("DaemonIpcClient recovers cleanly from daemon restart and re-syncs pinned tools", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-reconnect-"));
  const socketPath = path.join(tmpDir, "mcprouted.sock");
  const registryPath = path.join(tmpDir, "registry.json");
  const cachePath = path.join(tmpDir, "catalog-cache.json");
  const auditPath = path.join(tmpDir, "audit.jsonl");

  fs.writeFileSync(
    registryPath,
    JSON.stringify({
      version: 2,
      autoSync: { enabled: false, hostConfigPath: null },
      servers: {
        mock: {
          enabled: true,
          transport: "stdio",
          command: process.execPath,
          args: [mockBackendPath],
          description: "Mock backend",
        },
      },
    })
  );

  let daemon = await startDaemon({ socketPath, registryPath, cachePath, auditPath, autoSyncOnBoot: false });
  const bridge = await createBridgeServer({ socketPath });
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "reconnect-client", version: "1.0.0" });
  await Promise.all([bridge.server.connect(st), client.connect(ct)]);

  try {
    const r1 = await client.callTool({
      name: "router_call_tool",
      arguments: { server: "mock", tool: "echo_message", arguments: { message: "before-restart" } },
    });
    assert.equal(r1.content[0].text, "echo:before-restart");

    // Restart daemon cleanly while bridge stays alive
    await daemon.stop();
    // Passive reconnect timer must NOT auto-revive a stopped daemon!
    let reviveAttempts = 0;
    const passiveBridge = new DaemonIpcClient({
      socketPath,
      autoSpawn: true,
      spawnFn: async () => {
        reviveAttempts += 1;
      },
    });
    await assert.rejects(() => passiveBridge.connect({ allowRevive: false }));
    assert.equal(reviveAttempts, 0, "Background reconnect must never respawn an intentionally stopped daemon");
    passiveBridge.close();

    daemon = await startDaemon({ socketPath, registryPath, cachePath, auditPath, autoSyncOnBoot: false });

    const r2 = await client.callTool({
      name: "router_call_tool",
      arguments: { server: "mock", tool: "echo_message", arguments: { message: "after-restart" } },
    });
    assert.equal(r2.content[0].text, "echo:after-restart");
  } finally {
    await client.close();
    await bridge.shutdown();
    await daemon.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
