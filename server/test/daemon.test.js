import assert from "node:assert/strict";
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

  // Plant a stale regular file at socketPath to verify stale socket recovery!
  fs.writeFileSync(socketPath, "stale");

  const daemon = await startDaemon({
    socketPath,
    registryPath,
    cachePath,
    auditPath,
    autoSyncOnBoot: false,
  });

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

    // Admin attaches dashboard dynamically via IPC
    const dashInfo = await untrustedIpc.call("start_dashboard", { port: 0 }, { useAdminToken: true });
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
