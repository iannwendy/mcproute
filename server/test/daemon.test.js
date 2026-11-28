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

test("Shared Daemon Hub (mcprouted): 0600 Unix socket, two concurrent clients share ONE warm backend PID, live pin push sync, and admin token isolation", async () => {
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

  // Plant a stale file at socketPath to verify stale socket recovery!
  fs.writeFileSync(socketPath, "stale");

  const daemon = await startDaemon({
    socketPath,
    registryPath,
    cachePath,
    auditPath,
    autoSyncOnBoot: false,
  });

  // Verify 0600 permissions on socket and admin token
  assert.equal(fs.statSync(socketPath).mode & 0o777, 0o600);
  assert.equal(fs.statSync(daemon.tokenPath).mode & 0o777, 0o600);

  // Connect TWO independent AI client windows via thin bridges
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
    // 1. Both clients see 8 core meta-tools
    assert.equal((await clientA.listTools()).tools.length, 8);
    assert.equal((await clientB.listTools()).tools.length, 8);

    // 2. Client A wakes `mock` and gets PID; Client B gets the EXACT SAME warm PID (0ms warm start!)
    const pidA = parseToolJson(
      await clientA.callTool({ name: "router_call_tool", arguments: { server: "mock", tool: "get_pid", arguments: {} } })
    ).pid;
    const pidB = parseToolJson(
      await clientB.callTool({ name: "router_call_tool", arguments: { server: "mock", tool: "get_pid", arguments: {} } })
    ).pid;
    assert.equal(pidA, pidB, "Two windows connected to mcprouted MUST share the exact same backend PID");

    // 3. Client A pins echo_message -> daemon pushes `pins_changed` -> Client B immediately gets 0-hop pin__mock__echo_message!
    await clientA.callTool({
      name: "router_manage_server",
      arguments: { action: "pin_tool", server: "mock", tool: "echo_message" },
    });
    await new Promise((r) => setTimeout(r, 80));

    const toolsB = await clientB.listTools();
    assert.ok(toolsB.tools.some((t) => t.name === "pin__mock__echo_message"), "Client B must receive pushed pinned tool");
    const directRes = await clientB.callTool({
      name: "pin__mock__echo_message",
      arguments: { message: "cross-window-pin" },
    });
    assert.equal(directRes.content[0].text, "echo:cross-window-pin");

    // 4. Privilege separation: untrusted IPC client without adminToken CANNOT call shutdown or list_approvals
    const untrustedIpc = new DaemonIpcClient({ socketPath });
    await untrustedIpc.connect();
    await assert.rejects(() => untrustedIpc.call("shutdown", {}), /UNAUTHORIZED/);
    await assert.rejects(() => untrustedIpc.call("list_approvals", {}), /UNAUTHORIZED/);

    const pingRes = await untrustedIpc.call("ping", {});
    assert.equal(pingRes.ok, true);
    assert.equal(pingRes.pid, process.pid);
    untrustedIpc.close();
  } finally {
    await clientA.close();
    await clientB.close();
    await bridgeA.shutdown();
    await bridgeB.shutdown();
    await daemon.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
