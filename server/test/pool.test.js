import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { AuditLogger } from "../src/audit.js";
import { ToolCatalog } from "../src/catalog.js";
import { RegistryStore } from "../src/config.js";
import { BackendPool } from "../src/pool.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const richBackendPath = path.join(__dirname, "fixtures", "rich-backend.js");

test("BackendPool enforces LRU maxRunningServers eviction, read-only TTL memoization with write invalidation, crash auto-retry, circuit breaker, and resources/prompts", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-pool-"));
  const regPath = path.join(tmpDir, "registry.json");
  const cachePath = path.join(tmpDir, "catalog-cache.json");
  const auditPath = path.join(tmpDir, "audit.jsonl");

  fs.writeFileSync(
    regPath,
    JSON.stringify({
      version: 2,
      defaults: {
        idleTimeoutSec: 30,
        connectTimeoutMs: 10000,
        callTimeoutMs: 10000,
        maxRunningServers: 2,
        circuitBreakerThreshold: 2,
        circuitBreakerCooldownMs: 5000,
        retryReadOnly: 1,
      },
      servers: {
        s1: {
          enabled: true,
          transport: "stdio",
          command: process.execPath,
          args: [richBackendPath],
          memoizeTtlSec: 30,
          description: "Rich backend 1",
        },
        s2: {
          enabled: true,
          transport: "stdio",
          command: process.execPath,
          args: [richBackendPath],
          description: "Rich backend 2",
        },
        s3: {
          enabled: true,
          transport: "stdio",
          command: process.execPath,
          args: [richBackendPath],
          description: "Rich backend 3",
        },
        broken: {
          enabled: true,
          transport: "stdio",
          command: "/nonexistent/mcproute-binary-that-does-not-exist",
          args: [],
          connectTimeoutMs: 2000,
          description: "Broken backend for circuit breaker test",
        },
      },
    })
  );

  const store = new RegistryStore(regPath);
  const data = store.getData();
  const audit = new AuditLogger(auditPath);
  const catalog = new ToolCatalog(cachePath);
  catalog.loadFromDisk(data);
  const pool = new BackendPool({ registryStore: store, catalog, audit });

  try {
    // 1. Read-only TTL memoization: two identical read_counter calls return same cached counter!
    const r1 = JSON.parse((await pool.callTool("s1", "read_counter", { label: "a" })).content[0].text);
    const r2Res = await pool.callTool("s1", "read_counter", { label: "a" });
    const r2 = JSON.parse(r2Res.content[0].text);
    assert.equal(r2Res._mcprouteCached, true);
    assert.equal(r1.reads, r2.reads, "Second read should hit TTL cache");

    // Mutating call invalidates memo cache for s1
    await pool.callTool("s1", "bump_counter", { delta: 5 });
    const r3Res = await pool.callTool("s1", "read_counter", { label: "a" });
    const r3 = JSON.parse(r3Res.content[0].text);
    assert.equal(Boolean(r3Res._mcprouteCached), false);
    assert.ok(r3.reads > r1.reads);

    // 2. MCP Resources & Prompts forwarding
    const resources = await pool.listResources("s1");
    assert.equal(resources.resources[0]?.uri, "demo://readme");
    const content = await pool.readResource("s1", "demo://readme");
    assert.match(content.contents[0].text, /rich-backend resource/);

    const prompts = await pool.listPrompts("s1");
    assert.equal(prompts.prompts[0]?.name, "greet_prompt");
    const prompt = await pool.getPrompt("s1", "greet_prompt", { name: "Wendy" });
    assert.match(prompt.messages[0].content.text, /Wendy/);

    // 3. LRU Eviction: maxRunningServers=2 -> waking s2 keeps s1+s2, waking s3 evicts s1 (oldest)
    await pool.wake("s2");
    assert.equal(pool.getServerStatus("s1").state, "running");
    assert.equal(pool.getServerStatus("s2").state, "running");

    // Make s2 newer than s1
    await new Promise((r) => setTimeout(r, 15));
    await pool.callTool("s2", "read_counter", {});

    await pool.wake("s3");
    assert.equal(pool.getServerStatus("s3").state, "running");
    assert.equal(pool.getServerStatus("s2").state, "running");
    assert.equal(pool.getServerStatus("s1").state, "sleeping", "LRU eviction must sleep oldest idle server s1");

    // 4. Auto-retry on sudden crash for read-only tool
    const marker = path.join(tmpDir, "crash.marker");
    const recoveredRes = await pool.callTool("s3", "crash_once", { markerPath: marker });
    const recovered = JSON.parse(recoveredRes.content[0].text);
    assert.equal(recovered.recovered, true);

    // Verify secret in stderr was scrubbed in audit log!
    const auditText = fs.readFileSync(auditPath, "utf8");
    assert.ok(!auditText.includes("ghp_1234567890abcdefghijklmnop"), "Stderr secret must be scrubbed in audit");

    // 5. Circuit breaker opens after 2 consecutive failures on broken server, then recovers cleanly from half-open!
    await assert.rejects(() => pool.ensureConnected("broken"));
    await assert.rejects(() => pool.ensureConnected("broken"));
    assert.equal(pool.getServerStatus("broken").state, "circuit_open");
    await assert.rejects(() => pool.ensureConnected("broken"), /Circuit breaker OPEN/);

    // Simulate cooldown expiry + backend becoming healthy -> half-open probe must close circuit cleanly without deadlock!
    const brokenCircuit = pool.circuits.get("broken");
    brokenCircuit.openUntil = Date.now() - 10;
    store.upsertServer("broken", {
      enabled: true,
      transport: "stdio",
      command: process.execPath,
      args: [richBackendPath],
      description: "Repaired backend",
    });
    await pool.ensureConnected("broken");
    assert.equal(pool.getServerStatus("broken").state, "running");
    assert.equal(pool.circuits.has("broken"), false);
    assert.equal(pool.getCircuitState("broken").state, "closed");
    const healedRes = JSON.parse((await pool.callTool("broken", "read_counter", { label: "healed" })).content[0].text);
    assert.equal(healedRes.label, "healed");
  } finally {
    await pool.closeAll();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
