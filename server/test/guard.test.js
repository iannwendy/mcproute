import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { AuditLogger } from "../src/audit.js";
import { ToolCatalog } from "../src/catalog.js";
import { RegistryStore } from "../src/config.js";
import { applyOutputGuard } from "../src/firewall.js";
import { executeBatch, executeMacro, interpolateTemplate } from "../src/macros.js";
import { DynamicPinManager } from "../src/pinning.js";
import { BackendPool } from "../src/pool.js";
import { ProfileManager, detectWorkspaceProfile } from "../src/profiles.js";

test("Context Firewall spills oversized output to 0600 file, preserves preview, prunes old spills, and respects rawOutput", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-fw-"));
  const spillDir = path.join(tmpDir, "spill");
  try {
    const bigText = Array.from({ length: 400 }, (_, i) => `ROW_${i + 1}: ${"A".repeat(60)}`).join("\n");
    const smallRes = { content: [{ type: "text", text: "short ok" }] };
    assert.equal(applyOutputGuard(smallRes, { serverId: "rea", toolName: "ping", config: { spillDir } }).spilled, false);

    // Oversized -> spilled
    const out1 = applyOutputGuard(
      { content: [{ type: "text", text: bigText }] },
      {
        serverId: "rea",
        toolName: "decompile_fn",
        config: { spillDir, maxChars: 2000, maxLines: 100, previewHeadChars: 400, previewTailChars: 200, maxSpillFiles: 2 },
      }
    );
    assert.equal(out1.spilled, true);
    assert.ok(fs.existsSync(out1.spillPath));
    assert.equal(fs.readFileSync(out1.spillPath, "utf8"), bigText);
    assert.equal(fs.statSync(out1.spillPath).mode & 0o777, 0o600);
    assert.ok(out1.result.content[0].text.includes("mcproute Context Firewall"));
    assert.ok(out1.result.content[0].text.includes(out1.spillPath));

    // Pruning keeps maxSpillFiles = 2
    applyOutputGuard({ content: [{ type: "text", text: bigText }] }, { serverId: "rea", toolName: "t2", config: { spillDir, maxChars: 100, maxSpillFiles: 2 } });
    applyOutputGuard({ content: [{ type: "text", text: bigText }] }, { serverId: "rea", toolName: "t3", config: { spillDir, maxChars: 100, maxSpillFiles: 2 } });
    assert.equal(fs.readdirSync(spillDir).filter((f) => f.endsWith(".txt")).length, 2);

    // rawOutput bypasses firewall
    const raw = applyOutputGuard(
      { content: [{ type: "text", text: bigText }] },
      { serverId: "rea", toolName: "decompile_fn", rawOutput: true, config: { spillDir, maxChars: 100 } }
    );
    assert.equal(raw.spilled, false);
    assert.equal(raw.result.content[0].text, bigText);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("ProfileManager enforces data-gcp readOnly overrides without loosening base denyTools and detects .mcproute.json", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-prof-"));
  try {
    const regPath = path.join(tmpDir, "registry.json");
    fs.writeFileSync(
      regPath,
      JSON.stringify({
        version: 2,
        servers: {
          "dak-bigquery": {
            enabled: true,
            transport: "stdio",
            command: "node",
            policy: { readOnly: false, denyTools: ["drop_*"] },
          },
          rea: {
            enabled: true,
            transport: "stdio",
            command: "node",
            policy: { readOnly: false, denyTools: [] },
          },
        },
      })
    );
    const store = new RegistryStore(regPath);
    const audit = new AuditLogger(null);
    const catalog = new ToolCatalog(null);
    const pool = new BackendPool({ registryStore: store, catalog, audit });
    const profiles = new ProfileManager({ registryStore: store, pool, audit });

    await profiles.setProfile("data-gcp");
    const effBq = profiles.resolveEffectiveServerConfig(store.getServer("dak-bigquery"));
    const effRea = profiles.resolveEffectiveServerConfig(store.getServer("rea"));
    assert.equal(effBq.policy.readOnly, true);
    assert.equal(effBq.policy.readOnlySqlGuard, true);
    assert.ok(effBq.policy.denyTools.includes("drop_*"), "Base denyTools must be preserved");
    assert.equal(effRea.policy.readOnly, false);

    // Workspace .mcproute.json detection from nested dir
    const nested = path.join(tmpDir, "ws", "packages", "app");
    fs.mkdirSync(nested, { recursive: true });
    fs.writeFileSync(path.join(tmpDir, "ws", ".mcproute.json"), JSON.stringify({ profile: "safe-readonly" }));
    const detected = detectWorkspaceProfile(nested);
    assert.equal(detected?.profile, "safe-readonly");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Macros and Batch execution support parallel runs, sequential piping, prototype-pollution protection, and stopOnError", async () => {
  // Prototype pollution attempt in template interpolation returns empty/original safely
  const safeInterp = interpolateTemplate(
    { ok: "{{input.name}}", evil: "{{input.__proto__.polluted}}", nested: ["{{steps.0.json.id}}"] },
    { input: { name: "Wendy" }, steps: { 0: { json: { id: 42 } } } }
  );
  assert.equal(safeInterp.ok, "Wendy");
  assert.equal(safeInterp.evil, "{{input.__proto__.polluted}}");
  assert.equal(safeInterp.nested[0], 42);

  // Sequential macro with piping
  const macroRes = await executeMacro(
    "chain_demo",
    {
      description: "Fetch ID then echo it",
      requiredInputs: ["user"],
      mode: "sequential",
      steps: [
        { id: "lookup", server: "s", tool: "get_user", arguments: { name: "{{input.user}}" } },
        { id: "greet", server: "s", tool: "greet", arguments: { greeting: "Hi {{steps.lookup.json.name}} (#{{steps.0.json.id}})" } },
      ],
    },
    { user: "Wendy" },
    {
      executeStep: async ({ tool, arguments: args }) => {
        if (tool === "get_user") {
          return { content: [{ type: "text", text: JSON.stringify({ id: 7, name: args.name }) }] };
        }
        return { content: [{ type: "text", text: args.greeting }] };
      },
    }
  );
  assert.equal(macroRes.hasErrors, false);
  assert.equal(macroRes.results[1].text, "Hi Wendy (#7)");

  // Parallel batch + stopOnError in sequential
  const parRes = await executeBatch({
    mode: "parallel",
    steps: [
      { server: "s", tool: "a", arguments: { v: 1 } },
      { server: "s", tool: "b", arguments: { v: 2 } },
    ],
    executeStep: async ({ tool, arguments: args }) => ({
      content: [{ type: "text", text: `${tool}:${args.v}` }],
    }),
  });
  assert.deepEqual(parRes.results.map((r) => r.text), ["a:1", "b:2"]);

  const stopRes = await executeBatch({
    mode: "sequential",
    stopOnError: true,
    steps: [
      { server: "s", tool: "fail", arguments: {} },
      { server: "s", tool: "never_runs", arguments: {} },
    ],
    executeStep: async ({ tool }) => ({ content: [{ type: "text", text: tool }], isError: tool === "fail" }),
  });
  assert.equal(stopRes.stoppedEarlyAt, 0);
  assert.equal(stopRes.results.length, 1);
});

test("DynamicPinManager promotes cached tools onto live McpServer, forwards calls, and cleanly unpins", async () => {
  const server = new McpServer({ name: "pin-test", version: "2.0.0" });
  const catalog = new ToolCatalog(null);
  catalog.updateServerTools("demo", [
    {
      name: "echo",
      description: "Echo input text",
      annotations: { readOnlyHint: true },
      inputSchema: {
        type: "object",
        required: ["msg"],
        properties: { msg: { type: "string", description: "Text to echo" } },
      },
    },
  ]);

  const invoked = [];
  const pinMgr = new DynamicPinManager({
    server,
    catalog,
    audit: null,
    invokeTool: async ({ server: s, tool: t, arguments: args }) => {
      invoked.push({ s, t, args });
      return { content: [{ type: "text", text: `pinned:${args.msg}` }] };
    },
  });

  // Register a dummy base tool so listTools handler is initialized before connect
  server.registerTool("base_ping", { description: "ping" }, async () => ({ content: [{ type: "text", text: "pong" }] }));

  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "pin-client", version: "1.0.0" });
  await Promise.all([server.connect(st), client.connect(ct)]);

  try {
    const pinRes = pinMgr.pin("demo", "echo");
    assert.equal(pinRes.exposedName, "pin__demo__echo");

    const listed = await client.listTools();
    assert.ok(listed.tools.some((t) => t.name === "pin__demo__echo"));

    const callRes = await client.callTool({ name: "pin__demo__echo", arguments: { msg: "zero-hop!" } });
    assert.equal(callRes.content[0].text, "pinned:zero-hop!");
    assert.equal(invoked.length, 1);

    pinMgr.unpin("demo", "echo");
    const listedAfter = await client.listTools();
    assert.ok(!listedAfter.tools.some((t) => t.name === "pin__demo__echo"));
  } finally {
    await client.close();
    await server.close();
  }
});
