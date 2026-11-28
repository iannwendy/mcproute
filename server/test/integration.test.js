import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createRouterRuntime } from "../src/server.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverRoot = path.resolve(__dirname, "..");
const mockBackendPath = path.join(__dirname, "fixtures", "mock-backend.js");

function parseToolJson(result) {
  const text = result?.content?.[0]?.text || "";
  return JSON.parse(text);
}

test("E2E (in-memory + mock stdio backend): lazy spawn, single-flight concurrency, policy deny, idle auto-sleep, and hot-reload", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-e2e-"));
  const registryPath = path.join(tmpDir, "registry.json");
  const cachePath = path.join(tmpDir, "catalog-cache.json");
  const auditPath = path.join(tmpDir, "audit.jsonl");

  const registry = {
    version: 1,
    autoSync: { enabled: false },
    defaults: { idleTimeoutSec: 0.45, connectTimeoutMs: 10000, callTimeoutMs: 10000 },
    skillRoots: [],
    servers: {
      mock: {
        enabled: true,
        transport: "stdio",
        command: process.execPath,
        args: [mockBackendPath],
        idleTimeoutSec: 0.45,
        description: "Mock backend for deterministic E2E testing",
        tags: ["mock", "echo", "pid"],
        policy: { readOnly: false, allowTools: [], denyTools: ["delete_*"], maxCallsPerSession: 50 },
      },
      "mock-readonly": {
        enabled: true,
        transport: "stdio",
        command: process.execPath,
        args: [mockBackendPath],
        idleTimeoutSec: 5,
        description: "Read-only mock backend",
        tags: ["readonly"],
        policy: { readOnly: true, allowTools: [], denyTools: [] },
      },
    },
  };
  fs.writeFileSync(registryPath, JSON.stringify(registry, null, 2));

  const runtime = createRouterRuntime({ registryPath, cachePath, auditPath, autoSyncOnBoot: false });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test-client", version: "1.0.0" });
  await Promise.all([runtime.server.connect(serverTransport), client.connect(clientTransport)]);

  try {
    // 1. Only 8 core meta-tools exposed
    const listed = await client.listTools();
    assert.equal(listed.tools.length, 8);

    // 2. Cold start: servers are sleeping
    const initial = parseToolJson(await client.callTool({ name: "router_list_servers", arguments: {} }));
    const mockStatus0 = initial.servers.find((s) => s.id === "mock");
    assert.equal(mockStatus0.state, "sleeping");

    // 3. Single-flight concurrency: 5 simultaneous calls spawn ONLY ONE backend PID
    const parallelCalls = await Promise.all(
      Array.from({ length: 5 }, () =>
        client.callTool({
          name: "router_call_tool",
          arguments: { server: "mock", tool: "get_pid", arguments: { delayMs: 40 } },
        })
      )
    );
    const pids = new Set(parallelCalls.map((res) => parseToolJson(res).pid));
    assert.equal(pids.size, 1, `Single-flight must spawn 1 PID, got: ${[...pids].join(", ")}`);
    const firstPid = [...pids][0];

    // 4. Live catalog populated automatically on wake; search & describe work
    const searchRes = parseToolJson(
      await client.callTool({
        name: "router_search_tools",
        arguments: { query: "echo diagnostic", server: "mock" },
      })
    );
    assert.equal(searchRes.matches[0]?.tool, "echo_message");

    const descRes = parseToolJson(
      await client.callTool({
        name: "router_describe_tool",
        arguments: { tools: [{ server: "mock", tool: "echo_message" }] },
      })
    );
    assert.equal(descRes.tools[0]?.name, "echo_message");
    assert.ok(descRes.tools[0]?.inputSchema?.properties?.message);

    // 5. Echo call + secret redaction in audit.jsonl
    const echoRes = await client.callTool({
      name: "router_call_tool",
      arguments: {
        server: "mock",
        tool: "echo_message",
        arguments: { message: "hello-router", apiKey: "top-secret-xyz" },
      },
    });
    assert.equal(echoRes.content[0].text, "echo:hello-router");

    // 6. Policy enforcement: denyTools & readOnly both block destructive tool
    const denyRes = await client.callTool({
      name: "router_call_tool",
      arguments: { server: "mock", tool: "delete_everything", arguments: { target: "/" } },
    });
    assert.equal(denyRes.isError, true);
    assert.equal(parseToolJson(denyRes).error, "POLICY_DENIED");

    const roDenyRes = await client.callTool({
      name: "router_call_tool",
      arguments: { server: "mock-readonly", tool: "delete_everything", arguments: { target: "/" } },
    });
    assert.equal(roDenyRes.isError, true);
    assert.equal(parseToolJson(roDenyRes).error, "POLICY_DENIED");

    // 7. Auto-sleep idle timeout transitions mock back to sleeping
    await new Promise((r) => setTimeout(r, 750));
    const afterIdle = parseToolJson(
      await client.callTool({ name: "router_manage_server", arguments: { action: "status", server: "mock" } })
    );
    assert.equal(afterIdle.state, "sleeping", "Server should auto-sleep after idleTimeoutSec");

    // 8. Next call respawns a brand new PID cleanly
    const secondCall = await client.callTool({
      name: "router_call_tool",
      arguments: { server: "mock", tool: "get_pid", arguments: {} },
    });
    const secondPid = parseToolJson(secondCall).pid;
    assert.notEqual(secondPid, firstPid, "Respawn after idle sleep should yield a new PID");

    // 9. Hot-reload registry disabling a running server automatically reconciles & sleeps it
    registry.servers.mock.enabled = false;
    fs.writeFileSync(registryPath, JSON.stringify(registry, null, 2));
    const future = new Date(Date.now() + 2000);
    fs.utimesSync(registryPath, future, future);

    const refreshRes = parseToolJson(
      await client.callTool({ name: "router_manage_server", arguments: { action: "refresh_catalog" } })
    );
    assert.ok(refreshRes.sleptDisabled.includes("mock"), "Disabling a running server in registry must sleep it");
    assert.equal(refreshRes.servers.find((s) => s.id === "mock")?.state, "disabled");

    const disabledCall = await client.callTool({
      name: "router_call_tool",
      arguments: { server: "mock", tool: "get_pid", arguments: {} },
    });
    assert.equal(disabledCall.isError, true);
    assert.equal(parseToolJson(disabledCall).error, "POLICY_DENIED");

    await client.callTool({ name: "router_manage_server", arguments: { action: "sleep", server: "all" } });

    const auditRaw = fs.readFileSync(auditPath, "utf8");
    assert.ok(auditRaw.includes("server_woken"));
    assert.ok(auditRaw.includes("policy_denied"));
    assert.ok(auditRaw.includes("idle_timeout"));
    assert.ok(auditRaw.includes("registry_disabled_or_removed"));
    assert.ok(!auditRaw.includes("top-secret-xyz"), "Audit log must never contain plaintext secrets");
  } finally {
    await runtime.pool.closeAll();
    await client.close();
    await runtime.server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("E2E auto-onboarding: router_register_server (probeAndSleep), sourceRef sync without secret copy, and instant mtime skill detection", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-auto-"));
  const registryPath = path.join(tmpDir, "registry.json");
  const cachePath = path.join(tmpDir, "catalog-cache.json");
  const auditPath = path.join(tmpDir, "audit.jsonl");
  const fakeMcpConfigPath = path.join(tmpDir, "mcp_config.json");
  const fakePluginsDir = path.join(tmpDir, "plugins");
  const watchedSkillsDir = path.join(tmpDir, "library-skills");
  fs.mkdirSync(fakePluginsDir, { recursive: true });
  fs.mkdirSync(watchedSkillsDir, { recursive: true });

  fs.writeFileSync(
    fakeMcpConfigPath,
    JSON.stringify(
      {
        mcpServers: {
          "secret-stdio": {
            disabled: true,
            command: process.execPath,
            args: [mockBackendPath],
            env: { API_SECRET: "ultra-secret-999" },
          },
          "active-global": {
            disabled: false,
            command: process.execPath,
            args: [mockBackendPath],
          },
        },
      },
      null,
      2
    )
  );

  const fakePluginDir = path.join(fakePluginsDir, "disabled-pack");
  fs.mkdirSync(fakePluginDir, { recursive: true });
  fs.writeFileSync(
    path.join(fakePluginDir, "plugin.json"),
    JSON.stringify({ name: "disabled-pack", disabled: true })
  );
  fs.writeFileSync(
    path.join(fakePluginDir, "mcp_config.json"),
    JSON.stringify({
      mcpServers: {
        oauthServer: {
          serverUrl: "https://example.googleapis.com/mcp",
          authProviderType: "google_credentials",
        },
        helper: {
          command: process.execPath,
          args: [mockBackendPath, "--plugin-helper"],
        },
      },
    })
  );

  fs.writeFileSync(
    registryPath,
    JSON.stringify(
      {
        version: 1,
        autoSync: {
          enabled: true,
          mcpConfigPath: fakeMcpConfigPath,
          pluginsDir: fakePluginsDir,
          schemaCacheRoot: path.join(tmpDir, "schemas"),
        },
        defaults: { idleTimeoutSec: 5, connectTimeoutMs: 10000, callTimeoutMs: 10000 },
        skillRoots: [{ label: "agent-library", path: watchedSkillsDir, kind: "skills" }],
        servers: {},
      },
      null,
      2
    )
  );

  const runtime = createRouterRuntime({ registryPath, cachePath, auditPath, autoSyncOnBoot: false });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "auto-test-client", version: "1.0.0" });
  await Promise.all([runtime.server.connect(serverTransport), client.connect(clientTransport)]);

  try {
    // 1. Auto-register a new MCP server with probeAndSleep=true
    const regRes = parseToolJson(
      await client.callTool({
        name: "router_register_server",
        arguments: {
          id: "dynamic-mock",
          transport: "stdio",
          command: process.execPath,
          args: [mockBackendPath],
          description: "Dynamically installed MCP server",
          tags: ["dynamic", "echo"],
          probeAndSleep: true,
        },
      })
    );
    assert.equal(regRes.registered, true);
    assert.equal(regRes.probed, true);
    assert.equal(regRes.status.state, "sleeping", "Server must sleep right after probe");
    assert.equal(regRes.status.cachedToolCount, 3, "All 3 tools must be cached on probe");

    // 2. Immediately searchable offline & callable on demand
    const found = parseToolJson(
      await client.callTool({
        name: "router_search_tools",
        arguments: { query: "echo diagnostic", server: "dynamic-mock" },
      })
    );
    assert.equal(found.matches[0]?.tool, "echo_message");
    assert.equal(found.matches[0]?.serverState, "sleeping");

    const callRes = await client.callTool({
      name: "router_call_tool",
      arguments: { server: "dynamic-mock", tool: "echo_message", arguments: { message: "auto-ok" } },
    });
    assert.equal(callRes.content[0].text, "echo:auto-ok");

    // 3. Unregister cleanly sleeps and removes dynamic-mock
    const unreg = parseToolJson(
      await client.callTool({
        name: "router_manage_server",
        arguments: { action: "unregister", server: "dynamic-mock" },
      })
    );
    assert.equal(unreg.removed, true);
    assert.equal(unreg.servers.find((s) => s.id === "dynamic-mock"), undefined);

    // 4. sync_discovered auto-ingests disabled mcp_config + disabled plugin via sourceRef with ZERO secret copy
    const syncRes = parseToolJson(
      await client.callTool({ name: "router_manage_server", arguments: { action: "sync_discovered" } })
    );
    const addedIds = syncRes.added.map((a) => a.id).sort();
    assert.deepEqual(addedIds, ["disabled-pack_helper", "disabled-pack_oauthServer", "secret-stdio"]);
    assert.equal(
      syncRes.added.find((a) => a.id === "disabled-pack_oauthServer")?.enabled,
      false,
      "authProviderType servers must default to enabled=false"
    );

    const rawRegistryText = fs.readFileSync(registryPath, "utf8");
    assert.ok(!rawRegistryText.includes("ultra-secret-999"), "registry.json must NEVER duplicate secrets");

    const refCall = await client.callTool({
      name: "router_call_tool",
      arguments: { server: "secret-stdio", tool: "echo_message", arguments: { message: "from-ref" } },
    });
    assert.equal(refCall.content[0].text, "echo:from-ref");

    // Re-running sync_discovered is idempotent
    const syncRes2 = parseToolJson(
      await client.callTool({ name: "router_manage_server", arguments: { action: "sync_discovered" } })
    );
    assert.equal(syncRes2.added.length, 0);

    // 5. Instant mtime auto-detection for newly dropped skills (without refresh=true)
    const beforeSkill = parseToolJson(
      await client.callTool({
        name: "router_search_skills",
        arguments: { query: "quantum widget", filter: "library" },
      })
    );
    assert.equal(beforeSkill.totalMatches, 0);

    const newSkillDir = path.join(watchedSkillsDir, "quantum-widget");
    fs.mkdirSync(newSkillDir, { recursive: true });
    fs.writeFileSync(
      path.join(newSkillDir, "SKILL.md"),
      "---\nname: quantum-widget\ndescription: Calibrate quantum widgets automatically.\n---\n# Guide\n"
    );
    const bump = new Date(Date.now() + 2000);
    fs.utimesSync(watchedSkillsDir, bump, bump);

    const afterSkill = parseToolJson(
      await client.callTool({
        name: "router_search_skills",
        arguments: { query: "quantum widget", filter: "library" },
      })
    );
    assert.equal(afterSkill.matches[0]?.name, "quantum-widget");
    assert.equal(afterSkill.matches[0]?.path, path.join(newSkillDir, "SKILL.md"));
  } finally {
    await runtime.pool.closeAll();
    await client.close();
    await runtime.server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Stdio E2E (real StdioServerTransport -> src/index.js -> spawned stdio backend)", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-stdio-"));
  const registryPath = path.join(tmpDir, "registry.json");
  const cachePath = path.join(tmpDir, "catalog-cache.json");
  const auditPath = path.join(tmpDir, "audit.jsonl");

  fs.writeFileSync(
    registryPath,
    JSON.stringify({
      version: 1,
      autoSync: { enabled: false },
      defaults: { idleTimeoutSec: 30, connectTimeoutMs: 10000, callTimeoutMs: 10000 },
      skillRoots: [],
      servers: {
        mock: {
          enabled: true,
          transport: "stdio",
          command: process.execPath,
          args: [mockBackendPath],
          description: "Spawned mock stdio server",
          tags: ["mock", "echo"],
        },
      },
    })
  );

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(serverRoot, "src", "index.js")],
    env: {
      ...process.env,
      MCP_ROUTER_REGISTRY: registryPath,
      MCP_ROUTER_CACHE: cachePath,
      MCP_ROUTER_AUDIT: auditPath,
    },
    stderr: "pipe",
  });

  const client = new Client({ name: "stdio-e2e-client", version: "1.0.0" });
  await client.connect(transport);

  try {
    const listed = await client.listTools();
    assert.deepEqual(
      listed.tools.map((t) => t.name).sort(),
      [
        "router_batch_call",
        "router_call_tool",
        "router_describe_tool",
        "router_list_servers",
        "router_manage_server",
        "router_register_server",
        "router_search_skills",
        "router_search_tools",
      ]
    );

    const callRes = await client.callTool({
      name: "router_call_tool",
      arguments: { server: "mock", tool: "echo_message", arguments: { message: "stdio-ok" } },
    });
    assert.equal(callRes.content[0].text, "echo:stdio-ok");

    const sleepRes = parseToolJson(
      await client.callTool({ name: "router_manage_server", arguments: { action: "sleep", server: "mock" } })
    );
    assert.equal(sleepRes.slept, true);
    assert.equal(sleepRes.servers.find((s) => s.id === "mock")?.state, "sleeping");
  } finally {
    await client.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
