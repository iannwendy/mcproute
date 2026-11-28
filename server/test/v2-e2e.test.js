import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createRouterRuntime } from "../src/server.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const richBackendPath = path.join(__dirname, "fixtures", "rich-backend.js");

function parseToolJson(result) {
  return JSON.parse(result?.content?.[0]?.text || "{}");
}

test("v2 Server E2E: unified search+skills, 1-hop includeSchema, 0ms arg validation, Context Firewall spill, batch/macros, profiles, dynamic pinning, resources/prompts, probe_missing, and approval gate", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-v2-e2e-"));
  const registryPath = path.join(tmpDir, "registry.json");
  const cachePath = path.join(tmpDir, "catalog-cache.json");
  const auditPath = path.join(tmpDir, "audit.jsonl");
  const spillDir = path.join(tmpDir, "spill");
  const skillsDir = path.join(tmpDir, "skills");

  // Create a skill for unified discovery & section reading
  const demoSkillDir = path.join(skillsDir, "counter-ops");
  fs.mkdirSync(demoSkillDir, { recursive: true });
  fs.writeFileSync(
    path.join(demoSkillDir, "SKILL.md"),
    [
      "---",
      "name: counter-ops",
      "description: Best practices for counter diagnostics and spill inspection.",
      "---",
      "# Counter Ops",
      "## Quick Checks",
      "Always call read_counter first.",
      "## Recovery",
      "Verify PID after crash recovery.",
    ].join("\n")
  );

  fs.writeFileSync(
    registryPath,
    JSON.stringify(
      {
        version: 2,
        autoSync: { enabled: false },
        defaults: { idleTimeoutSec: 30, connectTimeoutMs: 10000, callTimeoutMs: 10000 },
        outputGuard: { enabled: true, maxChars: 1500, maxLines: 50, previewHeadChars: 300, previewTailChars: 150, spillDir },
        skillRoots: [{ label: "agent-library", path: skillsDir, kind: "skills" }],
        macros: {
          double_read: {
            description: "Read counter twice in sequence",
            requiredInputs: ["tag"],
            mode: "sequential",
            steps: [
              { id: "first", server: "rich", tool: "read_counter", arguments: { label: "{{input.tag}}-1" } },
              { id: "second", server: "rich", tool: "read_counter", arguments: { label: "prev-{{steps.first.json.reads}}" } },
            ],
          },
        },
        servers: {
          rich: {
            enabled: true,
            transport: "stdio",
            command: process.execPath,
            args: [richBackendPath],
            description: "Rich test server for counter diagnostics and large dumps",
            tags: ["counter", "diagnostics", "dump"],
            policy: {
              readOnly: false,
              allowTools: [],
              denyTools: [],
              askTools: ["bump_counter"],
            },
          },
        },
      },
      null,
      2
    )
  );

  let approvalCalls = 0;
  const runtime = createRouterRuntime({
    registryPath,
    cachePath,
    auditPath,
    autoSyncOnBoot: false,
    approvalHandler: async ({ tool }) => {
      approvalCalls += 1;
      return tool === "bump_counter"; // approve bump_counter
    },
  });

  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "v2-e2e-client", version: "2.0.0" });
  await Promise.all([runtime.server.connect(st), client.connect(ct)]);

  try {
    // 1. Before probing: server has 0 cached tools -> search surfaces server_unprobed + relatedSkills!
    const unprobed = parseToolJson(
      await client.callTool({
        name: "router_search_tools",
        arguments: { query: "counter diagnostics", includeSkills: true },
      })
    );
    assert.equal(unprobed.matches[0]?.matchType, "server_unprobed");
    assert.equal(unprobed.relatedSkills?.[0]?.name, "counter-ops");

    // 2. probe_missing caches all tools and sleeps server immediately!
    const probed = parseToolJson(
      await client.callTool({
        name: "router_manage_server",
        arguments: { action: "probe_missing" },
      })
    );
    assert.equal(probed.probed[0]?.id, "rich");
    assert.equal(probed.probed[0]?.cachedTools, 4);
    assert.equal(probed.servers.find((s) => s.id === "rich")?.state, "sleeping");

    // 3. 1-hop search with includeSchema=true returns inline minified schema while sleeping
    const oneHop = parseToolJson(
      await client.callTool({
        name: "router_search_tools",
        arguments: { query: "read counter", includeSchema: true, topSchemas: 1 },
      })
    );
    assert.equal(oneHop.matches[0]?.tool, "read_counter");
    assert.ok(oneHop.matches[0]?.inputSchema?.properties);

    // 4. 0ms client-side arg validation catches wrong type WITHOUT waking rich!
    const badArgs = await client.callTool({
      name: "router_call_tool",
      arguments: { server: "rich", tool: "dump_large", arguments: { lines: "not-a-number" } },
    });
    assert.equal(badArgs.isError, true);
    assert.equal(parseToolJson(badArgs).error, "INVALID_ARGUMENTS");
    const statusAfterInvalid = parseToolJson(
      await client.callTool({ name: "router_manage_server", arguments: { action: "status", server: "rich" } })
    );
    assert.equal(statusAfterInvalid.state, "sleeping", "Invalid args must fail in 0ms without waking server");

    // 5. Context Firewall spills massive output from dump_large to 0600 file!
    const bigRes = await client.callTool({
      name: "router_call_tool",
      arguments: { server: "rich", tool: "dump_large", arguments: { lines: 200 } },
    });
    assert.equal(Boolean(bigRes.isError), false);
    assert.ok(bigRes.content[0].text.includes("mcproute Context Firewall"));
    assert.equal(fs.readdirSync(spillDir).filter((f) => f.endsWith(".txt")).length, 1);

    // 6. Named Macro via router_batch_call pipes step 0 JSON into step 1
    const macroRes = parseToolJson(
      await client.callTool({
        name: "router_batch_call",
        arguments: { macro: "double_read", inputs: { tag: "demo" } },
      })
    );
    assert.equal(macroRes.hasErrors, false);
    assert.equal(macroRes.results.length, 2);
    assert.match(macroRes.results[1].json.label, /^prev-\d+$/);

    // 7. Interactive approval tier (askTools) invokes approvalHandler and permits bump_counter
    const bumpRes = await client.callTool({
      name: "router_call_tool",
      arguments: { server: "rich", tool: "bump_counter", arguments: { delta: 10 } },
    });
    assert.equal(Boolean(bumpRes.isError), false);
    assert.equal(approvalCalls, 1);

    // 8. Profile "safe-readonly" overrides rich to readOnly=true -> bump_counter now DENIED before approval!
    await client.callTool({
      name: "router_manage_server",
      arguments: { action: "set_profile", profile: "safe-readonly" },
    });
    const blockedByProfile = await client.callTool({
      name: "router_call_tool",
      arguments: { server: "rich", tool: "bump_counter", arguments: { delta: 1 } },
    });
    assert.equal(blockedByProfile.isError, true);
    assert.equal(parseToolJson(blockedByProfile).error, "POLICY_DENIED");

    // 9. Dynamic Tool Pinning: pin read_counter -> appears directly in listTools() and works 1-shot!
    const pinned = parseToolJson(
      await client.callTool({
        name: "router_manage_server",
        arguments: { action: "pin_tool", server: "rich", tool: "read_counter" },
      })
    );
    assert.equal(pinned.exposedName, "pin__rich__read_counter");
    const toolsList = await client.listTools();
    assert.ok(toolsList.tools.some((t) => t.name === "pin__rich__read_counter"));
    const directCall = await client.callTool({
      name: "pin__rich__read_counter",
      arguments: { label: "pinned-direct" },
    });
    assert.equal(JSON.parse(directCall.content[0].text).label, "pinned-direct");

    // 10. Resources, Prompts, Skill section read, and Metrics
    const resList = parseToolJson(
      await client.callTool({ name: "router_manage_server", arguments: { action: "list_resources", server: "rich" } })
    );
    assert.equal(resList.resources[0]?.uri, "demo://readme");
    const resRead = parseToolJson(
      await client.callTool({
        name: "router_manage_server",
        arguments: { action: "read_resource", server: "rich", uri: "demo://readme" },
      })
    );
    assert.match(resRead.contents[0].text, /rich-backend resource/);

    const promptRead = parseToolJson(
      await client.callTool({
        name: "router_manage_server",
        arguments: { action: "get_prompt", server: "rich", promptName: "greet_prompt", promptArgs: { name: "Ian" } },
      })
    );
    assert.match(promptRead.messages[0].content.text, /Ian/);

    const skillSec = parseToolJson(
      await client.callTool({
        name: "router_search_skills",
        arguments: { readSkill: "counter-ops", section: "Recovery" },
      })
    );
    assert.equal(skillSec.section, "Recovery");
    assert.ok(skillSec.content.includes("PID"));

    const metrics = parseToolJson(
      await client.callTool({ name: "router_manage_server", arguments: { action: "metrics" } })
    );
    assert.ok(metrics.tokenSavings.totalManagedTools === 4);
    assert.ok(metrics.usage.totalSpills >= 1);
    assert.ok(metrics.usage.totalDenied >= 1);
  } finally {
    await runtime.shutdown();
    await client.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
