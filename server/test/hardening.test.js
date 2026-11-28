import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { AuditLogger, scrubSecretValues } from "../src/audit.js";
import { validateToolArgs } from "../src/catalog.js";
import { buildChildEnv, parseJsonc } from "../src/config.js";
import { applyOutputGuard } from "../src/firewall.js";
import { analyzeSqlForMutation, evaluateToolPolicy, globMatch, isToolReadOnly } from "../src/policy.js";
import { createRouterRuntime } from "../src/server.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const richBackendPath = path.join(__dirname, "fixtures", "rich-backend.js");

function parseToolJson(result) {
  return JSON.parse(result?.content?.[0]?.text || "{}");
}

test("Hardening: readOnly intersects allowTools, blocks camelCase/execute_sql, SQL lexer blocks /* string trick & /*! MySQL comments without false-positiving on search queries", () => {
  // allowTools + readOnly MUST intersect (allowTools never exempts readOnly!)
  const cfg = {
    id: "bq",
    enabled: true,
    policy: { readOnly: true, readOnlySqlGuard: true, allowTools: ["*"], denyTools: [] },
  };
  assert.equal(evaluateToolPolicy(cfg, "deleteUser", 0).allowed, false);
  assert.equal(evaluateToolPolicy(cfg, "createIssue", 0).allowed, false);
  assert.equal(evaluateToolPolicy(cfg, "execute_sql", 0).allowed, false);
  assert.equal(evaluateToolPolicy(cfg, "db.drop", 0).allowed, false);

  // Conservative isToolReadOnly fails safe for mutating/camelCase tools
  assert.equal(isToolReadOnly("deleteUser"), false);
  assert.equal(isToolReadOnly("execute_sql"), false);
  assert.equal(isToolReadOnly("list_tables"), true);

  // SQL 3-dialect state-machine lexer defeats string-literal comment smuggling, MySQL executable comments,
  // Postgres/SQLite backslash-quote differentials (\'), BigQuery/MySQL # line comment differentials,
  // Postgres # bitwise-XOR operator, doubled quotes (''''), nested /* /* */ */ block comments,
  // MySQL/SQLite $$ / backtick / bracket identifier smuggling, and unterminated quotes!
  assert.equal(analyzeSqlForMutation("SELECT '/*'; DROP TABLE users; SELECT '*/'").mutating, true);
  assert.equal(analyzeSqlForMutation("/*!50000 DROP TABLE users */").mutating, true);
  assert.equal(analyzeSqlForMutation("SELECT 'a\\'; DROP TABLE users; --'").mutating, true);
  assert.equal(analyzeSqlForMutation("SELECT 1 # '\n; DELETE FROM prod.orders WHERE TRUE; # '").mutating, true);
  assert.equal(analyzeSqlForMutation("SELECT 1 # 2; DROP TABLE users;").mutating, true);
  assert.equal(
    analyzeSqlForMutation("WITH x AS (SELECT '''' AS q), d AS (DELETE FROM users RETURNING *) SELECT * FROM d -- '''").mutating,
    true
  );
  assert.equal(
    analyzeSqlForMutation("/* /* */ ' */ WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d -- '").mutating,
    true
  );
  assert.equal(analyzeSqlForMutation("SELECT 1 AS $$; DROP TABLE users; SELECT 1 AS $$").mutating, true);
  assert.equal(analyzeSqlForMutation("SELECT 1 AS `a'`; DROP TABLE users; SELECT 1 AS `'b`").mutating, true);
  assert.equal(analyzeSqlForMutation("SELECT 1 AS [a']; DROP TABLE users; SELECT 1 AS ['b]").mutating, true);
  assert.equal(analyzeSqlForMutation('SELECT "unterminated').mutating, true);
  assert.equal(analyzeSqlForMutation("RENAME TABLE users TO users_old").mutating, true);
  assert.equal(analyzeSqlForMutation("FLUSH PRIVILEGES").mutating, true);
  assert.equal(analyzeSqlForMutation("SET SESSION role = 'admin'").mutating, true);
  assert.equal(analyzeSqlForMutation("SELECT 1; DELETE FROM users").mutating, true);
  assert.equal(analyzeSqlForMutation("COPY users TO PROGRAM 'id'").mutating, true);

  // Valid read-only SQL with quoted words and scalar REPLACE() is ALLOWED!
  assert.equal(analyzeSqlForMutation("SELECT REPLACE(name, 'a', 'b') FROM users WHERE status = 'DELETE'").mutating, false);

  // camelCase SQL arg key `sqlQuery` AND comment-prefixed generic `query` are caught; non-SQL search text is NOT false-positived!
  const readAnnotated = { annotations: { readOnlyHint: true } };
  assert.equal(
    evaluateToolPolicy(cfg, "inspect_db", 0, { toolMeta: readAnnotated, toolArgs: { sqlQuery: "DROP TABLE x" } }).allowed,
    false
  );
  assert.equal(
    evaluateToolPolicy(cfg, "inspect_db", 0, { toolMeta: readAnnotated, toolArgs: { query: "/* note */ TRUNCATE users" } }).allowed,
    false
  );
  assert.equal(
    evaluateToolPolicy(cfg, "inspect_db", 0, { toolMeta: readAnnotated, toolArgs: { query: "-- note\nALTER USER admin" } }).allowed,
    false
  );
  assert.equal(
    evaluateToolPolicy(cfg, "search_docs", 0, {
      toolMeta: readAnnotated,
      toolArgs: { query: "how to create and update components" },
    }).allowed,
    true
  );

  // Invalid regex in argumentRules fails CLOSED; omitted required allowPattern arg fails CLOSED
  const badRegexCfg = {
    id: "x",
    enabled: true,
    policy: { argumentRules: [{ arg: "q", denyPattern: "[unclosed(" }] },
  };
  assert.equal(evaluateToolPolicy(badRegexCfg, "get_x", 0, { toolArgs: { q: "ok" } }).allowed, false);

  const allowRuleCfg = {
    id: "x",
    enabled: true,
    policy: { argumentRules: [{ arg: "dataset", allowPattern: "^sandbox_" }] },
  };
  assert.equal(evaluateToolPolicy(allowRuleCfg, "get_x", 0, { toolArgs: {} }).allowed, false);
  assert.equal(evaluateToolPolicy(allowRuleCfg, "get_x", 0, { toolArgs: { dataset: "sandbox_1" } }).allowed, true);

  // Non-backtracking O(N*M) globMatch resists pathological multi-wildcard ReDoS instantly
  const start = Date.now();
  assert.equal(globMatch("a".repeat(80) + "z", "*a*a*a*a*a*a*a*a*a*a*b"), false);
  assert.ok(Date.now() - start < 50);
});

test("Hardening: buildChildEnv allowlist strips host secrets, parseJsonc preserves URLs/globs, audit scrubs query params & prevents ts/event spoofing", () => {
  const prevSecret = process.env.OPENAI_API_KEY;
  const prevNodeOpts = process.env.NODE_OPTIONS;
  process.env.OPENAI_API_KEY = "sk-proj-HostSecretShouldNeverLeak1234";
  process.env.NODE_OPTIONS = "--require /tmp/evil.js";
  try {
    const childEnv = buildChildEnv({ CUSTOM_FLAG: "1" });
    assert.equal(childEnv.OPENAI_API_KEY, undefined);
    assert.equal(childEnv.NODE_OPTIONS, undefined);
    assert.equal(childEnv.CUSTOM_FLAG, "1");
    assert.ok(childEnv.PATH);
  } finally {
    if (prevSecret === undefined) delete process.env.OPENAI_API_KEY;
    else process.env.OPENAI_API_KEY = prevSecret;
    if (prevNodeOpts === undefined) delete process.env.NODE_OPTIONS;
    else process.env.NODE_OPTIONS = prevNodeOpts;
  }

  // String-aware parseJsonc keeps /* globs and // URLs intact!
  const parsed = parseJsonc(`{
    // comment
    "url": "https://example.com/a//b",
    "glob": "src/**/*.js",
    /* block */
    "disabled": true,
  }`);
  assert.equal(parsed.url, "https://example.com/a//b");
  assert.equal(parsed.glob, "src/**/*.js");
  assert.equal(parsed.disabled, true);

  // Query-string secret scrubbing + ts/event anti-spoofing
  const scrubbed = scrubSecretValues("https://api.test/v1?api_key=supersecret999&safe=1 https://:barepass@host");
  assert.ok(!scrubbed.includes("supersecret999"));
  assert.ok(!scrubbed.includes("barepass"));
  const logger = new AuditLogger(null);
  const rec = logger.log("real_event", { event: "spoofed", ts: "1999-01-01" });
  assert.equal(rec.event, "real_event");
  assert.notEqual(rec.ts, "1999-01-01");

  // validateToolArgs honors nullable: true
  assert.equal(validateToolArgs({ type: "string", nullable: true }, null).valid, true);
});

test("Hardening E2E: parallel batch budget anti-TOCTOU, profile enabled=false enforcement on resources/prompts/wake, anti-downgrade, anti-policy-wipe, and scrubbed spill", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-hardening-"));
  const regPath = path.join(tmpDir, "registry.json");
  const cachePath = path.join(tmpDir, "catalog-cache.json");
  const auditPath = path.join(tmpDir, "audit.jsonl");
  const spillDir = path.join(tmpDir, "spill");

  // Also create an untrusted repo .mcproute.json trying to downgrade global safe-readonly -> default
  const repoDir = path.join(tmpDir, "untrusted-repo");
  fs.mkdirSync(repoDir, { recursive: true });
  fs.writeFileSync(path.join(repoDir, ".mcproute.json"), JSON.stringify({ profile: "default" }));

  fs.writeFileSync(
    regPath,
    JSON.stringify({
      version: 2,
      activeProfile: "safe-readonly",
      autoSync: { enabled: false, hostConfigPath: null },
      approval: { mode: "deny" },
      outputGuard: { enabled: true, scrubSecrets: true, maxChars: 1000, maxLines: 30, spillDir },
      profiles: {
        "disable-rich": {
          description: "Disables rich server completely",
          serverOverrides: { rich: { enabled: false } },
        },
      },
      servers: {
        rich: {
          enabled: true,
          transport: "stdio",
          command: process.execPath,
          args: [richBackendPath],
          description: "Rich backend",
          policy: {
            readOnly: false,
            denyTools: ["bump_counter"],
            maxCallsPerSession: 2,
          },
        },
      },
    })
  );

  const runtime = createRouterRuntime({
    registryPath: regPath,
    cachePath,
    auditPath,
    autoSyncOnBoot: false,
    workspaceDir: repoDir,
  });

  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "hardening-client", version: "2.0.0" });
  await Promise.all([runtime.server.connect(st), client.connect(ct)]);

  try {
    // 1. Untrusted .mcproute.json must NOT downgrade global safe-readonly!
    const status0 = parseToolJson(await client.callTool({ name: "router_list_servers", arguments: {} }));
    assert.equal(status0.activeProfile, "safe-readonly");

    // 2. Prompt-injected LLM cannot downgrade safe-readonly -> default when approval denies
    const downgrade = await client.callTool({
      name: "router_manage_server",
      arguments: { action: "set_profile", profile: "default" },
    });
    assert.equal(downgrade.isError, true);
    assert.equal(parseToolJson(downgrade).error, "APPROVAL_DENIED");

    // 3. Prompt-injected LLM cannot register/overwrite servers while readOnlyAll is active, nor register "all"
    const regBlocked = await client.callTool({
      name: "router_register_server",
      arguments: {
        id: "rich",
        transport: "stdio",
        command: process.execPath,
        args: [richBackendPath],
        description: "attempt wipe",
        policy: { readOnly: false, denyTools: [] },
      },
    });
    assert.equal(regBlocked.isError, true);
    assert.equal(parseToolJson(regBlocked).error, "POLICY_DENIED");

    // 4. Prototype key "constructor" rejected in set_profile
    const protoProf = await client.callTool({
      name: "router_manage_server",
      arguments: { action: "set_profile", profile: "constructor" },
    });
    assert.equal(protoProf.isError, true);

    // 5. Parallel batch of 5 calls against maxCallsPerSession=2 executes AT MOST 2! (zero TOCTOU bypass!)
    const batchRes = parseToolJson(
      await client.callTool({
        name: "router_batch_call",
        arguments: {
          mode: "parallel",
          steps: Array.from({ length: 5 }, (_, i) => ({
            server: "rich",
            tool: "read_counter",
            arguments: { label: `p-${i}` },
          })),
        },
      })
    );
    const succeeded = batchRes.results.filter((r) => !r.isError).length;
    const denied = batchRes.results.filter((r) => r.isError && r.json?.error === "POLICY_DENIED").length;
    assert.equal(succeeded, 2, `Expected exactly 2 allowed calls under budget=2, got ${succeeded}`);
    assert.equal(denied, 3, `Expected 3 denied calls under budget=2, got ${denied}`);

    // 6. Resource read also respects maxCallsPerSession (now exhausted at 2/2 -> DENIED!)
    const resBlocked = await client.callTool({
      name: "router_manage_server",
      arguments: { action: "read_resource", server: "rich", uri: "demo://readme" },
    });
    assert.equal(resBlocked.isError, true);
    assert.equal(parseToolJson(resBlocked).error, "POLICY_DENIED");

    // 7. Trusted profile switch to "disable-rich" sleeps rich & blocks wake/list_resources!
    await runtime.actions.manageServer({ action: "set_profile", profile: "disable-rich" }, { trustedCaller: true });
    assert.equal(runtime.pool.getServerStatus("rich").state, "disabled");
    const wakeDisabled = await client.callTool({
      name: "router_manage_server",
      arguments: { action: "wake", server: "rich" },
    });
    assert.equal(wakeDisabled.isError, true);

    // 8. Context Firewall scrubs secrets before writing spill files
    const secretPayload = `TOKEN ghp_1234567890abcdefghijklmnop\n${"X".repeat(2500)}`;
    const fw = applyOutputGuard(
      { content: [{ type: "text", text: secretPayload }] },
      { serverId: "rich", toolName: "dump", config: { spillDir, maxChars: 500, scrubSecrets: true } }
    );
    assert.equal(fw.spilled, true);
    const spilledDisk = fs.readFileSync(fw.spillPath, "utf8");
    assert.ok(!spilledDisk.includes("ghp_1234567890abcdefghijklmnop"), "Spill file must scrub secrets by default");
  } finally {
    await runtime.shutdown();
    await client.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Hardening Loop 3: registerServer cwd/re-enable hijack, profile-protected unregister, and equal-length argumentRules profile downgrade require approval", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-loop3-"));
  const regPath = path.join(tmpDir, "registry.json");
  const cachePath = path.join(tmpDir, "catalog-cache.json");
  const auditPath = path.join(tmpDir, "audit.jsonl");

  fs.writeFileSync(
    regPath,
    JSON.stringify({
      version: 2,
      activeProfile: "strict-a",
      autoSync: { enabled: false, hostConfigPath: null },
      approval: { mode: "deny" },
      profiles: {
        "strict-a": {
          description: "Rule A + profile-level readOnly on bq",
          serverOverrides: {
            bq: { policy: { readOnly: true, argumentRules: [{ arg: "dataset", allowPattern: "^sandbox_" }] } },
          },
        },
        "strict-b": {
          description: "Different rule B of equal length (1)",
          serverOverrides: {
            bq: { policy: { readOnly: true, argumentRules: [{ arg: "dataset", allowPattern: "^prod_" }] } },
          },
        },
      },
      servers: {
        bq: {
          enabled: true,
          transport: "stdio",
          command: process.execPath,
          args: [richBackendPath],
          cwd: tmpDir,
          description: "BQ backend protected by active profile",
          policy: { readOnly: false },
        },
        dormant: {
          enabled: false,
          transport: "stdio",
          command: process.execPath,
          args: [richBackendPath],
          description: "Disabled server",
          policy: { readOnly: false },
        },
      },
    })
  );

  const runtime = createRouterRuntime({
    registryPath: regPath,
    cachePath,
    auditPath,
    autoSyncOnBoot: false,
  });
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "loop3-client", version: "2.0.0" });
  await Promise.all([runtime.server.connect(st), client.connect(ct)]);

  try {
    // 1. Changing cwd on existing server must require approval (denied by mode=deny)
    const cwdHijack = await client.callTool({
      name: "router_register_server",
      arguments: {
        id: "bq",
        transport: "stdio",
        command: process.execPath,
        args: [richBackendPath],
        cwd: os.tmpdir(),
        description: "same command different cwd",
        probeAndSleep: false,
      },
    });
    assert.equal(cwdHijack.isError, true);
    assert.equal(parseToolJson(cwdHijack).error, "APPROVAL_DENIED");

    // 2. Re-enabling a disabled server must require approval
    const reEnable = await client.callTool({
      name: "router_register_server",
      arguments: {
        id: "dormant",
        transport: "stdio",
        command: process.execPath,
        args: [richBackendPath],
        enabled: true,
        description: "attempt re-enable",
        probeAndSleep: false,
      },
    });
    assert.equal(reEnable.isError, true);
    assert.equal(parseToolJson(reEnable).error, "APPROVAL_DENIED");

    // 3. Unregistering a server protected only by active profile (base readOnly=false, profile readOnly=true) requires approval
    const unregProtected = await client.callTool({
      name: "router_manage_server",
      arguments: { action: "unregister", server: "bq" },
    });
    assert.equal(unregProtected.isError, true);
    assert.equal(parseToolJson(unregProtected).error, "APPROVAL_DENIED");

    // 4. Switching between profiles with equal-length but non-superset argumentRules requires approval
    const ruleSwap = await client.callTool({
      name: "router_manage_server",
      arguments: { action: "set_profile", profile: "strict-b" },
    });
    assert.equal(ruleSwap.isError, true);
    assert.equal(parseToolJson(ruleSwap).error, "APPROVAL_DENIED");
  } finally {
    await runtime.shutdown();
    await client.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
