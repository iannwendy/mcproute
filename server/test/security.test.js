import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { AuditLogger, sanitizeValue, scrubSecretValues } from "../src/audit.js";
import { RegistryStore } from "../src/config.js";
import { ApprovalManager, evaluateToolPolicy } from "../src/policy.js";
import { KeychainResolver, interpolateSecretString, parseKeychainRef } from "../src/secrets.js";

test("scrubSecretValues redacts tokens, API keys, JWTs, PEM blocks, and URL credentials inside arbitrary strings", () => {
  const ghp = "ghp_1234567890abcdefghijklmnop";
  const sk = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx";
  const aiza = "AIzaSyD1234567890abcdefghijkLMNO";
  const jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789";
  const url = "postgres://admin:SuperP4ssw0rd@db.internal:5432/prod";
  const bearer = "Authorization header Bearer tok_abcdef1234567890";

  const sanitized = sanitizeValue({
    command: `curl -H "${bearer}" https://api.example.com?k=${aiza}`,
    args: [ghp, sk, jwt, url],
    notes: "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
  });

  const serialized = JSON.stringify(sanitized);
  for (const leak of [ghp, sk, aiza, jwt, "SuperP4ssw0rd", "tok_abcdef1234567890", "MIIEowIBAAKCAQEA"]) {
    assert.ok(!serialized.includes(leak), `Secret leaked in sanitized output: ${leak}`);
  }
  assert.ok(serialized.includes("postgres://admin:[REDACTED]@db.internal:5432/prod"));
  assert.equal(scrubSecretValues("normal safe string"), "normal safe string");
});

test("KeychainResolver validates refs safely, uses argv exec, caches secrets, and supports env defaults", () => {
  assert.throws(() => parseKeychainRef("-evil/acct"), /Invalid keychain service/);
  assert.throws(() => parseKeychainRef("svc/-evil"), /Invalid keychain account/);
  assert.throws(() => parseKeychainRef("svc;rm -rf /"), /Invalid keychain/);

  let calls = 0;
  const seenInvocations = [];
  const resolver = new KeychainResolver({
    platform: "darwin",
    ttlMs: 5000,
    execSecurity: (argv, stdin) => {
      calls += 1;
      seenInvocations.push({ argv, stdin });
      if (argv[0] === "find-generic-password") return "kc-secret-val\n";
      return "";
    },
  });

  const env = { HOST: "api.local", EMPTY: "" };
  const s1 = interpolateSecretString(
    "Bearer ${keychain:mcproute-test/github} https://${HOST}/${MISSING:-v2}/${EMPTY:-fallback}",
    env,
    { keychain: resolver }
  );
  assert.equal(s1, "Bearer kc-secret-val https://api.local/v2/fallback");
  assert.equal(calls, 1);
  assert.deepEqual(seenInvocations[0].argv, ["find-generic-password", "-s", "mcproute-test", "-a", "github", "-w"]);

  // Second call hits cache
  const s2 = interpolateSecretString("${keychain:mcproute-test/github}", env, { keychain: resolver });
  assert.equal(s2, "kc-secret-val");
  assert.equal(calls, 1);

  // setSecret clears cache and passes hex-encoded secret over stdin (NEVER plaintext on argv!)
  resolver.setSecret("mcproute-test", "github", "new-val");
  assert.deepEqual(seenInvocations[1].argv, ["-i"]);
  assert.ok(!seenInvocations[1].argv.join(" ").includes("new-val"));
  assert.ok(seenInvocations[1].stdin.includes(`-X ${Buffer.from("new-val").toString("hex")}`));
});

test("Guardrails 2.0 honors MCP tool annotations, readOnly SQL guard, argument rules, and ask approval tier", async () => {
  const roServer = {
    id: "db",
    enabled: true,
    policy: {
      readOnly: true,
      readOnlySqlGuard: true,
      allowTools: [],
      denyTools: [],
      askTools: ["export_*"],
      argumentRules: [
        {
          tool: "fetch_*",
          arg: "url",
          denyPattern: "^http://169\\.254\\.169\\.254",
          action: "deny",
          reason: "Metadata SSRF blocked",
        },
        {
          tool: "fetch_*",
          arg: "url",
          denyPattern: "prod\\.internal",
          action: "ask",
          reason: "Production internal access requires approval",
        },
      ],
      maxCallsPerSession: 100,
    },
  };

  // Harmless tool name but MCP destructiveHint=true -> blocked!
  const destructiveAnnotated = evaluateToolPolicy(roServer, "inspect_table", 0, {
    toolMeta: { annotations: { destructiveHint: true } },
  });
  assert.equal(destructiveAnnotated.allowed, false);
  assert.match(destructiveAnnotated.reason, /destructiveHint/);

  // Tool named run_select normally looks mutating ("run_"), but explicit readOnlyHint=true allows SELECT
  const safeSelect = evaluateToolPolicy(roServer, "run_select", 0, {
    toolMeta: { annotations: { readOnlyHint: true } },
    toolArgs: { sql: "SELECT * FROM users LIMIT 10" },
  });
  assert.equal(safeSelect.allowed, true);

  // Same tool with hidden DROP TABLE after SQL comment -> blocked by SQL guard!
  const sqlDrop = evaluateToolPolicy(roServer, "run_select", 0, {
    toolMeta: { annotations: { readOnlyHint: true } },
    toolArgs: { sql: "/* harmless */ SELECT 1; DROP TABLE users;" },
  });
  assert.equal(sqlDrop.allowed, false);
  assert.match(sqlDrop.reason, /mutating SQL/);

  // Argument-level deny rule
  const ssrf = evaluateToolPolicy(roServer, "fetch_page", 0, {
    toolArgs: { url: "http://169.254.169.254/latest/meta-data" },
  });
  assert.equal(ssrf.allowed, false);
  assert.equal(ssrf.action, "deny");
  assert.match(ssrf.reason, /SSRF/);

  // Argument-level ask rule
  const askArg = evaluateToolPolicy(roServer, "fetch_page", 0, {
    toolArgs: { url: "https://api.prod.internal/users" },
  });
  assert.equal(askArg.allowed, false);
  assert.equal(askArg.action, "ask");

  // askTools tier + ApprovalManager queue resolution and timeout
  const askTool = evaluateToolPolicy(roServer, "export_csv", 0, {});
  assert.equal(askTool.action, "ask");

  const approvals = new ApprovalManager({ mode: "queue", timeoutMs: 200 });
  const reqPromise = approvals.requestApproval({
    server: "db",
    tool: "export_csv",
    args: { apiKey: "secret-123", table: "users" },
    reason: askTool.reason,
  });
  const pending = approvals.listPending();
  assert.equal(pending.length, 1);
  assert.equal(pending[0].args.apiKey, "[REDACTED]");
  assert.equal(approvals.resolve(pending[0].id, true, "test-user"), true);
  const verdict = await reqPromise;
  assert.equal(verdict.approved, true);
  assert.equal(verdict.decidedBy, "test-user");

  // Timeout auto-denies
  const timedOut = await approvals.requestApproval({
    server: "db",
    tool: "export_csv",
    args: {},
    reason: "timeout test",
    timeoutMs: 40,
  });
  assert.equal(timedOut.approved, false);
  assert.equal(timedOut.decidedBy, "timeout");
});

test("RegistryStore hot-reloads automatically when an external sourceRef file changes", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-ref-"));
  try {
    const extPath = path.join(tmpDir, "mcp_config.json");
    const regPath = path.join(tmpDir, "registry.json");

    fs.writeFileSync(
      extPath,
      JSON.stringify({
        mcpServers: {
          demo: { disabled: true, command: "node", args: ["v1.js"] },
        },
      })
    );
    fs.writeFileSync(
      regPath,
      JSON.stringify({
        version: 2,
        servers: {
          demo: {
            enabled: true,
            sourceRef: { kind: "mcp_config", path: extPath, key: "demo" },
          },
        },
      })
    );

    const store = new RegistryStore(regPath);
    assert.deepEqual(store.getServer("demo").args, ["v1.js"]);

    // Modify ONLY the external sourceRef file (registry.json stays untouched)
    fs.writeFileSync(
      extPath,
      JSON.stringify({
        mcpServers: {
          demo: { disabled: true, command: "node", args: ["v2-updated.js"] },
        },
      })
    );
    const future = new Date(Date.now() + 2500);
    fs.utimesSync(extPath, future, future);

    assert.deepEqual(store.getServer("demo").args, ["v2-updated.js"]);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("AuditLogger supports event subscription, filtered reads, and usage/latency telemetry stats", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-stats-"));
  try {
    const auditPath = path.join(tmpDir, "audit.jsonl");
    const logger = new AuditLogger(auditPath);
    const seen = [];
    const unsub = logger.subscribe((rec) => seen.push(rec.event));

    logger.log("tool_call", { server: "rea", tool: "binary_session", durationMs: 40 });
    logger.log("tool_call", { server: "rea", tool: "binary_session", durationMs: 80 });
    logger.log("tool_call_cached", { server: "rea", tool: "binary_session", durationMs: 1 });
    logger.log("tool_call_error", { server: "chrome", tool: "open", durationMs: 200, error: "boom" });
    logger.log("policy_denied", { server: "db", tool: "drop_all", reason: "blocked" });
    unsub();

    assert.equal(seen.length, 5);
    const stats = logger.getUsageStats();
    assert.equal(stats.totalCalls, 4);
    assert.equal(stats.totalErrors, 1);
    assert.equal(stats.totalCacheHits, 1);
    assert.equal(stats.totalDenied, 1);
    assert.equal(stats.topTools[0].tool, "binary_session");
    assert.equal(stats.topTools[0].calls, 3);
    assert.equal(stats.byServer.rea.p50Ms, 40);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
