import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { AuditLogger, sanitizeValue } from "../src/audit.js";
import { ToolCatalog } from "../src/catalog.js";
import { RegistryStore } from "../src/config.js";
import { evaluateToolPolicy } from "../src/policy.js";
import { SkillIndexer, parseSkillFrontmatter } from "../src/skills.js";

test("policy engine enforces enabled, deny > allow, readOnly, and session budget", () => {
  const baseCfg = {
    id: "demo",
    enabled: true,
    policy: {
      readOnly: false,
      allowTools: ["list_*", "get_*", "delete_safe"],
      denyTools: ["delete_*"],
      maxCallsPerSession: 2,
    },
  };

  assert.equal(evaluateToolPolicy(baseCfg, "list_items", 0).allowed, true);
  assert.equal(evaluateToolPolicy(baseCfg, "get_status", 1).allowed, true);

  // Deny overrides allow
  const denied = evaluateToolPolicy(baseCfg, "delete_safe", 0);
  assert.equal(denied.allowed, false);
  assert.match(denied.reason, /denyTools/);

  // Not in allowlist
  const notAllowed = evaluateToolPolicy(baseCfg, "inspect_binary", 0);
  assert.equal(notAllowed.allowed, false);
  assert.match(notAllowed.reason, /allowTools/);

  // Session cap
  const capped = evaluateToolPolicy(baseCfg, "list_items", 2);
  assert.equal(capped.allowed, false);
  assert.match(capped.reason, /budget/i);

  // Disabled server
  const disabled = evaluateToolPolicy({ ...baseCfg, enabled: false }, "list_items", 0);
  assert.equal(disabled.allowed, false);

  // readOnly blocks mutating tool names when allowTools is empty
  const roCfg = {
    id: "ro",
    enabled: true,
    policy: { readOnly: true, allowTools: [], denyTools: [], maxCallsPerSession: 10 },
  };
  assert.equal(evaluateToolPolicy(roCfg, "list_records", 0).allowed, true);
  assert.equal(evaluateToolPolicy(roCfg, "delete_record", 0).allowed, false);
  assert.equal(evaluateToolPolicy(roCfg, "create_issue", 0).allowed, false);
});

test("audit logger redacts sensitive keys and truncates long values", () => {
  const sanitized = sanitizeValue({
    query: "hello",
    apiKey: "super-secret-123",
    nested: { authorization: "Bearer xyz", password: "pw", safe: "ok" },
    huge: "a".repeat(600),
  });

  assert.equal(sanitized.apiKey, "[REDACTED]");
  assert.equal(sanitized.nested.authorization, "[REDACTED]");
  assert.equal(sanitized.nested.password, "[REDACTED]");
  assert.equal(sanitized.nested.safe, "ok");
  assert.ok(sanitized.huge.includes("+200 chars"));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-audit-"));
  try {
    const auditPath = path.join(tmpDir, "audit.jsonl");
    const logger = new AuditLogger(auditPath);
    logger.log("tool_call", { server: "demo", args: { token: "secret-val", x: 1 } });
    const raw = fs.readFileSync(auditPath, "utf8");
    assert.ok(!raw.includes("secret-val"));
    assert.ok(raw.includes("[REDACTED]"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("ToolCatalog seeds schemas from disk, persists cache, and ranks BM25 queries accurately", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-cat-"));
  try {
    const seedReaDir = path.join(tmpDir, "seed-rea");
    const seedChromeDir = path.join(tmpDir, "seed-chrome");
    fs.mkdirSync(seedReaDir, { recursive: true });
    fs.mkdirSync(seedChromeDir, { recursive: true });

    fs.writeFileSync(
      path.join(seedReaDir, "analyze_javascript_application.json"),
      JSON.stringify({
        name: "analyze_javascript_application",
        description: "Inspect an Electron ASAR or JavaScript application bundle.",
        parameters: { type: "object", properties: { appPath: { type: "string" } } },
      })
    );
    fs.writeFileSync(
      path.join(seedReaDir, "binary_session.json"),
      JSON.stringify({
        name: "binary_session",
        description: "Inspect current binary target, provider capabilities, and server identity.",
        parameters: { type: "object", properties: {} },
      })
    );
    fs.writeFileSync(
      path.join(seedChromeDir, "list_network_requests.json"),
      JSON.stringify({
        name: "list_network_requests",
        description: "Capture Chrome DevTools network requests and response headers.",
        parameters: { type: "object", properties: { pageId: { type: "number" } } },
      })
    );

    const registryPath = path.join(tmpDir, "registry.json");
    const cachePath = path.join(tmpDir, "catalog-cache.json");
    fs.writeFileSync(
      registryPath,
      JSON.stringify({
        version: 1,
        servers: {
          rea: {
            enabled: true,
            transport: "stdio",
            command: "node",
            seedSchemaDir: seedReaDir,
            description: "Reverse engineering binary and Electron targets.",
            tags: ["reverse-engineering", "electron", "asar", "binary"],
          },
          "chrome-devtools": {
            enabled: true,
            transport: "stdio",
            command: "npx",
            seedSchemaDir: seedChromeDir,
            description: "Chrome DevTools inspection and network tracing.",
            tags: ["chrome", "devtools", "network", "console"],
          },
          figma: {
            enabled: false,
            transport: "http",
            url: "https://mcp.figma.com/mcp",
            description: "Figma design MCP.",
            tags: ["figma"],
          },
        },
      })
    );

    const store = new RegistryStore(registryPath);
    const { data } = store.load(true);
    const catalog = new ToolCatalog(cachePath);
    catalog.loadFromDisk(data);

    assert.equal(catalog.getToolCount("rea"), 2);
    assert.equal(catalog.getToolCount("chrome-devtools"), 1);
    assert.ok(fs.existsSync(cachePath), "catalog-cache.json should be persisted");

    const electronHits = catalog.search(data, { query: "electron asar javascript", limit: 5 });
    assert.equal(electronHits[0]?.server, "rea");
    assert.equal(electronHits[0]?.tool, "analyze_javascript_application");

    const chromeHits = catalog.search(data, { query: "chrome network headers", limit: 5 });
    assert.equal(chromeHits[0]?.server, "chrome-devtools");
    assert.equal(chromeHits[0]?.tool, "list_network_requests");

    // Disabled server is excluded from default search
    const figmaHits = catalog.search(data, { query: "figma", limit: 5 });
    assert.ok(figmaHits.every((h) => h.server !== "figma"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("SkillIndexer parses multiline frontmatter, JSONC plugin manifests, and indexes disabled plugins", () => {
  const parsed = parseSkillFrontmatter(`---
name: sample-skill
description: >-
  Line one of description
  and line two.
---
# Body`);
  assert.equal(parsed.name, "sample-skill");
  assert.equal(parsed.description, "Line one of description and line two.");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-skills-"));
  try {
    const pluginsDir = path.join(tmpDir, "plugins");
    const disabledPluginSkillDir = path.join(pluginsDir, "re-pack", "skills", "reverse-engineer");
    fs.mkdirSync(disabledPluginSkillDir, { recursive: true });
    fs.writeFileSync(
      path.join(pluginsDir, "re-pack", "plugin.json"),
      `{\n  // JSONC comment allowed\n  "name": "re-pack",\n  "disabled": true,\n}\n`
    );
    fs.writeFileSync(
      path.join(disabledPluginSkillDir, "SKILL.md"),
      "---\nname: reverse-engineer\ndescription: Decompile binaries and analyze Electron ASAR apps.\n---\n# Guide\n"
    );

    const libraryDir = path.join(tmpDir, "library");
    const libSkillDir = path.join(libraryDir, "sql-tuner");
    fs.mkdirSync(libSkillDir, { recursive: true });
    fs.writeFileSync(
      path.join(libSkillDir, "SKILL.md"),
      "---\nname: sql-tuner\ndescription: Optimize BigQuery and Postgres query plans.\n---\n# SQL\n"
    );

    const registryPath = path.join(tmpDir, "registry.json");
    fs.writeFileSync(
      registryPath,
      JSON.stringify({
        version: 1,
        skillRoots: [
          { label: "plugins", path: pluginsDir, kind: "plugins" },
          { label: "agent-library", path: libraryDir, kind: "skills" },
        ],
        servers: {},
      })
    );

    const store = new RegistryStore(registryPath);
    store.load(true);
    const indexer = new SkillIndexer(store);

    const reHits = indexer.search({ query: "electron decompile binary", filter: "disabled-plugins" });
    assert.equal(reHits[0]?.name, "reverse-engineer");
    assert.equal(reHits[0]?.source, "plugin:re-pack");
    assert.equal(reHits[0]?.hostEnabled, false);

    const sqlHits = indexer.search({ query: "bigquery query plans", filter: "library" });
    assert.equal(sqlHits[0]?.name, "sql-tuner");
    assert.equal(sqlHits[0]?.source, "agent-library");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
