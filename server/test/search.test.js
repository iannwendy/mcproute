import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  ToolCatalog,
  boundedEditDistance,
  foldAccents,
  minifySchema,
  validateToolArgs,
} from "../src/catalog.js";
import { RegistryStore } from "../src/config.js";
import { computeLocalVector, cosineSimilarity, rrfFuse } from "../src/semantic.js";
import { SkillIndexer } from "../src/skills.js";

test("Vietnamese accent folding, bounded edit distance, and semantic local vectors work accurately", () => {
  assert.equal(foldAccents("Truy vấn dữ liệu đường dẫn Đắk Lắk"), "Truy van du lieu duong dan Dak Lak");
  assert.equal(boundedEditDistance("screenshot", "screnshot", 2), 1);
  assert.equal(boundedEditDistance("screenshot", "scrensh0t", 2), 2);
  assert.ok(boundedEditDistance("screenshot", "completely", 2) > 2);

  const v1 = computeLocalVector("capture browser screenshot image");
  const v2 = computeLocalVector("take screenshots of browser page");
  const v3 = computeLocalVector("decompile arm64 binary elf");
  assert.ok(cosineSimilarity(v1, v2) > cosineSimilarity(v1, v3));

  const fused = rrfFuse([
    [{ id: "a", score: 10 }, { id: "b", score: 5 }],
    [{ id: "b", score: 0.9 }, { id: "c", score: 0.8 }],
  ]);
  assert.ok(fused.get("b") > fused.get("c"));
});

test("Search 2.0 supports Vietnamese synonyms, typos, unprobed servers, includeSchema, telemetry boost, and token savings", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-search2-"));
  try {
    const regPath = path.join(tmpDir, "registry.json");
    const cachePath = path.join(tmpDir, "catalog-cache.json");
    fs.writeFileSync(
      regPath,
      JSON.stringify({
        version: 2,
        servers: {
          "chrome-devtools": {
            enabled: true,
            transport: "stdio",
            command: "npx",
            description: "Chrome DevTools performance, screenshots, console logs",
            tags: ["chrome", "browser", "devtools"],
          },
          "dak-dataform": {
            enabled: true,
            transport: "stdio",
            command: "npx",
            description: "Google Cloud Dataform SQL workflow orchestration",
            tags: ["dataform", "sql", "workflow"],
          },
        },
      })
    );

    const store = new RegistryStore(regPath);
    const data = store.getData();
    const catalog = new ToolCatalog(cachePath);
    catalog.updateServerTools("chrome-devtools", [
      {
        name: "take_screenshot",
        description: "Capture a PNG screenshot of the current Chrome page.",
        annotations: { readOnlyHint: true },
        inputSchema: {
          type: "object",
          required: ["pageId"],
          properties: {
            pageId: { type: "integer", minimum: 0, description: "Target tab ID" },
            fullPage: { type: "boolean", description: "Capture full scrollable page" },
          },
        },
      },
      {
        name: "performance_start_trace",
        description: "Record a Chrome performance trace to diagnose slow page rendering.",
        inputSchema: { type: "object", properties: { reload: { type: "boolean" } } },
      },
    ]);

    // 1. Bilingual Vietnamese query (with diacritics) -> finds take_screenshot!
    const viHits = catalog.search(data, { query: "chụp ảnh trang web", includeSchema: true, topSchemas: 1 });
    assert.equal(viHits[0]?.tool, "take_screenshot");
    assert.ok(viHits[0]?.inputSchema?.properties?.pageId, "includeSchema must inline minified schema");
    assert.equal(viHits[0]?.annotations?.readOnlyHint, true);

    // 2. Typo resilience ("screnshot") -> still finds take_screenshot!
    const typoHits = catalog.search(data, { query: "screnshot" });
    assert.equal(typoHits[0]?.tool, "take_screenshot");

    // 3. Vietnamese performance intent ("trang web bị chậm lag") -> finds performance_start_trace!
    const perfHits = catalog.search(data, { query: "trang web bị chậm lag" });
    assert.equal(perfHits[0]?.tool, "performance_start_trace");

    // 4. Zero-blindspot: dak-dataform has 0 cached tools, yet query "dataform" surfaces it!
    const unprobedHits = catalog.search(data, { query: "dataform" });
    assert.equal(unprobedHits[0]?.server, "dak-dataform");
    assert.equal(unprobedHits[0]?.matchType, "server_unprobed");
    assert.match(unprobedHits[0]?.hint, /0 cached tools/);

    // 5. Telemetry boost tilts ties toward frequently used tools
    const usageStats = {
      byTool: new Map([
        ["chrome-devtools/performance_start_trace", { calls: 40, lastUsedAt: Date.now() }],
      ]),
    };
    const boosted = catalog.search(data, { query: "chrome", usageStats });
    assert.equal(boosted[0]?.tool, "performance_start_trace");

    // 6. Token savings estimator reports managed tokens & per-server breakdown
    const savings = catalog.estimateTokenSavings(data, 50);
    assert.equal(savings.totalManagedTools, 2);
    assert.ok(savings.totalManagedTokens > 50);
    assert.ok(savings.perServer["chrome-devtools"].tools === 2);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("validateToolArgs catches schema errors in 0ms and skips complex combinators safely", () => {
  const schema = {
    type: "object",
    required: ["url", "count"],
    additionalProperties: false,
    properties: {
      url: { type: "string", minLength: 4 },
      count: { type: "integer", minimum: 1, maximum: 10 },
      mode: { type: "string", enum: ["fast", "deep"] },
      nullableTag: { type: ["string", "null"] },
    },
  };

  assert.equal(validateToolArgs(schema, { url: "https://a.co", count: 3, mode: "fast", nullableTag: null }).valid, true);

  const bad = validateToolArgs(schema, { url: "hi", count: 1.5, mode: "invalid", extra: true });
  assert.equal(bad.valid, false);
  assert.ok(bad.errors.some((e) => e.includes("minLength")));
  assert.ok(bad.errors.some((e) => e.includes("expected integer")));
  assert.ok(bad.errors.some((e) => e.includes("must be one of")));
  assert.ok(bad.errors.some((e) => e.includes("unknown property")));

  const missing = validateToolArgs(schema, { url: "https://a.co" });
  assert.equal(missing.valid, false);
  assert.ok(missing.errors[0].includes("required"));

  // Complex schema with anyOf must NOT falsely reject
  const complex = { anyOf: [{ type: "string" }, { type: "number" }] };
  assert.equal(validateToolArgs(complex, 123).valid, true);

  // minifySchema strips verbose noise while keeping required/properties
  const mini = minifySchema({
    type: "object",
    required: ["x"],
    $schema: "http://json-schema.org/draft-07/schema#",
    properties: { x: { type: "string", description: "A".repeat(250) } },
  });
  assert.equal(mini.$schema, undefined);
  assert.ok(mini.properties.x.description.length <= 105);
});

test("SkillIndexer detects in-place SKILL.md edits, indexes body headings, and reads individual sections", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-skill-v2-"));
  try {
    const libDir = path.join(tmpDir, "skills");
    const sDir = path.join(libDir, "db-handbook");
    fs.mkdirSync(sDir, { recursive: true });
    const skillPath = path.join(sDir, "SKILL.md");
    fs.writeFileSync(
      skillPath,
      [
        "---",
        "name: db-handbook",
        "description: Database operations guide.",
        "---",
        "# Database Handbook",
        "Intro text.",
        "## Partitioning Strategy",
        "Always partition BigQuery tables by event_date.",
        "## Disaster Recovery",
        "Restore snapshots from regional backups.",
      ].join("\n")
    );

    const regPath = path.join(tmpDir, "registry.json");
    fs.writeFileSync(
      regPath,
      JSON.stringify({
        version: 2,
        skillRoots: [{ label: "agent-library", path: libDir, kind: "skills" }],
        servers: {},
      })
    );

    const store = new RegistryStore(regPath);
    const indexer = new SkillIndexer(store);

    // Heading search finds "Partitioning Strategy" even though frontmatter doesn't mention partitioning!
    const hits = indexer.search({ query: "partitioning strategy", includeToc: true });
    assert.equal(hits[0]?.name, "db-handbook");
    assert.ok(hits[0]?.headings.includes("Partitioning Strategy"));

    // readSkill extracts ONLY the requested section
    const sec = indexer.readSkill("db-handbook", { section: "disaster recovery" });
    assert.equal(sec.section, "Disaster Recovery");
    assert.ok(sec.content.includes("regional backups"));
    assert.ok(!sec.content.includes("BigQuery tables"));

    // Edit SKILL.md IN PLACE (parent directory mtime does NOT change!) -> must auto-refresh!
    fs.writeFileSync(
      skillPath,
      [
        "---",
        "name: db-handbook",
        "description: Database operations guide.",
        "---",
        "# Database Handbook",
        "## Zero-Downtime Sharding",
        "Use consistent hashing for shards.",
      ].join("\n")
    );
    const future = new Date(Date.now() + 2500);
    fs.utimesSync(skillPath, future, future);

    const updatedHits = indexer.search({ query: "zero downtime sharding" });
    assert.equal(updatedHits[0]?.name, "db-handbook");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
