#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AuditLogger } from "./audit.js";
import { ToolCatalog } from "./catalog.js";
import { RegistryStore } from "./config.js";
import { SkillIndexer } from "./skills.js";
import { syncDiscoveredSources } from "./sync.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverRoot = path.resolve(__dirname, "..");

const registryPath = process.env.MCP_ROUTER_REGISTRY || path.join(serverRoot, "registry.json");
const cachePath = process.env.MCP_ROUTER_CACHE || path.join(serverRoot, "catalog-cache.json");
const auditPath = process.env.MCP_ROUTER_AUDIT || path.join(serverRoot, "audit.jsonl");

const cmd = process.argv[2] || "status";
const registryStore = new RegistryStore(registryPath);
const { data } = registryStore.load(true);
const audit = new AuditLogger(auditPath);
const catalog = new ToolCatalog(cachePath);
catalog.loadFromDisk(data);
const skills = new SkillIndexer(registryStore);

if (cmd === "sync") {
  const report = syncDiscoveredSources({ registryStore, catalog, audit });
  const totalSkills = skills.getSkills(true).length;
  console.log(JSON.stringify({ ...report, totalSkills }, null, 2));
} else if (cmd === "status") {
  const fresh = registryStore.getData();
  const servers = Object.values(fresh.servers).map((s) => ({
    id: s.id,
    enabled: s.enabled,
    autoDiscovered: s.autoDiscovered,
    transport: s.transport,
    cachedTools: catalog.getToolCount(s.id),
    sourceRef: s.sourceRef ? `${s.sourceRef.kind}:${s.sourceRef.key}` : "inline",
  }));
  console.log(
    JSON.stringify(
      {
        registryPath,
        servers,
        indexedSkills: skills.getSkills(true).length,
      },
      null,
      2
    )
  );
} else {
  console.error("Usage: node src/cli.js [status|sync]");
  process.exit(1);
}
