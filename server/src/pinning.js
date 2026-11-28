import crypto from "node:crypto";
import { z } from "zod";
import { summarizeText } from "./catalog.js";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function singlePrimitiveTypeToZod(t, propSchema, depth) {
  switch (t) {
    case "string":
      return z.string();
    case "integer":
      return z.number().int();
    case "number":
      return z.number();
    case "boolean":
      return z.boolean();
    case "array":
      return z.array(jsonPropertyToZod(propSchema.items, depth + 1));
    case "object":
      return z.record(z.any());
    default:
      return z.any();
  }
}

function jsonPropertyToZod(propSchema, depth = 0) {
  if (!propSchema || typeof propSchema !== "object" || depth > 3) {
    return z.any();
  }
  if (propSchema.$ref || propSchema.anyOf || propSchema.oneOf || propSchema.allOf) {
    return z.any();
  }

  const types = Array.isArray(propSchema.type) ? propSchema.type : propSchema.type ? [propSchema.type] : [];
  const isNullable = propSchema.nullable === true || types.includes("null");

  let zodType;
  if (Array.isArray(propSchema.enum) && propSchema.enum.length > 0 && propSchema.enum.every((v) => typeof v === "string")) {
    const [first, ...rest] = propSchema.enum;
    zodType = z.enum([first, ...rest]);
  } else {
    const nonNullTypes = types.filter((t) => t !== "null");
    if (nonNullTypes.length === 0) {
      zodType = z.any();
    } else if (nonNullTypes.length === 1) {
      zodType = singlePrimitiveTypeToZod(nonNullTypes[0], propSchema, depth);
    } else {
      const variants = nonNullTypes.map((t) => singlePrimitiveTypeToZod(t, propSchema, depth));
      zodType = z.union(variants);
    }
  }

  if (isNullable) {
    zodType = zodType.nullable();
  }
  if (propSchema.description) {
    zodType = zodType.describe(summarizeText(propSchema.description, 120));
  }
  return zodType;
}

export function jsonSchemaToZodShape(inputSchema) {
  const shape = {};
  const props = inputSchema?.properties && typeof inputSchema.properties === "object" ? inputSchema.properties : {};
  const required = new Set(Array.isArray(inputSchema?.required) ? inputSchema.required : []);
  for (const [key, propSchema] of Object.entries(props)) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    const field = jsonPropertyToZod(propSchema);
    shape[key] = required.has(key) ? field : field.optional();
  }
  return shape;
}

export function makePinnedToolName(serverId, toolName) {
  const cleanServer = String(serverId).replace(/[^a-zA-Z0-9_-]/g, "_");
  const cleanTool = String(toolName).replace(/[^a-zA-Z0-9_-]/g, "_");
  const full = `pin__${cleanServer}__${cleanTool}`;
  if (full.length <= 64) return full;
  const hash = crypto.createHash("sha256").update(`${serverId}/${toolName}`).digest("hex").slice(0, 6);
  return `${full.slice(0, 57)}_${hash}`;
}

/**
 * Adaptive Dynamic Tool Pinning: promotes hot backend tools directly onto top-level
 * MCP tools (McpServer SDK automatically emits notifications/tools/list_changed on register/remove).
 */
export class DynamicPinManager {
  constructor({ server, catalog, invokeTool, audit, maxPinned = 12 }) {
    this.server = server;
    this.catalog = catalog;
    this.invokeTool = invokeTool;
    this.audit = audit;
    this.maxPinned = maxPinned;
    this.pinned = new Map(); // "server/tool" -> { server, tool, exposedName, handle }
    this._listeners = new Set();
  }

  subscribe(listener) {
    this._listeners.add(listener);
    return () => this._listeners.delete(listener);
  }

  _notifyListeners() {
    // Note: McpServer.registerTool() and handle.remove() already emit notifications/tools/list_changed.
    // Only notify internal subscribers (Daemon IPC / Dashboard SSE) to avoid duplicate MCP notifications.
    const list = this.listPinned();
    for (const listener of this._listeners) {
      try {
        listener({ type: "pins_changed", pinned: list });
      } catch {
        // isolate listeners
      }
    }
  }

  listPinned() {
    return [...this.pinned.values()].map((p) => ({
      server: p.server,
      tool: p.tool,
      exposedName: p.exposedName,
    }));
  }

  pin(serverId, toolName, { notify = true } = {}) {
    const key = `${serverId}/${toolName}`;
    if (this.pinned.has(key)) {
      return { pinned: true, alreadyPinned: true, exposedName: this.pinned.get(key).exposedName };
    }
    if (this.pinned.size >= this.maxPinned) {
      throw new Error(`Maximum pinned tools reached (${this.maxPinned}). Unpin a tool first.`);
    }

    const toolMeta = this.catalog.getTool(serverId, toolName);
    if (!toolMeta) {
      throw new Error(
        `Cannot pin "${key}": tool not found in catalog. Check exact tool name with router_search_tools({ server: "${serverId}", query: "" }).`
      );
    }

    const exposedName = makePinnedToolName(serverId, toolName);
    for (const existing of this.pinned.values()) {
      if (existing.exposedName === exposedName) {
        throw new Error(`Pinned tool name collision for "${exposedName}".`);
      }
    }

    const zodShape = jsonSchemaToZodShape(toolMeta.inputSchema);
    const inputSchema = z.object(zodShape).passthrough();
    const handle = this.server.registerTool(
      exposedName,
      {
        description: `[Pinned ${serverId}/${toolName}] ${summarizeText(toolMeta.description || "", 200)}`,
        inputSchema,
        ...(toolMeta.annotations ? { annotations: toolMeta.annotations } : {}),
      },
      async (args) => this.invokeTool({ server: serverId, tool: toolName, arguments: args || {} })
    );

    this.pinned.set(key, { server: serverId, tool: toolName, exposedName, handle });
    this.audit?.log("tool_pinned", { server: serverId, tool: toolName, exposedName });
    if (notify) this._notifyListeners();
    return { pinned: true, exposedName };
  }

  unpin(serverId, toolName, { notify = true } = {}) {
    const key = `${serverId}/${toolName}`;
    const entry = this.pinned.get(key);
    if (!entry) return { unpinned: false };
    try {
      entry.handle.remove();
    } catch {
      // ignore if already removed
    }
    this.pinned.delete(key);
    this.audit?.log("tool_unpinned", { server: serverId, tool: toolName, exposedName: entry.exposedName });
    if (notify) this._notifyListeners();
    return { unpinned: true, exposedName: entry.exposedName };
  }

  unpinServer(serverId) {
    const removed = [];
    for (const entry of [...this.pinned.values()]) {
      if (entry.server === serverId) {
        this.unpin(entry.server, entry.tool, { notify: false });
        removed.push(entry.exposedName);
      }
    }
    if (removed.length > 0) this._notifyListeners();
    return removed;
  }

  reconcileWithCatalog(serverId) {
    const removed = [];
    for (const entry of [...this.pinned.values()]) {
      if (entry.server !== serverId) continue;
      if (!this.catalog.getTool(entry.server, entry.tool)) {
        this.unpin(entry.server, entry.tool, { notify: false });
        removed.push(entry.exposedName);
      }
    }
    if (removed.length > 0) this._notifyListeners();
    return removed;
  }

  syncPinned(desiredList = []) {
    const desiredKeys = new Set();
    const normalized = [];
    for (const item of desiredList || []) {
      if (typeof item === "string" && item.includes("/")) {
        const [s, ...rest] = item.split("/");
        const t = rest.join("/");
        if (s && t) {
          desiredKeys.add(`${s}/${t}`);
          normalized.push({ server: s, tool: t });
        }
      } else if (item && item.server && item.tool) {
        desiredKeys.add(`${item.server}/${item.tool}`);
        normalized.push({ server: item.server, tool: item.tool });
      }
    }

    let changed = false;
    for (const [key, entry] of [...this.pinned.entries()]) {
      if (!desiredKeys.has(key)) {
        this.unpin(entry.server, entry.tool, { notify: false });
        changed = true;
      }
    }
    for (const { server, tool } of normalized) {
      if (!this.pinned.has(`${server}/${tool}`)) {
        try {
          this.pin(server, tool, { notify: false });
          changed = true;
        } catch {
          // Ignore tools not yet in cache
        }
      }
    }
    if (changed) this._notifyListeners();
    return this.listPinned();
  }
}
