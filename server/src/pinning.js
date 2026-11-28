import { z } from "zod";
import { summarizeText } from "./catalog.js";

function jsonPropertyToZod(propSchema, depth = 0) {
  if (!propSchema || typeof propSchema !== "object" || depth > 3) {
    return z.any();
  }
  if (propSchema.$ref || propSchema.anyOf || propSchema.oneOf || propSchema.allOf) {
    return z.any();
  }
  if (Array.isArray(propSchema.enum) && propSchema.enum.length > 0 && propSchema.enum.every((v) => typeof v === "string")) {
    const [first, ...rest] = propSchema.enum;
    let base = z.enum([first, ...rest]);
    if (propSchema.description) base = base.describe(summarizeText(propSchema.description, 120));
    return base;
  }

  const t = Array.isArray(propSchema.type) ? propSchema.type.find((x) => x !== "null") : propSchema.type;
  let zodType;
  switch (t) {
    case "string":
      zodType = z.string();
      break;
    case "integer":
      zodType = z.number().int();
      break;
    case "number":
      zodType = z.number();
      break;
    case "boolean":
      zodType = z.boolean();
      break;
    case "array":
      zodType = z.array(jsonPropertyToZod(propSchema.items, depth + 1));
      break;
    case "object":
      zodType = z.record(z.any());
      break;
    default:
      zodType = z.any();
  }
  if (Array.isArray(propSchema.type) && propSchema.type.includes("null")) {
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
    const field = jsonPropertyToZod(propSchema);
    shape[key] = required.has(key) ? field : field.optional();
  }
  return shape;
}

export function makePinnedToolName(serverId, toolName) {
  const cleanServer = String(serverId).replace(/[^a-zA-Z0-9_-]/g, "_");
  const cleanTool = String(toolName).replace(/[^a-zA-Z0-9_-]/g, "_");
  const full = `pin__${cleanServer}__${cleanTool}`;
  return full.length <= 64 ? full : full.slice(0, 64);
}

/**
 * Adaptive Dynamic Tool Pinning: promotes hot backend tools directly onto top-level
 * MCP tools (emits notifications/tools/list_changed) so the agent can call them in
 * 0-hop 1-shot while still routing through Policy + Validation + Firewall + Audit.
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

  _notifyChanged() {
    if (this.server?.isConnected?.()) {
      try {
        this.server.sendToolListChanged();
      } catch {
        // Client may not support notifications
      }
    }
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
      throw new Error(`Cannot pin "${key}": tool not in catalog cache. Wake "${serverId}" first.`);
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
    if (notify) this._notifyChanged();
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
    if (notify) this._notifyChanged();
    return { unpinned: true, exposedName: entry.exposedName };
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
    if (changed) this._notifyChanged();
    return this.listPinned();
  }
}
