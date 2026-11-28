import fs from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer({
  name: "rich-backend",
  version: "2.0.0",
});

let counter = 0;

server.registerTool(
  "read_counter",
  {
    description: "Read current counter value and server PID (idempotent read-only tool).",
    annotations: { readOnlyHint: true, idempotentHint: true },
    inputSchema: {
      label: z.string().optional(),
    },
  },
  async ({ label = "default" }) => {
    counter += 1;
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({ label, reads: counter, pid: process.pid }),
        },
      ],
    };
  }
);

server.registerTool(
  "bump_counter",
  {
    description: "Mutate internal counter value.",
    annotations: { readOnlyHint: false },
    inputSchema: {
      delta: z.number().int().default(1),
    },
  },
  async ({ delta = 1 }) => {
    counter += delta;
    return {
      content: [{ type: "text", text: JSON.stringify({ counter, pid: process.pid }) }],
    };
  }
);

server.registerTool(
  "crash_once",
  {
    description: "Crashes the backend process on first invocation when marker file does not exist; succeeds after restart.",
    annotations: { readOnlyHint: true },
    inputSchema: {
      markerPath: z.string(),
    },
  },
  async ({ markerPath }) => {
    if (!fs.existsSync(markerPath)) {
      fs.writeFileSync(markerPath, "crashed-once");
      process.stderr.write("Simulating sudden backend crash with secret ghp_1234567890abcdefghijklmnop\n");
      process.exit(1);
    }
    return {
      content: [{ type: "text", text: JSON.stringify({ recovered: true, pid: process.pid }) }],
    };
  }
);

server.registerTool(
  "dump_large",
  {
    description: "Return a huge payload to test Context Firewall spill-to-file.",
    annotations: { readOnlyHint: true },
    inputSchema: {
      lines: z.number().int().min(1).max(2000).default(500),
    },
  },
  async ({ lines = 500 }) => {
    const body = Array.from({ length: lines }, (_, i) => `LINE_${String(i + 1).padStart(4, "0")}: payload_${"x".repeat(45)}`).join("\n");
    return {
      content: [{ type: "text", text: body }],
    };
  }
);

server.registerResource(
  "readme",
  "demo://readme",
  { description: "Demo resource content", mimeType: "text/plain" },
  async (uri) => ({
    contents: [{ uri: uri.href, mimeType: "text/plain", text: "Hello from rich-backend resource!" }],
  })
);

server.registerPrompt(
  "greet_prompt",
  {
    description: "Generate a greeting prompt",
    argsSchema: { name: z.string() },
  },
  async ({ name }) => ({
    messages: [{ role: "user", content: { type: "text", text: `Greet ${name} warmly.` } }],
  })
);

const transport = new StdioServerTransport();
await server.connect(transport);
