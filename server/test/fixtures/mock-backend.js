import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer({
  name: "mock-backend",
  version: "1.0.0",
});

server.registerTool(
  "echo_message",
  {
    description: "Echo a diagnostic string back to the caller.",
    inputSchema: {
      message: z.string().describe("Message to echo"),
      apiKey: z.string().optional().describe("Optional secret to verify redaction"),
    },
  },
  async ({ message }) => ({
    content: [{ type: "text", text: `echo:${message}` }],
  })
);

server.registerTool(
  "get_pid",
  {
    description: "Return the process PID and uptime of this spawned mock backend.",
    inputSchema: {
      delayMs: z.number().int().min(0).max(2000).optional(),
    },
  },
  async ({ delayMs = 0 }) => {
    if (delayMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({ pid: process.pid, marker: "mock-backend-ok" }),
        },
      ],
    };
  }
);

server.registerTool(
  "delete_everything",
  {
    description: "Dangerous destructive action used to test policy guardrails.",
    inputSchema: {
      target: z.string(),
    },
  },
  async ({ target }) => ({
    content: [{ type: "text", text: `deleted:${target}` }],
  })
);

const transport = new StdioServerTransport();
await server.connect(transport);
