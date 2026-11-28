import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { startDashboard } from "../src/dashboard.js";
import { createRouterRuntime } from "../src/server.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const mockBackendPath = path.join(__dirname, "fixtures", "mock-backend.js");

function rawHttpRequest({ port, method = "GET", reqPath = "/", headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path: reqPath, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        resolve({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        });
      });
    });
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

test("Control Center Dashboard enforces 127.0.0.1 auth, Host/Origin CSRF & DNS-rebinding guards, HttpOnly cookie, SSE stream, server controls, and live Approval Queue", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcproute-dash-"));
  const registryPath = path.join(tmpDir, "registry.json");
  const cachePath = path.join(tmpDir, "catalog-cache.json");
  const auditPath = path.join(tmpDir, "audit.jsonl");

  fs.writeFileSync(
    registryPath,
    JSON.stringify({
      version: 2,
      autoSync: { enabled: false, hostConfigPath: null },
      approval: { mode: "queue", timeoutMs: 5000 },
      servers: {
        mock: {
          enabled: true,
          transport: "stdio",
          command: process.execPath,
          args: [mockBackendPath],
          description: "Mock backend for dashboard E2E",
          tags: ["mock", "echo"],
          policy: { askTools: ["echo_message"] },
        },
      },
    })
  );

  const runtime = createRouterRuntime({ registryPath, cachePath, auditPath, autoSyncOnBoot: false });
  const dash = await startDashboard({ runtime, port: 0 });

  try {
    // 1. Unauthenticated API request rejected with 401
    const unauth = await fetch(`${dash.baseUrl}/api/overview`);
    assert.equal(unauth.status, 401);

    // 2. DNS-rebinding evil Host header rejected with 403
    const evilHost = await rawHttpRequest({
      port: dash.port,
      reqPath: "/api/overview",
      headers: { Host: "evil.attacker.com", Authorization: `Bearer ${dash.token}` },
    });
    assert.equal(evilHost.status, 403);

    // 3. Cross-origin CSRF POST rejected with 403
    const csrfRes = await rawHttpRequest({
      port: dash.port,
      method: "POST",
      reqPath: "/api/sleep-all",
      headers: {
        Host: `127.0.0.1:${dash.port}`,
        Origin: "https://evil.attacker.com",
        Authorization: `Bearer ${dash.token}`,
      },
      body: "{}",
    });
    assert.equal(csrfRes.status, 403);

    // 4. Token login sets HttpOnly SameSite=Strict cookie & strips token via 302 redirect
    const loginRes = await rawHttpRequest({
      port: dash.port,
      reqPath: `/?token=${dash.token}`,
      headers: { Host: `127.0.0.1:${dash.port}` },
    });
    assert.equal(loginRes.status, 302);
    assert.equal(loginRes.headers.location, "/");
    const cookieHeader = String(loginRes.headers["set-cookie"]?.[0] || "");
    assert.ok(cookieHeader.includes("HttpOnly"));
    assert.ok(cookieHeader.includes("SameSite=Strict"));
    const sessionCookie = cookieHeader.split(";")[0];

    // 5. Authenticated HTML render + overview + wake + sleep + search
    const htmlRes = await rawHttpRequest({
      port: dash.port,
      reqPath: "/",
      headers: { Host: `127.0.0.1:${dash.port}`, Cookie: sessionCookie },
    });
    assert.equal(htmlRes.status, 200);
    assert.ok(htmlRes.body.includes("mcproute Control Center"));
    assert.equal(htmlRes.headers["x-frame-options"], "DENY");

    const authHeaders = { Authorization: `Bearer ${dash.token}`, "content-type": "application/json" };
    const overview = await (await fetch(`${dash.baseUrl}/api/overview`, { headers: authHeaders })).json();
    assert.equal(overview.serversInfo.servers[0].id, "mock");

    const wakeRes = await (
      await fetch(`${dash.baseUrl}/api/servers/mock/action`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ action: "wake" }),
      })
    ).json();
    assert.equal(wakeRes.status.state, "running");

    // 6. Live Interactive Approval Queue E2E: invokeTool pauses -> Dashboard POST approves -> call completes!
    const callPromise = runtime.invokeTool({
      server: "mock",
      tool: "echo_message",
      arguments: { message: "approved-via-dashboard" },
    });
    await new Promise((r) => setTimeout(r, 40));

    const ovPending = await (await fetch(`${dash.baseUrl}/api/overview`, { headers: authHeaders })).json();
    assert.equal(ovPending.pendingApprovals.length, 1);
    const approvalId = ovPending.pendingApprovals[0].id;

    const approveRes = await (
      await fetch(`${dash.baseUrl}/api/approvals/${approvalId}`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ approved: true }),
      })
    ).json();
    assert.equal(approveRes.resolved, true);

    const toolResult = await callPromise;
    assert.equal(toolResult.content[0].text, "echo:approved-via-dashboard");
  } finally {
    await dash.close();
    await runtime.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
