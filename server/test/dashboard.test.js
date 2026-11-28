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

function openSseStream(port, headers) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method: "GET", path: "/api/events", headers }, (res) => {
      const events = [];
      let buf = "";
      res.on("data", (c) => {
        buf += c.toString("utf8");
        if (buf.includes("event: connected")) {
          events.push(buf);
          resolve({ req, res, getBuffer: () => buf });
        }
      });
    });
    req.on("error", reject);
    req.end();
  });
}

test("Control Center Dashboard enforces 127.0.0.1 auth, Host/Origin/CSRF/nonce CSP, one-time login codes, malformed cookie resilience, SSE live stream, server controls, and Approval Queue", async () => {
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
  let sseConn = null;

  try {
    // 1. Unauthenticated API rejected with 401
    assert.equal((await fetch(`${dash.baseUrl}/api/overview`)).status, 401);

    // 2. DNS-rebinding evil Host header rejected with 403
    const evilHost = await rawHttpRequest({
      port: dash.port,
      reqPath: "/api/overview",
      headers: { Host: "evil.attacker.com", Authorization: `Bearer ${dash.token}` },
    });
    assert.equal(evilHost.status, 403);

    // 3. Cross-origin CSRF POST rejected with 403
    const csrfOrigin = await rawHttpRequest({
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
    assert.equal(csrfOrigin.status, 403);

    // 4. Single-use login code works ONCE, sets HttpOnly SameSite=Strict cookie, then rejects replay!
    const login = dash.mintLoginCode();
    const loginRes1 = await rawHttpRequest({
      port: dash.port,
      reqPath: `/?code=${login.code}`,
      headers: { Host: `127.0.0.1:${dash.port}` },
    });
    assert.equal(loginRes1.status, 302);
    const cookieHeader = String(loginRes1.headers["set-cookie"]?.[0] || "");
    assert.ok(cookieHeader.includes("HttpOnly") && cookieHeader.includes("SameSite=Strict"));
    const sessionCookie = cookieHeader.split(";")[0];

    const loginReplay = await rawHttpRequest({
      port: dash.port,
      reqPath: `/?code=${login.code}`,
      headers: { Host: `127.0.0.1:${dash.port}` },
    });
    assert.equal(loginReplay.status, 401, "One-time login code must reject replay");

    // 5. HTML render includes per-request CSP script nonce (no unsafe-inline script) & survives foreign malformed %ZZ cookie!
    const htmlRes = await rawHttpRequest({
      port: dash.port,
      reqPath: "/",
      headers: { Host: `127.0.0.1:${dash.port}`, Cookie: `foreign=%ZZbad; ${sessionCookie}` },
    });
    assert.equal(htmlRes.status, 200);
    assert.ok(htmlRes.body.includes("mcproute Control Center"));
    assert.match(String(htmlRes.headers["content-security-policy"]), /script-src 'nonce-/);
    assert.ok(!String(htmlRes.headers["content-security-policy"]).includes("script-src 'unsafe-inline'"));

    // 6. Cookie-authenticated POST without X-Mcproute-Csrf or Origin is rejected with 403 (cross-port cookie defense!)
    const cookieNoCsrf = await rawHttpRequest({
      port: dash.port,
      method: "POST",
      reqPath: "/api/sleep-all",
      headers: {
        Host: `127.0.0.1:${dash.port}`,
        Origin: `http://127.0.0.1:${dash.port}`,
        Cookie: sessionCookie,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    assert.equal(cookieNoCsrf.status, 403);

    // Cookie-authenticated POST WITH valid Origin + X-Mcproute-Csrf + JSON succeeds!
    const cookieWithCsrf = await rawHttpRequest({
      port: dash.port,
      method: "POST",
      reqPath: "/api/sleep-all",
      headers: {
        Host: `127.0.0.1:${dash.port}`,
        Origin: `http://127.0.0.1:${dash.port}`,
        Cookie: sessionCookie,
        "X-Mcproute-Csrf": dash.csrfToken,
        "Content-Type": "application/json",
      },
      body: "{}",
    });
    assert.equal(cookieWithCsrf.status, 200);

    // 7. When NO SSE browser tab is connected, askTools fails fast (no 60s hang!)
    const noViewerRes = await runtime.invokeTool({
      server: "mock",
      tool: "echo_message",
      arguments: { message: "headless" },
    });
    assert.equal(noViewerRes.isError, true);
    assert.equal(JSON.parse(noViewerRes.content[0].text).decidedBy, "no_approval_channel");

    // 8. Open real SSE stream -> activates live approval queue -> Dashboard approves -> tool completes & SSE receives events!
    const authHeaders = { Authorization: `Bearer ${dash.token}`, "content-type": "application/json" };
    sseConn = await openSseStream(dash.port, { Host: `127.0.0.1:${dash.port}`, Authorization: `Bearer ${dash.token}` });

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
    assert.ok(sseConn.getBuffer().includes("event: approval"));
    assert.ok(sseConn.getBuffer().includes("event: audit"));

    // 9. toggle_readonly & toggle_enabled (disabling also unpins!) + 400 on bad JSON + 413 on oversized body
    await fetch(`${dash.baseUrl}/api/pins`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ action: "pin", server: "mock", tool: "echo_message" }),
    });
    assert.equal(runtime.pinManager.listPinned().length, 1);

    await fetch(`${dash.baseUrl}/api/servers/mock/action`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ action: "toggle_enabled" }),
    });
    assert.equal(runtime.pinManager.listPinned().length, 0, "Disabling server via dashboard must unpin its tools");

    const badJson = await fetch(`${dash.baseUrl}/api/pins`, { method: "POST", headers: authHeaders, body: "{broken" });
    assert.equal(badJson.status, 400);

    const tooLarge = await fetch(`${dash.baseUrl}/api/pins`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ data: "A".repeat(300 * 1024) }),
    });
    assert.equal(tooLarge.status, 413);
  } finally {
    sseConn?.req?.destroy();
    await dash.close();
    await runtime.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
