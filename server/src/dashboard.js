import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scrubSecretValues } from "./audit.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_HTML_PATH = path.join(__dirname, "ui", "index.html");
const MAX_BODY_BYTES = 256 * 1024;
const COOKIE_NAME = "mcproute_session";

function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || !a || !b) return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function parseCookies(header) {
  const out = {};
  if (!header || typeof header !== "string") return out;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function setSecurityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:"
  );
}

function sendJson(res, status, data) {
  setSecurityHeaders(res);
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let bytes = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Payload too large"), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error("Invalid JSON body"), { statusCode: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function isAllowedHost(hostHeader, actualPort) {
  if (!hostHeader || typeof hostHeader !== "string") return false;
  const normalized = hostHeader.trim().toLowerCase();
  return (
    normalized === `127.0.0.1:${actualPort}` ||
    normalized === `localhost:${actualPort}` ||
    normalized === `[::1]:${actualPort}`
  );
}

function isAllowedOrigin(originHeader, actualPort) {
  if (!originHeader) return true; // Non-browser curl/API calls may omit Origin
  const normalized = originHeader.trim().toLowerCase();
  return (
    normalized === `http://127.0.0.1:${actualPort}` ||
    normalized === `http://localhost:${actualPort}`
  );
}

/**
 * Local Control Center Web Dashboard:
 * - Strictly bound to 127.0.0.1
 * - Host header validation (anti-DNS-rebinding) + Origin validation (anti-CSRF)
 * - Random session auth token via HttpOnly SameSite=Strict cookie or Bearer header
 * - Real-time SSE telemetry stream + interactive Approval Queue + live topology controls
 */
export async function startDashboard({ runtime, port = 4319, authToken = null, migrationAuditFn = null } = {}) {
  const token = authToken || crypto.randomBytes(24).toString("hex");
  const sseClients = new Set();

  const sendSse = (eventName, payload) => {
    const frame = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const res of sseClients) {
      try {
        res.write(frame);
      } catch {
        sseClients.delete(res);
      }
    }
  };

  // Subscribe to runtime events -> also activates live ApprovalManager queue!
  const unsubAudit = runtime.audit.subscribe((rec) => sendSse("audit", rec));
  const unsubPool = runtime.pool.subscribe((ev) => sendSse("server_state", ev));
  const unsubApprovals = runtime.approvals.subscribe((ev) => sendSse("approval", ev));
  const unsubPins = runtime.pinManager.subscribe((ev) => sendSse("pins", ev));

  let actualPort = port;

  const isAuthed = (req) => {
    const authHeader = req.headers.authorization || "";
    if (authHeader.startsWith("Bearer ")) {
      const provided = authHeader.slice(7).trim();
      if (timingSafeEqualStr(provided, token)) return true;
    }
    const cookies = parseCookies(req.headers.cookie || "");
    if (cookies[COOKIE_NAME] && timingSafeEqualStr(cookies[COOKIE_NAME], token)) {
      return true;
    }
    return false;
  };

  const httpServer = http.createServer(async (req, res) => {
    try {
      // 1. Anti-DNS-rebinding Host validation
      if (!isAllowedHost(req.headers.host, actualPort)) {
        return sendJson(res, 403, { error: "FORBIDDEN_HOST" });
      }

      const urlObj = new URL(req.url || "/", `http://127.0.0.1:${actualPort}`);
      const pathname = urlObj.pathname;
      const method = (req.method || "GET").toUpperCase();

      // 2. Anti-CSRF Origin validation on mutating requests
      if (method !== "GET" && method !== "HEAD" && !isAllowedOrigin(req.headers.origin, actualPort)) {
        return sendJson(res, 403, { error: "FORBIDDEN_ORIGIN" });
      }

      // 3. Initial login via /?token=<token> -> set HttpOnly SameSite=Strict cookie & strip token from URL
      if (method === "GET" && pathname === "/") {
        const queryToken = urlObj.searchParams.get("token");
        if (queryToken) {
          if (!timingSafeEqualStr(queryToken, token)) {
            return sendJson(res, 401, { error: "INVALID_TOKEN" });
          }
          setSecurityHeaders(res);
          res.writeHead(302, {
            Location: "/",
            "Set-Cookie": `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/`,
          });
          res.end();
          return;
        }
        if (!isAuthed(req)) {
          setSecurityHeaders(res);
          res.writeHead(401, { "content-type": "text/plain; charset=utf-8" });
          res.end("Unauthorized. Open the tokenized dashboard URL printed by `mcproute dashboard`.");
          return;
        }
        const html = fs.readFileSync(UI_HTML_PATH, "utf8");
        setSecurityHeaders(res);
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end(html);
        return;
      }

      // 4. Require authentication on all /api/* routes
      if (pathname.startsWith("/api/")) {
        if (!isAuthed(req)) {
          return sendJson(res, 401, { error: "UNAUTHORIZED" });
        }

        if (method === "GET" && pathname === "/api/events") {
          setSecurityHeaders(res);
          res.writeHead(200, {
            "content-type": "text/event-stream; charset=utf-8",
            "cache-control": "no-cache, no-transform",
            connection: "keep-alive",
          });
          res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, ts: new Date().toISOString() })}\n\n`);
          sseClients.add(res);
          const heartbeat = setInterval(() => {
            try {
              res.write(": ping\n\n");
            } catch {
              clearInterval(heartbeat);
              sseClients.delete(res);
            }
          }, 20_000);
          heartbeat.unref?.();
          req.on("close", () => {
            clearInterval(heartbeat);
            sseClients.delete(res);
          });
          return;
        }

        if (method === "GET" && pathname === "/api/overview") {
          const [serversInfo, metricsInfo, profilesInfo] = await Promise.all([
            runtime.actions.listServers({ includeDisabled: true, includeProcessMetrics: true }),
            runtime.actions.manageServer({ action: "metrics" }, { trustedCaller: true }),
            runtime.actions.manageServer({ action: "list_profiles" }, { trustedCaller: true }),
          ]);
          const recentAudit = runtime.audit.readEvents({ limit: 80 });
          const skillsCount = runtime.skills.getSkills(false).length;
          const migrationAudit = typeof migrationAuditFn === "function" ? migrationAuditFn() : null;
          return sendJson(res, 200, {
            serversInfo,
            metrics: metricsInfo,
            profiles: profilesInfo,
            pendingApprovals: runtime.approvals.listPending(),
            recentAudit,
            skillsCount,
            migrationAudit,
          });
        }

        if (method === "GET" && pathname === "/api/search") {
          const q = urlObj.searchParams.get("q") || "";
          const mode = urlObj.searchParams.get("mode") === "bm25" ? "bm25" : "hybrid";
          const includeSchema = urlObj.searchParams.get("includeSchema") === "1";
          const includeSkills = urlObj.searchParams.get("includeSkills") !== "0";
          const result = await runtime.actions.searchTools({
            query: q,
            mode,
            includeSchema,
            includeSkills,
            limit: 12,
          });
          return sendJson(res, 200, result);
        }

        const stderrMatch = pathname.match(/^\/api\/servers\/([^/]+)\/stderr$/);
        if (method === "GET" && stderrMatch) {
          const id = decodeURIComponent(stderrMatch[1]);
          const result = await runtime.actions.manageServer(
            { action: "stderr_tail", server: id },
            { trustedCaller: true }
          );
          return sendJson(res, result._isError ? 404 : 200, result);
        }

        const srvActionMatch = pathname.match(/^\/api\/servers\/([^/]+)\/action$/);
        if (method === "POST" && srvActionMatch) {
          const id = decodeURIComponent(srvActionMatch[1]);
          const body = await readJsonBody(req);
          const action = String(body.action || "");

          if (action === "toggle_readonly" || action === "toggle_enabled") {
            const raw = runtime.registryStore.getRaw();
            if (!raw.servers || !Object.prototype.hasOwnProperty.call(raw.servers, id)) {
              return sendJson(res, 404, { error: `Unknown server "${id}"` });
            }
            if (action === "toggle_readonly") {
              raw.servers[id].policy = raw.servers[id].policy || {};
              raw.servers[id].policy.readOnly = !raw.servers[id].policy.readOnly;
            } else {
              raw.servers[id].enabled = raw.servers[id].enabled === false ? true : false;
            }
            runtime.registryStore.saveRaw(raw);
            await runtime.pool.reconcileWithRegistry();
            runtime.audit.log("dashboard_server_updated", { server: id, action });
            return sendJson(res, 200, { ok: true, status: runtime.pool.getServerStatus(id) });
          }

          if (action === "probe") {
            const resProbe = await runtime.actions.manageServer(
              { action: "probe_missing", server: id },
              { trustedCaller: true }
            );
            return sendJson(res, resProbe._isError ? 400 : 200, resProbe);
          }

          if (!["wake", "sleep", "clear_cache", "refresh_catalog"].includes(action)) {
            return sendJson(res, 400, { error: `Unsupported server action "${action}"` });
          }
          const result = await runtime.actions.manageServer(
            { action, server: id, live: Boolean(body.live) },
            { trustedCaller: true }
          );
          return sendJson(res, result._isError ? 400 : 200, result);
        }

        const profileMatch = pathname.match(/^\/api\/profiles\/([^/]+)$/);
        if (method === "POST" && profileMatch) {
          const name = decodeURIComponent(profileMatch[1]);
          const body = await readJsonBody(req);
          const result = await runtime.actions.manageServer(
            { action: "set_profile", profile: name, prewarm: Boolean(body.prewarm), persist: Boolean(body.persist) },
            { trustedCaller: true }
          );
          return sendJson(res, result._isError ? 400 : 200, result);
        }

        if (method === "POST" && pathname === "/api/pins") {
          const body = await readJsonBody(req);
          const act = body.action === "unpin" ? "unpin_tool" : "pin_tool";
          const result = await runtime.actions.manageServer(
            { action: act, server: body.server, tool: body.tool },
            { trustedCaller: true }
          );
          return sendJson(res, result._isError ? 400 : 200, result);
        }

        const approvalMatch = pathname.match(/^\/api\/approvals\/([^/]+)$/);
        if (method === "POST" && approvalMatch) {
          const id = decodeURIComponent(approvalMatch[1]);
          const body = await readJsonBody(req);
          const resolved = runtime.approvals.resolve(id, Boolean(body.approved), "dashboard");
          return sendJson(res, resolved ? 200 : 404, { resolved, id, approved: Boolean(body.approved) });
        }

        if (method === "POST" && pathname === "/api/sync") {
          const result = await runtime.actions.manageServer({ action: "sync_discovered" }, { trustedCaller: true });
          return sendJson(res, 200, result);
        }

        if (method === "POST" && pathname === "/api/probe-missing") {
          const result = await runtime.actions.manageServer({ action: "probe_missing" }, { trustedCaller: true });
          return sendJson(res, 200, result);
        }

        if (method === "POST" && pathname === "/api/sleep-all") {
          const result = await runtime.actions.manageServer({ action: "sleep", server: "all" }, { trustedCaller: true });
          return sendJson(res, 200, result);
        }

        return sendJson(res, 404, { error: "NOT_FOUND" });
      }

      return sendJson(res, 404, { error: "NOT_FOUND" });
    } catch (err) {
      const status = err?.statusCode || 500;
      return sendJson(res, status, { error: scrubSecretValues(err?.message || String(err)) });
    }
  });

  await new Promise((resolve, reject) => {
    httpServer.once("error", reject);
    httpServer.listen(port, "127.0.0.1", () => {
      httpServer.off("error", reject);
      const addr = httpServer.address();
      actualPort = typeof addr === "object" && addr ? addr.port : port;
      resolve();
    });
  });

  const baseUrl = `http://127.0.0.1:${actualPort}`;
  const tokenizedUrl = `${baseUrl}/?token=${token}`;

  async function close() {
    unsubAudit();
    unsubPool();
    unsubApprovals();
    unsubPins();
    for (const res of sseClients) {
      try {
        res.end();
      } catch {
        // ignore
      }
    }
    sseClients.clear();
    await new Promise((resolve) => httpServer.close(() => resolve()));
  }

  return {
    port: actualPort,
    token,
    baseUrl,
    url: tokenizedUrl,
    close,
  };
}
