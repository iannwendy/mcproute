import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scrubSecretValues } from "./audit.js";
import { migrateDirectMcp } from "./onboarding.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_HTML_PATH = path.join(__dirname, "ui", "index.html");
const MAX_BODY_BYTES = 256 * 1024;
const MAX_SSE_CLIENTS = 16;
const MAX_SSE_BACKPRESSURE_BYTES = 512 * 1024;
const COOKIE_NAME = "mcproute_session";
const LOGIN_CODE_TTL_MS = 30_000;
const MIGRATION_CACHE_TTL_MS = 30_000;

function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || !a || !b) return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function safeDecode(str, fallbackRaw = false) {
  try {
    return { ok: true, value: decodeURIComponent(str) };
  } catch {
    return fallbackRaw ? { ok: true, value: str } : { ok: false, value: "" };
  }
}

function parseCookies(header) {
  const out = {};
  if (!header || typeof header !== "string") return out;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k) out[k] = safeDecode(v, true).value;
  }
  return out;
}

function setSecurityHeaders(res, cspNonce = null) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  const scriptPolicy = cspNonce ? `'nonce-${cspNonce}'` : "'none'";
  res.setHeader(
    "Content-Security-Policy",
    `default-src 'self'; style-src 'unsafe-inline'; script-src ${scriptPolicy}; connect-src 'self'; img-src 'self' data:`
  );
}

function sendJson(res, status, data) {
  setSecurityHeaders(res);
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const contentLen = Number(req.headers["content-length"]);
    if (Number.isFinite(contentLen) && contentLen > MAX_BODY_BYTES) {
      req.resume();
      return reject(Object.assign(new Error("Payload too large"), { statusCode: 413 }));
    }
    let bytes = 0;
    let rejected = false;
    const chunks = [];
    req.on("data", (chunk) => {
      if (rejected) return;
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        rejected = true;
        chunks.length = 0;
        reject(Object.assign(new Error("Payload too large"), { statusCode: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (rejected) return;
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(Object.assign(new Error("Invalid JSON body"), { statusCode: 400 }));
      }
    });
    req.on("error", (err) => {
      if (!rejected) reject(err);
    });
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

function isAllowedOrigin(originHeader, actualPort, { required = false } = {}) {
  if (!originHeader) return !required;
  const normalized = originHeader.trim().toLowerCase();
  return (
    normalized === `http://127.0.0.1:${actualPort}` ||
    normalized === `http://localhost:${actualPort}` ||
    normalized === `http://[::1]:${actualPort}`
  );
}

/**
 * Local Control Center Web Dashboard:
 * - Strictly bound to 127.0.0.1 with Host anti-DNS-rebinding & Origin/CSRF guards
 * - Decoupled random session token + separate per-origin CSRF token + 30s single-use login codes
 * - Per-request CSP script nonce (no unsafe-inline scripts!)
 * - Dynamic ApprovalManager listener: only active while >= 1 SSE browser tab is open
 */
export async function startDashboard({ runtime, port = 4319, authToken = null, migrationAuditFn = null } = {}) {
  const token = authToken || crypto.randomBytes(24).toString("hex");
  const csrfToken = crypto.randomBytes(24).toString("hex");
  const loginCodes = new Map(); // code -> expiresAt
  const sseClients = new Map(); // res -> { res, heartbeat }

  let unsubApprovals = null;
  let migrationCache = { ts: 0, data: null };

  const syncApprovalSubscription = () => {
    if (sseClients.size > 0 && !unsubApprovals) {
      unsubApprovals = runtime.approvals.subscribe((ev) => sendSse("approval", ev));
    } else if (sseClients.size === 0 && unsubApprovals) {
      unsubApprovals();
      unsubApprovals = null;
    }
  };

  const dropSseClient = (res) => {
    const entry = sseClients.get(res);
    if (!entry) return;
    clearInterval(entry.heartbeat);
    sseClients.delete(res);
    try {
      res.end();
    } catch {
      // ignore
    }
    syncApprovalSubscription();
  };

  const sendSse = (eventName, payload) => {
    const frame = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const [res] of [...sseClients.entries()]) {
      if (res.destroyed || res.writableEnded || res.writableLength > MAX_SSE_BACKPRESSURE_BYTES) {
        dropSseClient(res);
        continue;
      }
      try {
        res.write(frame);
      } catch {
        dropSseClient(res);
      }
    }
  };

  const unsubAudit = runtime.audit.subscribe((rec) => sendSse("audit", rec));
  const unsubPool = runtime.pool.subscribe((ev) => sendSse("server_state", ev));
  const unsubPins = runtime.pinManager.subscribe((ev) => sendSse("pins", ev));

  let actualPort = port;

  const mintLoginCode = () => {
    const now = Date.now();
    for (const [c, exp] of loginCodes.entries()) {
      if (exp <= now) loginCodes.delete(c);
    }
    if (loginCodes.size >= 20) {
      const oldest = loginCodes.keys().next().value;
      if (oldest) loginCodes.delete(oldest);
    }
    const code = crypto.randomBytes(18).toString("hex");
    loginCodes.set(code, now + LOGIN_CODE_TTL_MS);
    return {
      code,
      loginUrl: `http://127.0.0.1:${actualPort}/?code=${code}`,
      expiresInSec: Math.round(LOGIN_CODE_TTL_MS / 1000),
    };
  };

  const consumeLoginCode = (provided) => {
    const now = Date.now();
    for (const [code, exp] of loginCodes.entries()) {
      if (exp <= now) {
        loginCodes.delete(code);
        continue;
      }
      if (timingSafeEqualStr(provided, code)) {
        loginCodes.delete(code);
        return true;
      }
    }
    return false;
  };

  const getAuthMode = (req) => {
    const authHeader = req.headers.authorization || "";
    if (authHeader.startsWith("Bearer ")) {
      if (timingSafeEqualStr(authHeader.slice(7).trim(), token)) return "bearer";
    }
    const cookies = parseCookies(req.headers.cookie || "");
    if (cookies[COOKIE_NAME] && timingSafeEqualStr(cookies[COOKIE_NAME], token)) {
      return "cookie";
    }
    return null;
  };

  const getMigrationAudit = (force = false) => {
    if (typeof migrationAuditFn !== "function") return null;
    const now = Date.now();
    if (!force && migrationCache.data && now - migrationCache.ts < MIGRATION_CACHE_TTL_MS) {
      return migrationCache.data;
    }
    try {
      const data = migrationAuditFn();
      migrationCache = { ts: now, data };
      return data;
    } catch {
      return null;
    }
  };

  const httpServer = http.createServer(async (req, res) => {
    try {
      if (!isAllowedHost(req.headers.host, actualPort)) {
        return sendJson(res, 403, { error: "FORBIDDEN_HOST" });
      }

      let urlObj;
      try {
        urlObj = new URL(req.url || "/", `http://127.0.0.1:${actualPort}`);
      } catch {
        return sendJson(res, 400, { error: "INVALID_URL" });
      }
      const pathname = urlObj.pathname;
      const method = (req.method || "GET").toUpperCase();

      // 1. Login exchange via /?code=<one-time> OR /?token=<bearer> -> set HttpOnly SameSite=Strict cookie & redirect
      if (method === "GET" && pathname === "/") {
        const queryCode = urlObj.searchParams.get("code");
        const queryToken = urlObj.searchParams.get("token");
        if (queryCode || queryToken) {
          const ok = queryCode ? consumeLoginCode(queryCode) : timingSafeEqualStr(queryToken, token);
          if (!ok) {
            return sendJson(res, 401, { error: "INVALID_OR_EXPIRED_LOGIN" });
          }
          setSecurityHeaders(res);
          res.writeHead(302, {
            Location: "/",
            "Set-Cookie": `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/`,
          });
          res.end();
          return;
        }
        if (!getAuthMode(req)) {
          setSecurityHeaders(res);
          res.writeHead(401, { "content-type": "text/plain; charset=utf-8" });
          res.end("Unauthorized. Open the login URL printed by `mcproute dashboard`.");
          return;
        }
        const nonce = crypto.randomBytes(16).toString("base64");
        const html = fs
          .readFileSync(UI_HTML_PATH, "utf8")
          .replaceAll("__CSP_NONCE__", nonce)
          .replaceAll("__CSRF_TOKEN__", csrfToken);
        setSecurityHeaders(res, nonce);
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end(html);
        return;
      }

      // 2. Authenticated /api/* routes
      if (pathname.startsWith("/api/")) {
        const authMode = getAuthMode(req);
        if (!authMode) {
          return sendJson(res, 401, { error: "UNAUTHORIZED" });
        }

        // Strict CSRF + Origin + Content-Type checks on mutating requests!
        if (method !== "GET" && method !== "HEAD") {
          const fetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
          if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
            return sendJson(res, 403, { error: "FORBIDDEN_FETCH_SITE" });
          }
          const originRequired = authMode === "cookie";
          if (!isAllowedOrigin(req.headers.origin, actualPort, { required: originRequired })) {
            return sendJson(res, 403, { error: "FORBIDDEN_ORIGIN" });
          }
          if (authMode === "cookie") {
            const providedCsrf = req.headers["x-mcproute-csrf"];
            if (!timingSafeEqualStr(String(providedCsrf || ""), csrfToken)) {
              return sendJson(res, 403, { error: "INVALID_CSRF_TOKEN" });
            }
            const ct = String(req.headers["content-type"] || "").toLowerCase();
            if (!ct.startsWith("application/json")) {
              return sendJson(res, 415, { error: "UNSUPPORTED_MEDIA_TYPE" });
            }
          }
        }

        if (method === "GET" && pathname === "/api/events") {
          if (sseClients.size >= MAX_SSE_CLIENTS) {
            return sendJson(res, 429, { error: "TOO_MANY_SSE_CLIENTS" });
          }
          setSecurityHeaders(res);
          res.writeHead(200, {
            "content-type": "text/event-stream; charset=utf-8",
            "cache-control": "no-cache, no-transform",
            connection: "keep-alive",
          });
          res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, ts: new Date().toISOString() })}\n\n`);
          const heartbeat = setInterval(() => {
            if (res.destroyed || res.writableEnded) {
              dropSseClient(res);
              return;
            }
            try {
              res.write(": ping\n\n");
            } catch {
              dropSseClient(res);
            }
          }, 20_000);
          heartbeat.unref?.();
          sseClients.set(res, { res, heartbeat });
          syncApprovalSubscription();
          req.on("close", () => dropSseClient(res));
          res.on("close", () => dropSseClient(res));
          return;
        }

        if (method === "GET" && pathname === "/api/overview") {
          const [serversInfo, metricsInfo, profilesInfo] = await Promise.all([
            runtime.actions.listServers({ includeDisabled: true, includeProcessMetrics: true }),
            runtime.actions.manageServer({ action: "metrics" }, { trustedCaller: true }),
            runtime.actions.manageServer({ action: "list_profiles" }, { trustedCaller: true }),
          ]);
          const recentAudit = runtime.audit.getRecentEvents(80);
          const skillsCount = runtime.skills.getSkills(false).length;
          const migrationAudit = getMigrationAudit(false);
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
          const dec = safeDecode(stderrMatch[1]);
          if (!dec.ok) return sendJson(res, 400, { error: "INVALID_SERVER_ID" });
          const result = await runtime.actions.manageServer(
            { action: "stderr_tail", server: dec.value },
            { trustedCaller: true }
          );
          return sendJson(res, result._isError ? 404 : 200, result);
        }

        const srvActionMatch = pathname.match(/^\/api\/servers\/([^/]+)\/action$/);
        if (method === "POST" && srvActionMatch) {
          const dec = safeDecode(srvActionMatch[1]);
          if (!dec.ok) return sendJson(res, 400, { error: "INVALID_SERVER_ID" });
          const id = dec.value;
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
              runtime.registryStore.saveRaw(raw);
              runtime.pool.clearMemoCache(id);
            } else {
              raw.servers[id].enabled = raw.servers[id].enabled === false ? true : false;
              runtime.registryStore.saveRaw(raw);
              await runtime.pool.reconcileWithRegistry();
              if (raw.servers[id].enabled === false) {
                runtime.pinManager.unpinServer(id);
                runtime.pool.clearMemoCache(id);
              }
            }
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
          const dec = safeDecode(profileMatch[1]);
          if (!dec.ok) return sendJson(res, 400, { error: "INVALID_PROFILE_NAME" });
          const body = await readJsonBody(req);
          const result = await runtime.actions.manageServer(
            { action: "set_profile", profile: dec.value, prewarm: Boolean(body.prewarm), persist: Boolean(body.persist) },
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
          const dec = safeDecode(approvalMatch[1]);
          if (!dec.ok) return sendJson(res, 400, { error: "INVALID_APPROVAL_ID" });
          const body = await readJsonBody(req);
          const resolved = runtime.approvals.resolve(dec.value, Boolean(body.approved), "dashboard");
          return sendJson(res, resolved ? 200 : 404, { resolved, id: dec.value, approved: Boolean(body.approved) });
        }

        if (method === "POST" && pathname === "/api/migrate") {
          const body = await readJsonBody(req);
          const currentAudit = getMigrationAudit(true);
          const target = currentAudit?.servers?.find(
            (s) => s.serverKey === body.serverKey && (!body.client || s.client === body.client)
          );
          if (!target) {
            return sendJson(res, 404, { error: `Migratable server "${body.serverKey}" not found.` });
          }
          const mig = migrateDirectMcp({
            configPath: target.configPath,
            serverKey: target.serverKey,
            clientName: target.client,
            registryStore: runtime.registryStore,
            audit: runtime.audit,
          });
          migrationCache = { ts: 0, data: null };
          return sendJson(res, 200, mig);
        }

        if (method === "POST" && pathname === "/api/sync") {
          const result = await runtime.actions.manageServer({ action: "sync_discovered" }, { trustedCaller: true });
          return sendJson(res, result._isError ? 400 : 200, result);
        }

        if (method === "POST" && pathname === "/api/probe-missing") {
          const result = await runtime.actions.manageServer({ action: "probe_missing" }, { trustedCaller: true });
          return sendJson(res, result._isError ? 400 : 200, result);
        }

        if (method === "POST" && pathname === "/api/sleep-all") {
          const result = await runtime.actions.manageServer({ action: "sleep", server: "all" }, { trustedCaller: true });
          return sendJson(res, result._isError ? 400 : 200, result);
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
    unsubPins();
    if (unsubApprovals) {
      unsubApprovals();
      unsubApprovals = null;
    }
    for (const [res] of [...sseClients.entries()]) {
      dropSseClient(res);
    }
    sseClients.clear();
    httpServer.closeAllConnections?.();
    await new Promise((resolve) => httpServer.close(() => resolve()));
  }

  return {
    port: actualPort,
    token,
    csrfToken,
    baseUrl,
    url: tokenizedUrl,
    mintLoginCode,
    close,
  };
}
