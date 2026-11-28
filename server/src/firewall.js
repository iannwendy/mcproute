import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scrubSecretValues } from "./audit.js";

function safeSlug(str) {
  return String(str || "unknown")
    .replace(/[^a-zA-Z0-9_-]+/g, "_")
    .slice(0, 40);
}

function pruneSpillDir(spillDir, maxFiles, maxAgeHours = 24, keepPath = null) {
  try {
    const now = Date.now();
    const maxAgeMs = maxAgeHours > 0 ? maxAgeHours * 3600 * 1000 : 0;
    const entries = fs
      .readdirSync(spillDir, { withFileTypes: true })
      .filter((e) => e.isFile() && e.name.endsWith(".txt"))
      .map((e) => {
        const full = path.join(spillDir, e.name);
        return { full, name: e.name, mtimeMs: fs.statSync(full).mtimeMs };
      })
      .sort((a, b) => b.mtimeMs - a.mtimeMs || b.name.localeCompare(a.name));

    let kept = 0;
    for (const item of entries) {
      if (keepPath && item.full === keepPath) {
        kept += 1;
        continue;
      }
      const tooOld = maxAgeMs > 0 && now - item.mtimeMs > maxAgeMs;
      const overCap = maxFiles > 0 && kept >= maxFiles;
      if (tooOld || overCap) {
        try {
          fs.unlinkSync(item.full);
        } catch {
          // ignore race
        }
      } else {
        kept += 1;
      }
    }
  } catch {
    // ignore
  }
}

function ensureSecureSpillDir(spillDir) {
  fs.mkdirSync(spillDir, { recursive: true, mode: 0o700 });
  const stat = fs.lstatSync(spillDir);
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error(`Unsafe spillDir "${spillDir}": must be a real directory, not a symlink.`);
  }
  if (typeof process.getuid === "function" && stat.uid !== process.getuid()) {
    throw new Error(`Unsafe spillDir "${spillDir}": not owned by current user.`);
  }
  try {
    fs.chmodSync(spillDir, 0o700);
  } catch {
    // checked below
  }
  const checked = fs.lstatSync(spillDir);
  if (process.platform !== "win32" && (checked.mode & 0o077) !== 0) {
    throw new Error(`Unsafe spillDir "${spillDir}": group/world permissions must be 0700.`);
  }
}

function sliceHeadByLinesAndChars(text, maxChars, maxLines) {
  const byChars = text.slice(0, maxChars);
  const lines = byChars.split(/\r?\n/);
  if (lines.length <= maxLines) return byChars;
  return lines.slice(0, maxLines).join("\n");
}

function sliceTailByLinesAndChars(text, maxChars, maxLines) {
  const byChars = text.slice(Math.max(0, text.length - maxChars));
  const lines = byChars.split(/\r?\n/);
  if (lines.length <= maxLines) return byChars;
  return lines.slice(-maxLines).join("\n");
}

/**
 * Context Firewall: protects the agent's context window from massive MCP outputs
 * by spilling full text/resource payloads to a 0600 file (scrubbed by default)
 * and returning a concise head+tail preview. Never fails a succeeded tool call if disk write fails.
 */
export function applyOutputGuard(
  result,
  { serverId, toolName, config = {}, rawOutput = false, maxOutputChars = null, audit = null } = {}
) {
  if (!result || rawOutput || config.enabled === false) {
    return { result, spilled: false };
  }
  const content = Array.isArray(result.content) ? result.content : [];
  const textParts = [];
  const preservedNonText = [];

  for (const block of content) {
    if (block && block.type === "text" && typeof block.text === "string") {
      textParts.push(block.text);
    } else if (block && block.type === "resource" && typeof block.resource?.text === "string") {
      textParts.push(`[Resource ${block.resource.uri || ""}]\n${block.resource.text}`);
    } else {
      preservedNonText.push(block);
    }
  }

  if (textParts.length === 0) {
    return { result, spilled: false };
  }

  const combinedRaw = textParts.join("\n\n");
  const totalChars = combinedRaw.length;
  const totalLines = combinedRaw.split(/\r?\n/).length;

  const hasExplicitCharLimit = typeof maxOutputChars === "number" && maxOutputChars > 0;
  const maxChars = hasExplicitCharLimit ? maxOutputChars : (config.maxChars || 16000);
  const maxLines = hasExplicitCharLimit ? Math.max(config.maxLines || 300, Math.ceil(maxChars / 20)) : (config.maxLines || 300);

  if (totalChars <= maxChars && totalLines <= maxLines) {
    return { result, spilled: false };
  }

  const headCharBudget = Math.min(config.previewHeadChars ?? 4000, Math.floor(maxChars * 0.65));
  const tailCharBudget = Math.min(config.previewTailChars ?? 1500, Math.floor(maxChars * 0.25));
  const headLineBudget = Math.max(20, Math.floor(maxLines * 0.45));
  const tailLineBudget = Math.max(10, Math.floor(maxLines * 0.2));

  const head = sliceHeadByLinesAndChars(combinedRaw, headCharBudget, headLineBudget);
  const tail =
    totalChars > head.length + tailCharBudget
      ? sliceTailByLinesAndChars(combinedRaw, tailCharBudget, tailLineBudget)
      : "";
  const omittedChars = Math.max(0, totalChars - head.length - tail.length);

  // Avoid inflating tiny multi-line outputs when nothing is actually omitted
  if (omittedChars === 0 && totalChars <= 2000) {
    return { result, spilled: false };
  }

  const spillDir = config.spillDir || path.join(os.homedir(), ".mcproute", "spill");
  const spillPayload = config.scrubSecrets === false ? combinedRaw : scrubSecretValues(combinedRaw);
  let spillPath = null;
  let writeWarning = null;

  try {
    ensureSecureSpillDir(spillDir);
    const ts = new Date().toISOString().replace(/[:.]/g, "-");
    const rand = crypto.randomBytes(8).toString("hex");
    const filename = `${ts}-${safeSlug(serverId)}-${safeSlug(toolName)}-${rand}.txt`;
    spillPath = path.join(spillDir, filename);
    fs.writeFileSync(spillPath, spillPayload, { mode: 0o600, flag: "wx" });
    pruneSpillDir(spillDir, config.maxSpillFiles ?? 100, config.maxSpillAgeHours ?? 24, spillPath);
  } catch (err) {
    spillPath = null;
    writeWarning = `Spill file write skipped (${err?.message || err}); returning truncated inline preview.`;
  }

  const noticeLines = [
    "",
    "--- [mcproute Context Firewall] ---",
    `Full output (${totalChars.toLocaleString()} chars, ${totalLines.toLocaleString()} lines; ~${Math.ceil(totalChars / 4).toLocaleString()} tokens) exceeded guard limit.`,
  ];
  if (spillPath) {
    noticeLines.push(`Saved full output to: ${spillPath}`);
    noticeLines.push(`Omitted ${omittedChars.toLocaleString()} middle chars. Use read_file(StartLine/EndLine) or grep on the spill path, or re-call with rawOutput: true.`);
  } else {
    noticeLines.push(writeWarning);
  }
  noticeLines.push("-----------------------------------", "");

  const notice = noticeLines.join("\n");
  const previewText = tail ? `${head}\n${notice}\n${tail}` : `${head}\n${notice}`;

  const { structuredContent: _droppedStructured, ...restResult } = result;
  const guardedResult = {
    ...restResult,
    content: [{ type: "text", text: previewText }, ...preservedNonText],
  };

  audit?.log("output_spilled", {
    server: serverId,
    tool: toolName,
    totalChars,
    totalLines,
    savedTokensEstimate: Math.ceil(omittedChars / 4),
    ...(spillPath ? { spillPath } : { writeWarning }),
  });

  return {
    result: guardedResult,
    spilled: true,
    spillPath,
    totalChars,
    totalLines,
  };
}
