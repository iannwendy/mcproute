import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

function safeSlug(str) {
  return String(str || "unknown")
    .replace(/[^a-zA-Z0-9_-]+/g, "_")
    .slice(0, 40);
}

function pruneSpillDir(spillDir, maxFiles) {
  if (!maxFiles || maxFiles <= 0) return;
  try {
    const entries = fs
      .readdirSync(spillDir, { withFileTypes: true })
      .filter((e) => e.isFile() && e.name.endsWith(".txt"))
      .map((e) => {
        const full = path.join(spillDir, e.name);
        return { full, mtimeMs: fs.statSync(full).mtimeMs };
      })
      .sort((a, b) => b.mtimeMs - a.mtimeMs);

    for (const old of entries.slice(maxFiles)) {
      try {
        fs.unlinkSync(old.full);
      } catch {
        // ignore race
      }
    }
  } catch {
    // ignore
  }
}

/**
 * Context Firewall: protects the agent's context window from massive MCP outputs
 * (e.g. DOM dumps, network traces, decompiled binaries) by spilling the full body
 * to a 0600 file and returning a concise head+tail preview with exact file path.
 */
export function applyOutputGuard(
  result,
  { serverId, toolName, config = {}, rawOutput = false, maxOutputChars = null, audit = null } = {}
) {
  if (!result || rawOutput || config.enabled === false) {
    return { result, spilled: false };
  }
  const content = Array.isArray(result.content) ? result.content : [];
  const textBlocks = content.filter((b) => b && b.type === "text" && typeof b.text === "string");
  if (textBlocks.length === 0) {
    return { result, spilled: false };
  }

  const combinedText = textBlocks.map((b) => b.text).join("\n\n");
  const totalChars = combinedText.length;
  const totalLines = combinedText.split(/\r?\n/).length;

  const maxChars = maxOutputChars || config.maxChars || 16000;
  const maxLines = config.maxLines || 300;
  if (totalChars <= maxChars && totalLines <= maxLines) {
    return { result, spilled: false };
  }

  const spillDir = config.spillDir || path.join(os.homedir(), ".mcproute", "spill");
  fs.mkdirSync(spillDir, { recursive: true, mode: 0o700 });

  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  const rand = crypto.randomBytes(4).toString("hex");
  const filename = `${ts}-${safeSlug(serverId)}-${safeSlug(toolName)}-${rand}.txt`;
  const spillPath = path.join(spillDir, filename);

  fs.writeFileSync(spillPath, combinedText, { mode: 0o600 });
  pruneSpillDir(spillDir, config.maxSpillFiles ?? 100);

  const headLen = Math.min(config.previewHeadChars ?? 4000, Math.floor(maxChars * 0.65));
  const tailLen = Math.min(config.previewTailChars ?? 1500, Math.floor(maxChars * 0.25));
  const head = combinedText.slice(0, headLen);
  const tail = totalChars > headLen + tailLen ? combinedText.slice(totalChars - tailLen) : "";
  const omittedChars = Math.max(0, totalChars - head.length - tail.length);

  const notice = [
    "",
    `--- [mcproute Context Firewall] ---`,
    `Full output (${totalChars.toLocaleString()} chars, ${totalLines.toLocaleString()} lines; ~${Math.ceil(totalChars / 4).toLocaleString()} tokens) exceeded guard limit and was saved to:`,
    `  ${spillPath}`,
    `Omitted ${omittedChars.toLocaleString()} middle chars. Use read_file(StartLine/EndLine) or grep on the spill path, or re-call with rawOutput: true.`,
    `-----------------------------------`,
    "",
  ].join("\n");

  const previewText = tail ? `${head}\n${notice}\n${tail}` : `${head}\n${notice}`;

  const nonTextBlocks = content.filter((b) => !(b && b.type === "text" && typeof b.text === "string"));
  const guardedResult = {
    ...result,
    content: [{ type: "text", text: previewText }, ...nonTextBlocks],
  };

  audit?.log("output_spilled", {
    server: serverId,
    tool: toolName,
    totalChars,
    totalLines,
    savedTokensEstimate: Math.ceil(omittedChars / 4),
    spillPath,
  });

  return {
    result: guardedResult,
    spilled: true,
    spillPath,
    totalChars,
    totalLines,
  };
}
