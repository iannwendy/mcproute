const FORBIDDEN_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);
const MAX_INTERP_DEPTH = 10;
const MAX_INTERP_STR_LEN = 256 * 1024;

function sanitizeObject(val, depth = 0) {
  if (depth > MAX_INTERP_DEPTH || val === null || val === undefined || typeof val !== "object") {
    return val;
  }
  if (Array.isArray(val)) return val.map((item) => sanitizeObject(item, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(val)) {
    if (FORBIDDEN_SEGMENTS.has(k)) continue;
    out[k] = sanitizeObject(v, depth + 1);
  }
  return out;
}

function resolvePath(root, dottedPath) {
  const segments = String(dottedPath || "").split(".").filter(Boolean);
  let cur = root;
  for (const seg of segments) {
    if (FORBIDDEN_SEGMENTS.has(seg)) return undefined;
    if (cur === null || cur === undefined || typeof cur !== "object") return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, seg)) return undefined;
    cur = cur[seg];
  }
  return cur;
}

export function interpolateTemplate(value, context, depth = 0) {
  if (depth > MAX_INTERP_DEPTH) {
    throw new Error(`Template interpolation exceeded max nesting depth (${MAX_INTERP_DEPTH}).`);
  }
  if (typeof value === "string") {
    const exactMatch = value.match(/^\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}$/);
    if (exactMatch) {
      const resolved = resolvePath(context, exactMatch[1]);
      if (resolved === undefined) return value;
      const cloned = typeof resolved === "object" && resolved !== null ? sanitizeObject(structuredClone(resolved)) : resolved;
      if (typeof cloned === "string" && cloned.length > MAX_INTERP_STR_LEN) {
        throw new Error(`Interpolated string exceeded max length (${MAX_INTERP_STR_LEN} chars).`);
      }
      return cloned;
    }
    let outLen = 0;
    return value.replace(/\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}/g, (_full, expr) => {
      const resolved = resolvePath(context, expr);
      if (resolved === undefined || resolved === null) return "";
      const piece = typeof resolved === "object" ? JSON.stringify(resolved) : String(resolved);
      outLen += piece.length;
      if (outLen > MAX_INTERP_STR_LEN) {
        throw new Error(`Interpolated string exceeded max length (${MAX_INTERP_STR_LEN} chars).`);
      }
      return piece;
    });
  }
  if (Array.isArray(value)) {
    return value.map((item) => interpolateTemplate(item, context, depth + 1));
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_SEGMENTS.has(k)) continue;
      out[k] = interpolateTemplate(v, context, depth + 1);
    }
    return out;
  }
  return value;
}

function extractStepOutput(mcpResult) {
  const blocks = Array.isArray(mcpResult?.content) ? mcpResult.content : [];
  const texts = [];
  const nonTextBlocks = [];
  for (const b of blocks) {
    if (b && b.type === "text" && typeof b.text === "string") {
      texts.push(b.text);
    } else if (b) {
      nonTextBlocks.push(b);
    }
  }
  const text = texts.join("\n");
  let json = null;
  if (mcpResult?.structuredContent !== undefined) {
    json = sanitizeObject(mcpResult.structuredContent);
  } else {
    try {
      json = sanitizeObject(JSON.parse(text));
    } catch {
      json = null;
    }
  }
  return { text, json, nonTextBlocks, isError: Boolean(mcpResult?.isError) };
}

function formatReturnedStep(index, stepId, step, durationMs, parsed) {
  // Avoid 2x token duplication: emit `json` when parsed cleanly, otherwise `text`
  const out = {
    index,
    id: stepId,
    server: step.server,
    tool: step.tool,
    durationMs,
    isError: parsed.isError,
  };
  if (parsed.json !== null) {
    out.json = parsed.json;
  } else {
    out.text = parsed.text;
  }
  if (parsed.nonTextBlocks.length > 0) {
    out.mediaBlocks = parsed.nonTextBlocks;
  }
  return out;
}

/**
 * Run a batch of MCP tool calls either in parallel (bounded concurrency) or sequentially
 * with `{{steps.0.text}}` / `{{steps.<id>.json.field}}` / `{{input.<key>}}` piping.
 */
export async function executeBatch({
  steps,
  mode = "parallel",
  stopOnError = true,
  concurrency = 6,
  maxSteps = 20,
  inputs = {},
  executeStep,
}) {
  if (!Array.isArray(steps) || steps.length === 0) {
    throw new Error("Provide either a non-empty `steps` array or a named `macro`.");
  }
  if (steps.length > maxSteps) {
    throw new Error(`Batch exceeds maximum of ${maxSteps} steps (received ${steps.length}).`);
  }
  for (let i = 0; i < steps.length; i += 1) {
    const s = steps[i];
    if (!s || typeof s.server !== "string" || typeof s.tool !== "string") {
      throw new Error(`Step ${i} must specify string "server" and "tool".`);
    }
    if (s.id && FORBIDDEN_SEGMENTS.has(s.id)) {
      throw new Error(`Step ${i} has forbidden step id "${s.id}".`);
    }
  }

  const safeInputs = inputs && typeof inputs === "object" && !Array.isArray(inputs) ? inputs : {};
  const context = { input: safeInputs, steps: Object.create(null) };
  const results = new Array(steps.length);

  const runOne = async (step, i) => {
    const stepId = step.id || String(i);
    const started = Date.now();
    try {
      const interpolatedArgs = interpolateTemplate(step.arguments || {}, context);
      const res = await executeStep({
        server: step.server,
        tool: step.tool,
        arguments: interpolatedArgs,
        rawOutput: step.rawOutput,
        maxOutputChars: step.maxOutputChars,
        bypassCache: step.bypassCache,
      });
      const parsed = extractStepOutput(res);
      return { stepId, durationMs: Date.now() - started, parsed };
    } catch (err) {
      const parsed = { text: err?.message || String(err), json: null, nonTextBlocks: [], isError: true };
      return { stepId, durationMs: Date.now() - started, parsed };
    }
  };

  if (mode === "sequential") {
    for (let i = 0; i < steps.length; i += 1) {
      const step = steps[i];
      const { stepId, durationMs, parsed } = await runOne(step, i);
      context.steps[String(i)] = parsed;
      context.steps[stepId] = parsed;
      results[i] = formatReturnedStep(i, stepId, step, durationMs, parsed);
      if (parsed.isError && stopOnError) {
        return {
          mode,
          stoppedEarlyAt: i,
          completed: i + 1,
          total: steps.length,
          hasErrors: true,
          results: results.slice(0, i + 1),
        };
      }
    }
    return {
      mode,
      completed: results.length,
      total: steps.length,
      hasErrors: results.some((r) => r.isError),
      results,
    };
  }

  const limit = Math.max(1, Math.min(concurrency, steps.length));
  let cursor = 0;
  const worker = async () => {
    while (cursor < steps.length) {
      const i = cursor;
      cursor += 1;
      const step = steps[i];
      const { stepId, durationMs, parsed } = await runOne(step, i);
      results[i] = formatReturnedStep(i, stepId, step, durationMs, parsed);
    }
  };
  await Promise.all(Array.from({ length: limit }, () => worker()));
  return {
    mode: "parallel",
    completed: results.length,
    total: steps.length,
    hasErrors: results.some((r) => r.isError),
    results,
  };
}

export async function executeMacro(macroName, macroDef, inputs = {}, { executeStep }) {
  if (!macroDef || !Array.isArray(macroDef.steps)) {
    throw new Error(`Macro "${macroName}" is not defined or has no steps.`);
  }
  const safeInputs = inputs && typeof inputs === "object" && !Array.isArray(inputs) ? inputs : {};
  const requiredInputs = Array.isArray(macroDef.requiredInputs) ? macroDef.requiredInputs : [];
  for (const key of requiredInputs) {
    if (safeInputs[key] === undefined || safeInputs[key] === null || safeInputs[key] === "") {
      throw new Error(`Macro "${macroName}" missing required input "${key}".`);
    }
  }
  const batchRes = await executeBatch({
    steps: macroDef.steps,
    mode: macroDef.mode || "sequential",
    stopOnError: macroDef.stopOnError !== false,
    inputs: safeInputs,
    executeStep,
  });
  return {
    macro: macroName,
    description: macroDef.description || "",
    ...batchRes,
  };
}
