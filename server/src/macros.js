const FORBIDDEN_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);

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

export function interpolateTemplate(value, context) {
  if (typeof value === "string") {
    const exactMatch = value.match(/^\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}$/);
    if (exactMatch) {
      const resolved = resolvePath(context, exactMatch[1]);
      return resolved !== undefined ? resolved : value;
    }
    return value.replace(/\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}/g, (full, expr) => {
      const resolved = resolvePath(context, expr);
      if (resolved === undefined || resolved === null) return "";
      return typeof resolved === "object" ? JSON.stringify(resolved) : String(resolved);
    });
  }
  if (Array.isArray(value)) {
    return value.map((item) => interpolateTemplate(item, context));
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_SEGMENTS.has(k)) continue;
      out[k] = interpolateTemplate(v, context);
    }
    return out;
  }
  return value;
}

function extractStepOutput(mcpResult) {
  const texts = (mcpResult?.content || [])
    .filter((b) => b && b.type === "text" && typeof b.text === "string")
    .map((b) => b.text);
  const text = texts.join("\n");
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { text, json, isError: Boolean(mcpResult?.isError) };
}

/**
 * Run a batch of MCP tool calls either in parallel (bounded concurrency) or sequentially
 * with `{{steps.0.text}}` / `{{steps.<id>.json.field}}` / `{{input.<key>}}` piping.
 * Every step delegates to `executeStep` so Policy, Validation, Firewall, and Audit are enforced.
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
    throw new Error("steps must be a non-empty array.");
  }
  if (steps.length > maxSteps) {
    throw new Error(`Batch exceeds maximum of ${maxSteps} steps (received ${steps.length}).`);
  }

  const context = { input: inputs || {}, steps: {} };
  const results = new Array(steps.length);

  if (mode === "sequential") {
    for (let i = 0; i < steps.length; i += 1) {
      const step = steps[i];
      const stepId = step.id || String(i);
      const interpolatedArgs = interpolateTemplate(step.arguments || {}, context);
      const started = Date.now();
      const res = await executeStep({
        server: step.server,
        tool: step.tool,
        arguments: interpolatedArgs,
        rawOutput: step.rawOutput,
        bypassCache: step.bypassCache,
      });
      const parsed = extractStepOutput(res);
      context.steps[String(i)] = parsed;
      context.steps[stepId] = parsed;
      results[i] = {
        index: i,
        id: stepId,
        server: step.server,
        tool: step.tool,
        durationMs: Date.now() - started,
        isError: parsed.isError,
        text: parsed.text,
        ...(parsed.json !== null ? { json: parsed.json } : {}),
      };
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

  // Parallel mode with bounded concurrency pool
  const limit = Math.max(1, Math.min(concurrency, steps.length));
  let cursor = 0;
  const worker = async () => {
    while (cursor < steps.length) {
      const i = cursor;
      cursor += 1;
      const step = steps[i];
      const stepId = step.id || String(i);
      const interpolatedArgs = interpolateTemplate(step.arguments || {}, context);
      const started = Date.now();
      const res = await executeStep({
        server: step.server,
        tool: step.tool,
        arguments: interpolatedArgs,
        rawOutput: step.rawOutput,
        bypassCache: step.bypassCache,
      });
      const parsed = extractStepOutput(res);
      results[i] = {
        index: i,
        id: stepId,
        server: step.server,
        tool: step.tool,
        durationMs: Date.now() - started,
        isError: parsed.isError,
        text: parsed.text,
        ...(parsed.json !== null ? { json: parsed.json } : {}),
      };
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
  const requiredInputs = Array.isArray(macroDef.requiredInputs) ? macroDef.requiredInputs : [];
  for (const key of requiredInputs) {
    if (inputs[key] === undefined || inputs[key] === null || inputs[key] === "") {
      throw new Error(`Macro "${macroName}" missing required input "${key}".`);
    }
  }
  const batchRes = await executeBatch({
    steps: macroDef.steps,
    mode: macroDef.mode || "sequential",
    stopOnError: macroDef.stopOnError !== false,
    inputs,
    executeStep,
  });
  return {
    macro: macroName,
    description: macroDef.description || "",
    ...batchRes,
  };
}
