const MUTATING_TOOL_RE =
  /(^|[_-])(create|update|delete|remove|drop|write|edit|patch|put|post|send|merge|push|deploy|exec|run|kill|reset|destroy|modify|set|add|insert|append|transition|click|type|fill|submit|drag|upload|press|act|fork|install|uninstall)(_|[-]|$)/i;

export function globToRegExp(pattern) {
  const escaped = String(pattern).replace(/[.+^${}()|[\]\\]/g, "\\$&");
  const regexStr = `^${escaped.replace(/\*/g, ".*").replace(/\?/g, ".")}$`;
  return new RegExp(regexStr, "i");
}

export function matchesAny(value, patterns = []) {
  return patterns.some((pat) => globToRegExp(pat).test(value));
}

export function evaluateToolPolicy(serverConfig, toolName, sessionCallCount = 0) {
  if (!serverConfig) {
    return { allowed: false, reason: "Server is not registered in registry.json." };
  }
  if (!serverConfig.enabled) {
    return {
      allowed: false,
      reason: `Server "${serverConfig.id}" is disabled in registry.json. Set "enabled": true to activate it.`,
    };
  }

  const policy = serverConfig.policy || {};
  const maxCalls = policy.maxCallsPerSession ?? 300;
  if (maxCalls > 0 && sessionCallCount >= maxCalls) {
    return {
      allowed: false,
      reason: `Session call budget reached for "${serverConfig.id}" (${sessionCallCount}/${maxCalls}).`,
    };
  }

  const denyTools = policy.denyTools || [];
  if (denyTools.length > 0 && matchesAny(toolName, denyTools)) {
    return {
      allowed: false,
      reason: `Tool "${toolName}" on "${serverConfig.id}" is blocked by policy.denyTools.`,
    };
  }

  const allowTools = policy.allowTools || [];
  if (allowTools.length > 0 && !matchesAny(toolName, allowTools)) {
    return {
      allowed: false,
      reason: `Tool "${toolName}" on "${serverConfig.id}" is not in policy.allowTools.`,
    };
  }

  if (policy.readOnly && allowTools.length === 0 && MUTATING_TOOL_RE.test(toolName)) {
    return {
      allowed: false,
      reason: `Tool "${toolName}" on "${serverConfig.id}" is blocked by policy.readOnly.`,
    };
  }

  return { allowed: true };
}
