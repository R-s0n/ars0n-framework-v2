// Turns an MCP tool call into words a person can follow: run_url_workflow -> "Run URL workflow".
const WORDS = {
  url: 'URL', urls: 'URLs', dns: 'DNS', cidr: 'CIDR', ip: 'IP', ips: 'IPs', waf: 'WAF', xss: 'XSS', sqli: 'SQL injection',
  cmdi: 'command injection', lfi: 'local file inclusion', graphql: 'GraphQL', api: 'API', ai: 'AI', mcp: 'MCP', oob: 'out-of-band',
  roi: 'ROI', authz: 'authorization', auth: 'sign-in', nuclei: 'Nuclei', amass: 'Amass', burp: 'Burp', hackerone: 'HackerOne', git: 'Git',
};

// Names whose plain reading would mislead.
const NAMES = {
  manage_param_enum: 'Hidden parameters',
  manage_redirect: 'Redirect and SSRF',
  manage_cache: 'Web cache poisoning',
  manage_smuggling: 'Request smuggling',
  manage_misc: 'Miscellaneous attacks',
  manage_sensitive_leak: 'Sensitive leaks',
  manage_context: 'Read the project context',
  manage_agent_roles: 'Agent roles',
  capture_manual_crawl: 'Manual crawl',
  whats_next: "What's next",
};

function sentence(words) {
  const text = words.map((w) => WORDS[w] || w).join(' ');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function assistantCallTitle(event) {
  const tool = String(event?.tool || '');
  const action = String(event?.action || '').replace(/_/g, ' ').trim();
  const words = tool.split('_').filter(Boolean);
  const name = NAMES[tool] || sentence(words[0] === 'manage' ? words.slice(1) : words);
  return action ? `${name || tool}: ${action}` : name || tool;
}

/**
 * Join repeats of one call that follow each other, such as a status check every few seconds.
 * `events` is newest first. Each group keeps its newest event and how many calls it stands for.
 */
export function groupAssistantEvents(events = []) {
  const groups = [];
  for (const e of events) {
    const last = groups[groups.length - 1];
    const sig = [e.tool, e.action, e.detail, e.scope_target?.id || '', e.status === 'error' ? e.error : ''].join('\u001f');
    if (last && last.sig === sig && last.event.status !== 'running') {
      last.count += 1;
    } else {
      groups.push({ sig, event: e, count: 1 });
    }
  }
  return groups;
}
