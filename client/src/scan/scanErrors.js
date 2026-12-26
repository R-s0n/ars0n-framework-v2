import { toolName } from '../data/toolNames';

const TOOL_MATCHERS = {
  ctl: [
    { match: /timeout|timed out|deadline exceeded|context deadline|504/i, say: "crt.sh didn't answer within 60 seconds. Try again later.", fix: 'crt-sh-timeout' },
    { match: /502|503|bad gateway|service unavailable/i, say: 'crt.sh is temporarily unavailable. Try again later.', fix: 'crt-sh-unavailable' },
    { match: /429|rate limit|too many requests/i, say: 'crt.sh rate-limited the request. Wait a moment and try again.', fix: 'crt-sh-rate-limit' },
  ],
  'ctl-company': [
    { match: /timeout|timed out|deadline exceeded|context deadline|504/i, say: "crt.sh didn't answer within 60 seconds. Try again later.", fix: 'crt-sh-timeout' },
    { match: /502|503|bad gateway|service unavailable/i, say: 'crt.sh is temporarily unavailable. Try again later.', fix: 'crt-sh-unavailable' },
    { match: /429|rate limit|too many requests/i, say: 'crt.sh rate-limited the request. Wait a moment and try again.', fix: 'crt-sh-rate-limit' },
  ],
  'shodan-company': [
    { match: /401|unauthorized|invalid api key|access denied/i, say: 'Shodan rejected the API key. Check it in Settings, API keys.', fix: 'shodan-invalid-key' },
    { match: /403|forbidden|membership|paid|upgrade/i, say: 'Shodan requires a paid API plan for this query.', fix: 'shodan-paid-plan' },
    { match: /429|rate limit|too many requests/i, say: 'Shodan rate-limited the request. Wait a moment and try again.', fix: 'shodan-rate-limit' },
  ],
  'securitytrails-company': [
    { match: /401|403|unauthorized|invalid api key/i, say: 'SecurityTrails rejected the API key. Check it in Settings, API keys.', fix: 'securitytrails-invalid-key' },
    { match: /429|rate limit|quota/i, say: 'SecurityTrails quota or rate limit reached. Try again later.', fix: 'securitytrails-rate-limit' },
  ],
  'censys-company': [
    { match: /401|403|unauthorized|invalid|credentials/i, say: 'Censys rejected the API credentials. Check them in Settings, API keys.', fix: 'censys-invalid-credentials' },
    { match: /429|rate limit|quota/i, say: 'Censys quota or rate limit reached. Try again later.', fix: 'censys-rate-limit' },
  ],
  'github-recon': [
    { match: /401|403|bad credentials|unauthorized/i, say: 'GitHub rejected the API key. Check it in Settings, API keys.', fix: 'github-invalid-key' },
    { match: /429|rate limit/i, say: 'GitHub rate-limited the request. Wait a moment and try again.', fix: 'github-rate-limit' },
  ],
};

const GENERIC_MATCHERS = [
  { match: /401|unauthorized|invalid api key/i, say: 'The service rejected the API key. Check it in Settings, API keys.', fix: 'generic-invalid-api-key' },
  { match: /429|rate limit|too many requests/i, say: 'The remote service rate-limited the request. Try again later.', fix: 'generic-rate-limit' },
  { match: /timeout|timed out|deadline exceeded/i, say: 'The scan timed out before it finished. Try again later.', fix: 'generic-scan-timeout' },
  { match: /failed to fetch|networkerror|econnrefused|connection refused/i, say: 'Could not reach the framework API. Check that the server is running.', fix: 'api-connection-refused' },
];

export function knownErrorFixIds() {
  const ids = new Set(['scan-generic-error']);
  for (const list of Object.values(TOOL_MATCHERS)) {
    for (const rule of list) if (rule.fix) ids.add(rule.fix);
  }
  for (const rule of GENERIC_MATCHERS) {
    if (rule.fix) ids.add(rule.fix);
  }
  return Array.from(ids);
}

/**
 * Turn raw scan errors into one plain-language sentence, a fix id in server/docs/_data/errors.json,
 * and full raw detail (BUILD-SPEC 2.11.2).
 */
export function explainScanError(toolKey, raw) {
  if (raw === null || raw === undefined || raw === '') return null;
  const detail = typeof raw === 'string' ? raw.trim() : String(raw?.message || raw).trim();
  if (!detail) return null;

  const list = TOOL_MATCHERS[toolKey] || [];
  for (const rule of list) {
    if (rule.match.test(detail)) {
      return { summary: rule.say, detail, fix: rule.fix };
    }
  }
  for (const rule of GENERIC_MATCHERS) {
    if (rule.match.test(detail)) {
      return { summary: rule.say, detail, fix: rule.fix };
    }
  }

  const name = toolName(toolKey);
  return {
    summary: `${name} stopped with an error.`,
    detail,
    fix: 'scan-generic-error',
  };
}

export default explainScanError;
