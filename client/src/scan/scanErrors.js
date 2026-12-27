import { toolName } from '../data/toolNames';

const NO_KEY = { match: /no .*(key|credentials|token) (found|configured)|(key|credentials) (is|are) empty/i, say: 'No API key is set. Add one in Settings, API keys.' };

// These tools scan each domain separately. Their text quotes what went wrong per domain, so the
// rules for a single failed request must not see it first. `partial` marks a text that a finished scan
// can have: the card then shows partial data with this reason instead of a plain "Completed".
const DOMAIN_RULES = [
  { match: /failed for every domain/i, say: 'The scan failed for every domain. View the details to see why.', fix: 'scan-generic-error' },
  { match: /failed for \d+ of \d+ domains/i, say: 'The scan failed for some domains and kept their earlier results. Run it again for those domains.', fix: 'scan-generic-error', partial: 'the scan failed for some domains and kept their earlier results' },
  { match: /these domains are incomplete/i, say: 'The scan reached its time limit for some domains. What it found is kept, but it is incomplete.', fix: 'scan-generic-error', partial: 'some domains reached the time limit and are incomplete' },
];

const TOOL_MATCHERS = {
  'amass-enum-company': DOMAIN_RULES,
  'dnsx-company': DOMAIN_RULES,
  'katana-company': DOMAIN_RULES,
  'cloud-enum': [
    { match: /S3 bucket names were/i, say: 'S3 bucket names were not all checked. View the details to see why.', fix: 'scan-generic-error', partial: 'S3 bucket names were not all checked' },
  ],
  nuclei: [
    { match: /selected assets no longer exist/i, say: 'Some selected assets no longer exist and were not scanned. Select the targets again in the Nuclei settings.', fix: 'scan-generic-error', partial: 'some selected assets no longer exist and were not scanned' },
    { match: /selected assets have no address/i, say: 'Some selected assets have no address and were not scanned.', fix: 'scan-generic-error', partial: 'some selected assets have no address to scan' },
  ],
  ctl: [
    { match: /\b50[23]\b|bad gateway|service unavailable/i, say: 'crt.sh is temporarily unavailable. Try again later.', fix: 'crt-sh-unavailable' },
    { match: /timeout|timed out|deadline exceeded|context deadline|504/i, say: "crt.sh didn't answer within 60 seconds. Try again later.", fix: 'crt-sh-timeout' },
    { match: /429|rate limit|too many requests/i, say: 'crt.sh rate-limited the request. Wait a moment and try again.', fix: 'crt-sh-rate-limit' },
  ],
  'ctl-company': [
    { match: /\b50[23]\b|bad gateway|service unavailable/i, say: 'crt.sh is temporarily unavailable. Try again later.', fix: 'crt-sh-unavailable' },
    { match: /timeout|timed out|deadline exceeded|context deadline|504/i, say: "crt.sh didn't answer within 60 seconds. Try again later.", fix: 'crt-sh-timeout' },
    { match: /429|rate limit|too many requests/i, say: 'crt.sh rate-limited the request. Wait a moment and try again.', fix: 'crt-sh-rate-limit' },
  ],
  'shodan-company': [
    { ...NO_KEY, fix: 'shodan-invalid-key' },
    { match: /401|unauthorized|invalid api key|access denied/i, say: 'Shodan rejected the API key. Check it in Settings, API keys.', fix: 'shodan-invalid-key' },
    { match: /403|forbidden|membership|paid|upgrade/i, say: 'Shodan requires a paid API plan for this query.', fix: 'shodan-paid-plan' },
    { match: /429|rate limit|too many requests/i, say: 'Shodan rate-limited the request. Wait a moment and try again.', fix: 'shodan-rate-limit' },
  ],
  'securitytrails-company': [
    { ...NO_KEY, fix: 'securitytrails-invalid-key' },
    { match: /401|403|unauthorized|invalid api key/i, say: 'SecurityTrails rejected the API key. Check it in Settings, API keys.', fix: 'securitytrails-invalid-key' },
    { match: /429|rate limit|quota/i, say: 'SecurityTrails quota or rate limit reached. Try again later.', fix: 'securitytrails-rate-limit' },
  ],
  'censys-company': [
    { ...NO_KEY, fix: 'censys-invalid-credentials' },
    { match: /401|403|unauthorized|invalid|credentials/i, say: 'Censys rejected the API credentials. Check them in Settings, API keys.', fix: 'censys-invalid-credentials' },
    { match: /429|rate limit|quota/i, say: 'Censys quota or rate limit reached. Try again later.', fix: 'censys-rate-limit' },
  ],
  'github-recon': [
    { ...NO_KEY, fix: 'github-invalid-key' },
    { match: /401|403|bad credentials|unauthorized|rejected the token/i, say: 'GitHub rejected the API key. Check it in Settings, API keys.', fix: 'github-invalid-key' },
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
      return { summary: rule.say, detail, fix: rule.fix, ...(rule.partial ? { partial: rule.partial } : {}) };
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

/** Why a start was refused. Without a known pattern the server's own sentence is the best answer. */
export function explainStartError(toolKey, error) {
  const explained = explainScanError(toolKey, error?.message || error || 'Could not start scan.');
  if (explained?.fix !== 'scan-generic-error') return explained;
  const long = explained.detail.length > 220;
  return {
    ...explained,
    summary: long ? `${explained.detail.slice(0, 217)}...` : explained.detail,
    detail: long ? explained.detail : null,
  };
}

export default explainScanError;
