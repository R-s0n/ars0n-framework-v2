import { describe, it, expect } from 'vitest';
import { explainScanError } from './scanErrors';

const NO_KEY = 'No API key is set. Add one in Settings, API keys.';

describe('explainScanError', () => {
  it.each([
    ['ctl-company', 'crt.sh gateway/timeout error (502). This suggests:\n\n\u2022 Request timeout due to query complexity', 'crt-sh-unavailable'],
    ['ctl-company', 'crt.sh is temporarily unavailable (503 Service Unavailable). Database timeout occurred due to query complexity', 'crt-sh-unavailable'],
    ['ctl-company', 'crt.sh gateway/timeout error (504). This suggests:\n\n\u2022 Request timeout due to query complexity', 'crt-sh-timeout'],
    ['ctl', 'context deadline exceeded', 'crt-sh-timeout'],
    ['censys-company', 'Censys API returned 401: invalid credentials', 'censys-invalid-credentials'],
    ['github-recon', 'GitHub rejected the token. It is wrong, expired or revoked.', 'github-invalid-key'],
  ])('%s: %s', (tool, raw, fix) => {
    expect(explainScanError(tool, raw)).toMatchObject({ fix, detail: raw });
  });

  it.each([
    ['censys-company', 'No Censys API credentials found. Please configure your API credentials in the settings.'],
    ['shodan-company', 'No Shodan API credentials found. Please configure your API credentials in the settings.'],
    ['securitytrails-company', 'No SecurityTrails API key found. Please configure your API key in the settings.'],
    ['securitytrails-company', 'SecurityTrails API key is empty or invalid. Please configure your API key in the settings.'],
    ['github-recon', 'No GitHub API key configured'],
    ['github-recon', 'No GitHub API key found. Add one in Settings, API keys.'],
    ['censys-company', 'No Censys API key found. Add one in Settings, API keys.'],
    ['shodan-company', 'The Shodan API key is empty. Save it again in Settings, API keys.'],
  ])('%s says that no key is set: %s', (tool, raw) => {
    expect(explainScanError(tool, raw).summary).toBe(NO_KEY);
  });

  it('does not blame one request when a tool failed for a domain', () => {
    const some = explainScanError('dnsx-company', 'DNSx failed for 1 of 2 domains: a.test (timed out, 429). Results from earlier scans of these domains were kept.');
    expect(some.summary).toContain('failed for some domains');
    const all = explainScanError('katana-company', 'Katana failed for every domain: a.test (timed out).');
    expect(all.summary).toContain('failed for every domain');
  });
});
