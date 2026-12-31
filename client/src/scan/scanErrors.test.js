import { describe, it, expect } from 'vitest';
import { fromLegacyRow } from './adapters';
import { explainScanError } from './scanErrors';

const NO_KEY = 'No API key is set. Add one in Settings, API keys.';

describe('explainScanError', () => {
  it.each([
    ['ctl-company', 'crt.sh gateway/timeout error (502). This suggests:\n\n\u2022 Request timeout due to query complexity', 'crt-sh-unavailable'],
    ['ctl-company', 'crt.sh is temporarily unavailable (503 Service Unavailable). Database timeout occurred due to query complexity', 'crt-sh-unavailable'],
    ['ctl-company', 'crt.sh gateway/timeout error (504). This suggests:\n\n\u2022 Request timeout due to query complexity', 'crt-sh-timeout'],
    ['ctl', 'context deadline exceeded', 'crt-sh-timeout'],
    ['ctl', 'both Certificate Transparency sources failed. crt.sh: crt.sh returned status 502. certspotter fallback: certspotter returned status 429', 'crt-sh-unavailable'],
    ['censys-company', 'Censys API returned 401: invalid credentials', 'censys-invalid-credentials'],
    ['github-recon', 'GitHub rejected the token. It is wrong, expired or revoked.', 'github-invalid-key'],
  ])('%s: %s', (tool, raw, fix) => {
    expect(explainScanError(tool, raw)).toMatchObject({ fix, detail: raw });
  });

  // The texts are those of server/utils/companyKeyedApi.go.
  it.each([
    ['censys-company', 'Censys rejected the access token (401). It is wrong, expired or revoked.', 'censys-invalid-credentials'],
    ['censys-company', 'Censys no longer accepts an App ID and secret. Create a personal access token on accounts.censys.io.', 'censys-invalid-credentials'],
    ['censys-company', 'The Censys key has no organization ID, which a search needs.', 'censys-invalid-credentials'],
    ['censys-company', 'Your Censys plan or role does not allow this search (403). Searching needs a paid plan.', 'censys-paid-plan'],
    ['securitytrails-company', 'Your SecurityTrails plan does not allow this search (403). Check your account.', 'securitytrails-paid-plan'],
    ['shodan-company', 'Your Shodan plan does not allow this search (401). Searching needs a Shodan membership or a paid API plan.', 'shodan-paid-plan'],
    ['shodan-company', 'Shodan refused more requests (401). Its rate limit is reached or your allowance is used up.', 'shodan-rate-limit'],
    ['github-recon', 'GitHub allows only a few code searches each minute, and they are used up. Wait a minute and run the scan again.', 'github-rate-limit'],
    ['github-recon', 'This GitHub token may not search code (403). Create one that can read public repositories.', 'github-invalid-key'],
    ['securitytrails-company', 'SecurityTrails found nothing for "Example 401 Inc". Check the spelling.', 'scan-generic-error'],
    ['shodan-company', 'Shodan has a problem of its own (500). Try again later.', 'scan-generic-error'],
  ])('%s shows what the server says: %s', (tool, text, fix) => {
    const raw = `${text} Shodan says: "403 invalid API key, rate limit".`;
    expect(explainScanError(tool, raw)).toEqual({ summary: text, detail: raw, fix });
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

  // The last line of what a tool printed.
  it.each([
    ['amass-enum', 'docker-shim broker error: Post "http://docker-broker:23750/v1/exec": dial tcp: connection refused', /Docker service/],
    ['gau', 'fork/exec /usr/bin/docker: resource temporarily unavailable', /ran out of processes/],
    ['gospider', 'dial tcp 192.0.2.4:4010: connect: connection refused', /GoSpider stopped with an error/],
  ])('%s: %s', (tool, raw, summary) => {
    expect(explainScanError(tool, raw).summary).toMatch(summary);
  });

  it('does not blame one request when a tool failed for a domain', () => {
    const some = explainScanError('dnsx-company', 'DNSx failed for 1 of 2 domains: a.test (timed out, 429). Results from earlier scans of these domains were kept.');
    expect(some.summary).toContain('failed for some domains');
    const all = explainScanError('katana-company', 'Katana failed for every domain: a.test (timed out).');
    expect(all.summary).toContain('failed for every domain');
    const incomplete = explainScanError('katana-company', 'Katana did not finish 1 of 3 domains: a.test (stopped at the 10 minute limit). What it found was added to the earlier results, but these domains are incomplete.');
    expect(incomplete.summary).toContain('What it found is kept');
  });

  it('says that selected Nuclei assets were skipped, not that Nuclei stopped', () => {
    expect(explainScanError('nuclei', '2 of 5 selected assets no longer exist and were not scanned.').summary).toContain('no longer exist');
    expect(explainScanError('nuclei', '1 of 5 selected assets have no address to scan.').summary).toContain('have no address');
  });

  it('shows a finished scan that missed part of its work as partial', () => {
    const snap = (toolKey, status, error) => fromLegacyRow({ toolKey, row: { scan_id: '1', status, error }, rows: [] });
    expect(snap('censys-company', 'success', 'Read 500 of 1,240 certificates (5 of 13 pages). To see more, raise the number of pages in the settings of this tool.'))
      .toMatchObject({ status: 'partial', partialReason: 'read 500 of 1,240 certificates (5 of 13 pages)' });
    expect(snap('shodan-company', 'success', 'Read 319 of 321 results (7 of 7 pages).').status).toBe('completed');
    expect(snap('shodan-company', 'success', 'Read 100 of 1,700 results (1 of 17 pages).').status).toBe('partial');
    expect(snap('shodan-company', 'success', 'Read 100 of 1,100 results (1 of 11 pages).').status).toBe('partial');
    expect(snap('shodan-company', 'success', '1 of 4 searches are missing. Shodan refused more requests (429). Try again later.'))
      .toMatchObject({ status: 'partial', partialReason: '1 of 4 searches are missing' });
    expect(snap('katana-company', 'success', 'Katana failed for 1 of 2 domains: a.test (no page could be loaded).'))
      .toMatchObject({ status: 'partial', partialReason: 'the scan failed for some domains and kept their earlier results' });
    expect(snap('nuclei', 'success', '1 of 5 selected assets no longer exist and were not scanned.').status).toBe('partial');
    expect(snap('nuclei', 'failed', 'failed to convert targets: 5 of 5 selected assets no longer exist and were not scanned.').status).toBe('failed');
    expect(snap('nuclei', 'success', '').status).toBe('completed');
    // server/utils/silentServers.go writes this sentence.
    const silent = '21 of 23 web servers did not answer: https://a.example.test, https://b.example.test. What you see for them is from before.';
    for (const tool of ['metadata', 'company-metadata']) {
      expect(snap(tool, 'success', silent))
        .toMatchObject({ status: 'partial', partialReason: '21 of 23 web servers did not answer, so what you see for them is older', error: { detail: silent } });
      expect(snap(tool, 'success', '').status).toBe('completed');
    }
  });
});
