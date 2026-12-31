import { describe, expect, it } from 'vitest';
import { WORKFLOWS, validateSections } from '../sections';
import { resolveEffectiveWorkflow } from '../sections/customWorkflow';
import { nucleiFindingCount, lastRunCount } from '../sections/metricHelpers';
import { keyMetricItems, shownMetrics } from './keyMetrics';

const TARGETS = {
  company: { id: 'c1', type: 'Company', scope_target: 'Northwind' },
  wildcard: { id: 'w1', type: 'Wildcard', scope_target: '*.northwind.example' },
  url: { id: 'u1', type: 'URL', scope_target: 'https://shop.northwind.example' },
};

const progressOn = (target, done = [], lessons = []) => ({
  target_id: target.id,
  lessons: [{ path: 'x', state: 'open', steps: done.map((key) => ({ key, state: 'done' })) }, ...lessons],
});

function rowOf(base, ws = {}, rest = {}) {
  const full = { activeTarget: TARGETS[base], targetProgress: progressOn(TARGETS[base]), ...ws };
  const items = keyMetricItems({ workflow: WORKFLOWS[base], sectionId: 'overview', ws: full, ...rest });
  return Object.fromEntries(items.map((item) => [item.kind, item]));
}

const valueOf = (base, kind, ws) => rowOf(base, ws)[kind].value;

const storeWith = (runs) => ({ get: (key) => runs[key] || { isLive: false } });

const run = (id, status, hour, fields = {}) =>
  ({ scan_id: id, status, created_at: `2026-12-30T${hour}:00:00Z`, ...fields });

const lines = (...rows) => ({ String: rows.join('\n'), Valid: rows.length > 0 });

describe('which numbers a workflow shows', () => {
  it('has them in the order of the design', () => {
    const labels = (base) => WORKFLOWS[base].kpis.map((metric) => metric.label);
    expect(labels('company')).toEqual(['Network ranges', 'Live web servers', 'Root domains', 'Cloud assets', 'Targets picked', 'Findings']);
    expect(labels('wildcard')).toEqual(['Subdomains', 'Live web servers', 'URL targets picked', 'Findings']);
    expect(labels('url')).toEqual(['Endpoints', 'Request flows', 'Attack vectors', 'Threats', 'Findings']);
  });

  it('keeps the numbers that left the row under More results', () => {
    const more = (base) => WORKFLOWS[base].moreResults.map((metric) => metric.label);
    expect(more('company')).toContain('IP addresses');
    expect(more('wildcard')).toEqual(['Subdomains found', 'Screenshots']);
    expect(more('url')).toEqual(['Parameters found', 'Fuzz findings']);
  });

  it('is an empty list without a target or a workflow', () => {
    expect(keyMetricItems({ workflow: WORKFLOWS.url, sectionId: 'overview', ws: {} })).toEqual([]);
    expect(keyMetricItems({ workflow: null, sectionId: 'overview', ws: { activeTarget: TARGETS.url } })).toEqual([]);
  });

  it('refuses a number that points at a lesson or tool the workflow does not have', () => {
    const broken = (change) => ({ ...WORKFLOWS.wildcard, kpis: [{ ...WORKFLOWS.wildcard.kpis[0], ...change }] });
    expect(() => validateSections(broken({}))).not.toThrow();
    expect(() => validateSections(broken({ from: ['nowhere'] }))).toThrow(/unknown section "nowhere"/);
    expect(() => validateSections(broken({ opens: 'nuclei' }))).toThrow(/opens "nuclei"/);
    expect(() => validateSections(broken({ feeds: ['no-tool'] }))).toThrow(/unknown job "no-tool"/);
    const [first, second] = WORKFLOWS.wildcard.kpis;
    const twice = { ...second, from: [...second.from, 'brute-force'], marks: ['brute-force'] };
    expect(() => validateSections({ ...WORKFLOWS.wildcard, kpis: [first, twice] })).toThrow(/marks both/);
  });
});

describe('null, 0 and a number', () => {
  it('shows nothing for a target on which nothing has run', () => {
    for (const base of Object.keys(WORKFLOWS)) {
      for (const item of Object.values(rowOf(base))) {
        expect([item.kind, item.value]).toEqual([item.kind, null]);
      }
    }
  });

  it.each([
    ['company', 'network-ranges', 'consolidatedNetworkRangesCount', 'company/network-ranges/consolidate'],
    ['company', 'root-domains', 'consolidatedCompanyDomainsCount', 'company/consolidate-root-domains/consolidate'],
    ['wildcard', 'subdomains', 'consolidatedCount', 'wildcard/consolidate-round-2/consolidate'],
    ['url', 'endpoints', 'consolidatedEndpointCount', 'url/endpoints/consolidate'],
    ['url', 'threats', 'threatModelResultCount', 'url/threat-modeling/stride'],
  ])('%s %s is a real 0 only once its step is done and the list is loaded', (base, kind, field, stepKey) => {
    const done = progressOn(TARGETS[base], [stepKey]);
    expect(valueOf(base, kind, { [field]: 12 })).toBe(12);
    expect(valueOf(base, kind, { [field]: 0 })).toBeNull();
    expect(valueOf(base, kind, { [field]: 0, targetProgress: done })).toBe(0);
    expect(valueOf(base, kind, { [field]: null, targetProgress: done })).toBeNull();
    // The progress of the target before this one says nothing about this one.
    expect(valueOf(base, kind, { [field]: 0, targetProgress: { ...done, target_id: 'other' } })).toBeNull();
  });

  it('knows a step that is done inside a nested workflow', () => {
    const nested = {
      path: 'inner',
      state: 'done',
      nested: { over: 'lessons', lessons: [{ path: 'endpoints', steps: [{ key: 'url/endpoints/consolidate', state: 'done' }] }] },
    };
    const targetProgress = progressOn(TARGETS.url, [], [nested]);
    expect(valueOf('url', 'endpoints', { consolidatedEndpointCount: 0, targetProgress })).toBe(0);
  });

  it('attack vectors: the server answers 0 before and after Consolidate', () => {
    const targetProgress = progressOn(TARGETS.url, ['url/attack-vectors/consolidate']);
    expect(valueOf('url', 'attack-vectors', { attackVectorCounts: {} , targetProgress })).toBeNull();
    expect(valueOf('url', 'attack-vectors', { attackVectorCounts: { total: 0 } })).toBeNull();
    expect(valueOf('url', 'attack-vectors', { attackVectorCounts: { total: 0 }, targetProgress })).toBe(0);
  });

  it('network ranges of the tools count until they are consolidated', () => {
    const ws = {
      consolidatedNetworkRangesCount: 0,
      mostRecentAmassIntelScan: run('a1', 'success', '10'),
      amassIntelNetworkRanges: [{}, {}],
      mostRecentMetabigorCompanyScan: run('m1', 'success', '10'),
      metabigorNetworkRanges: [{}],
    };
    expect(valueOf('company', 'network-ranges', ws)).toBe(3);
    expect(valueOf('company', 'network-ranges', { ...ws, consolidatedNetworkRangesCount: 2 })).toBe(2);
    // Not loaded yet: the sum of the tools would jump to the consolidated number a moment later.
    expect(valueOf('company', 'network-ranges', { ...ws, consolidatedNetworkRangesCount: null })).toBeNull();
    expect(valueOf('company', 'network-ranges', {
      consolidatedNetworkRangesCount: 0,
      mostRecentAmassIntelScan: run('a1', 'success', '10'),
      amassIntelNetworkRanges: null,
    })).toBeNull();
  });

  it('findings of the attack tools wait for every tool, and 0 needs a finished run', () => {
    const vectorToolStatus = {
      dalfox: { scan: { status: 'success', finding_count: 0 } },
      sqlmap: { scan: { status: 'success', finding_count: 4 } },
      tplmap: { scan: null },
    };
    const row = rowOf('url', { vectorToolStatus });
    const tools = new Set(WORKFLOWS.url.kpis.find((m) => m.kind === 'findings').feeds);
    expect(tools.has('dalfox') && tools.has('sqlmap')).toBe(true);
    expect(row.findings).toMatchObject({ value: 4, side: 'from 2 tools', tone: 'detail' });
    expect(valueOf('url', 'findings', { vectorToolStatus, vectorToolsLoaded: false })).toBeNull();
    expect(valueOf('url', 'findings', { vectorToolStatus: { dalfox: vectorToolStatus.dalfox } })).toBe(0);
    expect(valueOf('url', 'findings', { vectorToolStatus: { dalfox: { scan: { status: 'running', finding_count: 0 } } } })).toBeNull();
  });

  it('request flows adds the built ones to the detected ones', () => {
    const flows = (value, captures = 59) => ({ available: true, value, parts: { captures } });
    const row = (flowCardMetrics) => rowOf('url', { flowCardMetrics })['request-flows'];
    expect(row({ flows: flows(8), built_flows: { available: true, value: 2 } }))
      .toMatchObject({ value: 10, side: '', title: '10 request flows. 8 detected, 2 built by you.' });
    expect(row({ flows: flows(1), built_flows: { available: true, value: 0 } }).title).toBe('1 request flow.');
    expect(row({ flows: flows(0) }).value).toBe(0);
    expect(row({ flows: flows(0, 0), built_flows: { available: true, value: 0 } }).value).toBeNull();
    expect(row({ flows: { available: false } }).value).toBeNull();
    expect(row(null).value).toBeNull();
  });

  it('targets picked counts targets that exist and is never 0', () => {
    const picked = (wildcards, urls) =>
      rowOf('company', { childTargetCounts: { 'company/wildcard-workflow': wildcards, 'company/url-workflow': urls } })['targets-picked'];
    expect(picked(4, 2)).toMatchObject({ value: 6, side: '4 wildcards, 2 URLs' });
    expect(picked(1, 1)).toMatchObject({ value: 2, side: '1 wildcard, 1 URL' });
    expect(picked(0, 3)).toMatchObject({ value: 3, side: '3 URLs' });
    expect(picked(0, 0).value).toBeNull();
  });

  it('cloud assets counts a name once over all tools', () => {
    const cloudEnum = (...targets) => JSON.stringify(targets.map((target) => ({ platform: 'aws', target })));
    const ws = {
      mostRecentAmassEnumCompanyScan: run('e1', 'success', '10'),
      amassEnumCompanyCloudDomains: [{ domain: 'files.cloud.example' }, { domain: 'CDN.cloud.example' }],
      mostRecentKatanaCompanyScan: run('k1', 'success', '10'),
      katanaCompanyCloudAssets: [
        { url: 'https://cdn.cloud.example', domain: 'northwind.example' },
        { url: 'https://img.cloud.example/', domain: 'northwind.example' },
      ],
      mostRecentCloudEnumScan: run('ce1', 'success', '10', { result: cloudEnum('http://FILES.cloud.example/', 'backup.cloud.example') }),
    };
    expect(valueOf('company', 'cloud-assets', ws)).toBe(4);
    expect(valueOf('company', 'cloud-assets', { ...ws, katanaCompanyCloudAssets: null })).toBeNull();
    expect(valueOf('company', 'cloud-assets', { mostRecentCloudEnumScan: run('ce1', 'success', '10', { result: '' }) })).toBe(0);
    expect(valueOf('company', 'cloud-assets', { mostRecentCloudEnumScan: run('ce1', 'running', '10', { result: '' }) })).toBeNull();
    // DNSx reports DNS records, not cloud assets.
    expect(valueOf('company', 'cloud-assets', { mostRecentDNSxCompanyScan: run('d1', 'success', '10'), dnsxCompanyDnsRecords: [{}] })).toBeNull();
  });
});

describe('a second run keeps the number of the last finished one', () => {
  it('live web servers of a wildcard, whose list of runs only has the count', () => {
    const newest = run('h2', 'running', '12', { result: null });
    const older = run('h1', 'success', '10', { result: '', result_count: 298 });
    const servers = (latest, runs) => valueOf('wildcard', 'live-web-servers', { mostRecentHttpxScan: latest, httpxScans: runs });
    expect(servers(newest, [newest, older])).toBe(298);
    expect(servers(newest, [newest])).toBeNull();
    const failed = run('h2', 'failed', '12', { result: lines() });
    expect(servers(failed, [failed, older])).toBe(298);
    const stopped = run('h2', 'cancelled', '12', { result: lines('{"url":"https://a.example.test"}') });
    expect(servers(stopped, [stopped, older])).toBe(1);
    const done = run('h2', 'success', '12', { result: lines() });
    expect(servers(done, [done, older])).toBe(0);
  });

  it('live web servers of a company, also while the first run is on', () => {
    const newest = run('p2', 'running', '12', { live_web_servers_found: 3 });
    const older = run('p1', 'success', '10', { live_web_servers_found: 186 });
    const servers = (latest, runs) => valueOf('company', 'live-web-servers', { mostRecentIPPortScan: latest, ipPortScans: runs });
    expect(servers(newest, [newest, older])).toBe(186);
    expect(servers(newest, [newest])).toBe(3);
    expect(servers({ ...newest, live_web_servers_found: 0 }, [])).toBeNull();
  });

  it('Nuclei findings', () => {
    const newest = run('n2', 'running', '12', { result: '' });
    const older = run('n1', 'success', '10', { result: JSON.stringify([{ info: { severity: 'high' } }, { info: { severity: 'info' } }]) });
    const ws = (latest, runs) => ({
      mostRecentWildcardNucleiScan: latest,
      getWildcardNucleiTotalFindings: () => lastRunCount(latest, runs, nucleiFindingCount),
    });
    expect(valueOf('wildcard', 'findings', ws(newest, [newest, older]))).toBe(2);
    expect(valueOf('wildcard', 'findings', ws(newest, [newest]))).toBeNull();
    expect(valueOf('wildcard', 'findings', ws({ ...newest, status: 'success' }, []))).toBe(0);
  });

  it('attack tools and Cloud Enum', () => {
    const vectorToolStatus = {
      dalfox: { scan: { status: 'running', finding_count: 0 }, counted_scan: { status: 'success', finding_count: 4 } },
    };
    expect(rowOf('url', { vectorToolStatus }).findings).toMatchObject({ value: 4, side: 'from 1 tool' });

    const newest = run('ce2', 'running', '12', { result: '' });
    const older = run('ce1', 'success', '10', { result: '[{"platform":"aws","target":"a.cloud.example"}]' });
    expect(valueOf('company', 'cloud-assets', { mostRecentCloudEnumScan: newest, cloudEnumScans: [newest, older] })).toBe(1);
  });
});

describe('the text next to a number', () => {
  const changes = {
    'consolidate-round-1': {
      kind: 'web_servers',
      new: 3,
      back: 0,
      steps: { 'wildcard/consolidate-round-1/consolidate': { new: 14, back: 2 } },
    },
  };

  it('takes web servers and subdomains out of one answer about a consolidate round', () => {
    const row = rowOf('wildcard', { consolidatedCount: 1284 }, { changes });
    expect(row.subdomains).toMatchObject({ side: '14 new, 2 back', tone: 'new' });
    expect(row['live-web-servers']).toMatchObject({ side: '3 new', tone: 'new' });
  });

  it('says nothing about a first scan, an unknown kind or a failed request', () => {
    const none = { 'consolidate-round-1': { kind: 'web_servers', new: 0, back: 0, steps: {} } };
    for (const answer of [none, { 'consolidate-round-1': { new: 5 } }, { 'consolidate-round-1': null }, {}]) {
      expect(rowOf('wildcard', { consolidatedCount: 5 }, { changes: answer }).subdomains).toMatchObject({ side: '', tone: '' });
    }
  });

  it('goes from running to new to the detail, and the hover title has all of them', () => {
    const candidates = { run: { status: 'success' }, counts: { theirs: 94 } };
    const fresh = { 'consolidate-root-domains': { kind: 'root_domains', new: 3, back: 0 } };
    const ws = { consolidatedCompanyDomainsCount: 275 };
    const domains = (more, rest) => rowOf('company', { ...ws, ...more }, rest)['root-domains'];

    expect(domains({}, { candidates })).toMatchObject({ side: '94 are theirs', tone: 'detail', active: false });
    expect(domains({}, { candidates, changes: fresh }))
      .toMatchObject({ side: '3 new', tone: 'new', title: '275 root domains. 3 new. 94 are theirs.' });
    expect(domains({ isConsolidatingCompanyDomains: true }, { candidates, changes: fresh })).toMatchObject({
      side: 'Consolidate is running',
      tone: 'running',
      active: true,
      title: '275 root domains. Consolidate is running. 3 new. 94 are theirs.',
    });
    for (const run of [null, { status: 'running' }, { status: 'pending' }, { status: 'error' }, { status: 'success', legacy: true }]) {
      expect(domains({}, { candidates: { run, counts: { theirs: 0 } } }).side).toBe('');
    }
    expect(domains({}, { candidates: { ...candidates, counts: { theirs: 0 } } }).side).toBe('0 are theirs');
    expect(domains({}, { candidates: { ...candidates, counts: { theirs: 1 } } }).side).toBe('1 is theirs');
  });

  it('names the lesson an empty number comes from, once the progress of this target is there', () => {
    const hints = (base, ws) => Object.values(rowOf(base, ws)).map((item) => item.side);
    expect(hints('wildcard')).toEqual(['from lesson 1', 'from lesson 3', 'from lesson 4.1', 'from lesson 5']);
    expect(hints('company')).toEqual(['from lesson 1', 'from lesson 1.1', 'from lesson 2', 'from lesson 4.2', 'from lesson 4.1', 'from lesson 6.1']);
    expect(hints('wildcard', { targetProgress: null })).toEqual(['', '', '', '']);
    expect(hints('wildcard', { targetProgress: progressOn(TARGETS.url) })).toEqual(['', '', '', '']);
    expect(rowOf('wildcard').subdomains).toMatchObject({ tone: 'hint', title: 'No subdomains yet. From lesson 1.' });
  });

  it.each([
    ['company', 'network-ranges', { consolidatedNetworkRangesCount: null }, 'Network ranges'],
    ['company', 'root-domains', { consolidatedCompanyDomainsCount: null }, 'Root domains'],
    ['wildcard', 'subdomains', { consolidatedCount: null }, 'Subdomains'],
    ['url', 'endpoints', { consolidatedEndpointCount: null }, 'Endpoints'],
    ['url', 'request-flows', { flowCardMetrics: null }, 'Request flows'],
    ['url', 'attack-vectors', { attackVectorCounts: {} }, 'Attack vectors'],
    ['url', 'threats', { threatModelResultCount: null }, 'Threats'],
    ['url', 'findings', { vectorToolsLoaded: false }, 'Findings'],
  ])('%s %s claims nothing while its number is still being loaded', (base, kind, ws, title) => {
    expect(rowOf(base, ws)[kind]).toMatchObject({ value: null, side: '', tone: '', title: `${title}.` });
  });

  it('moves on to the next lesson when the first one is done', () => {
    const lessons = [{ path: 'active-enumeration', state: 'done' }, { path: 'subdomain-scraping', state: 'skipped' }];
    const targetProgress = progressOn(TARGETS.wildcard, [], lessons);
    expect(rowOf('wildcard', { targetProgress }).subdomains.side).toBe('from lesson 3');
  });

  it('counts the picked URL targets that are finished', () => {
    const lessons = (finished) => [{ path: 'url-workflow', state: 'open', nested: { over: 'targets', found: 5, finished } }];
    const picked = (finished) => rowOf('wildcard', {
      childTargetCounts: { 'wildcard/url-workflow': 5 },
      targetProgress: progressOn(TARGETS.wildcard, [], lessons(finished)),
    })['targets-picked'];
    expect(picked(1)).toMatchObject({ value: 5, side: '1 finished', tone: 'detail' });
    expect(picked(0)).toMatchObject({ value: 5, side: '', tone: '' });
  });
});

describe('a running tool', () => {
  const live = (targetId) => ({ isLive: true, targetId });

  it('shows on the number it fills, by name or as a count', () => {
    const one = rowOf('wildcard', { consolidatedCount: 1190 }, { store: storeWith({ shuffledns: live('w1') }) });
    expect(one.subdomains).toMatchObject({ value: 1190, side: 'ShuffleDNS is running', tone: 'running', active: true });
    expect(one['live-web-servers'].tone).toBe('hint');
    const three = rowOf('wildcard', {}, { store: storeWith({ gau: live('w1'), ctl: live('w1'), subfinder: live('w1') }) });
    expect(three.subdomains.side).toBe('3 tools are running');
  });

  it('is told apart in the consolidate lessons', () => {
    const consolidating = rowOf('wildcard', { isConsolidating: true });
    expect(consolidating.subdomains.side).toBe('Consolidate is running');
    expect(consolidating['live-web-servers'].tone).toBe('hint');
    const probing = rowOf('wildcard', {}, { store: storeWith({ httpx: live('w1') }) });
    expect(probing['live-web-servers'].side).toBe('httpx is running');
    expect(probing.subdomains.tone).toBe('hint');
  });

  it('counts the Consolidate step of an Auto scan, but not a paused one', () => {
    const at = (status, currentStep) => rowOf('wildcard', { autoScan: { status, currentStep } }).subdomains.side;
    expect(at('running', 'consolidate_round2')).toBe('Consolidate is running');
    expect(at('paused', 'consolidate_round2')).toBe('from lesson 1');
    expect(at('running', 'httpx_round2')).toBe('from lesson 1');
  });

  it('is never one whose results go into no number', () => {
    const aside = {
      wildcard: ['metadata', 'nuclei-screenshot'],
      company: ['company-metadata', 'investigate', 'dnsx-company', 'investigate-fqdns', 'consolidate-attack-surface'],
      url: ['waf-probe', 'endpoint-scan', 'reflection-probe', 'triage'],
    };
    for (const [base, keys] of Object.entries(aside)) {
      const store = storeWith(Object.fromEntries(keys.map((key) => [key, live(TARGETS[base].id)])));
      expect(Object.values(rowOf(base, {}, { store })).filter((item) => item.tone === 'running')).toEqual([]);
    }
  });

  it('is not one of another target', () => {
    expect(rowOf('wildcard', {}, { store: storeWith({ shuffledns: live('w2') }) }).subdomains.tone).toBe('hint');
  });
});

describe('the open lesson', () => {
  // Column 5 of the lessons in the approved design.
  const MARKS = {
    company: {
      'network-ranges': 'Network ranges',
      'live-web-servers': 'Live web servers',
      'url-workflow': 'Targets picked',
      'root-domains-no-key': 'Root domains',
      'root-domains-api-key': 'Root domains',
      'consolidate-root-domains': 'Root domains',
      'wildcard-workflow': 'Targets picked',
      'cloud-assets-dns': 'Cloud assets',
      'cloud-assets-brute-force': 'Cloud assets',
      'attack-surface': null,
      nuclei: 'Findings',
    },
    wildcard: {
      'active-enumeration': 'Subdomains',
      'subdomain-scraping': 'Subdomains',
      'consolidate-round-1': 'Live web servers',
      'brute-force': 'Subdomains',
      'consolidate-round-2': 'Live web servers',
      'javascript-discovery': 'Subdomains',
      'consolidate-round-3': 'Live web servers',
      'decision-point': 'URL targets picked',
      'url-workflow': 'URL targets picked',
      nuclei: 'Findings',
    },
    url: {
      'starting-point': 'Endpoints',
      'request-flows': 'Request flows',
      authentication: null,
      authorization: null,
      'archive-js-mining': 'Endpoints',
      'live-crawling': 'Endpoints',
      endpoints: 'Endpoints',
      'hidden-vectors-chunking': 'Attack vectors',
      'hidden-vectors-brute-force': 'Attack vectors',
      'attack-vectors': 'Attack vectors',
      'threat-modeling': 'Threats',
      'threat-model-results': 'Threats',
    },
  };
  const OPENS = {
    company: ['network-ranges', 'live-web-servers', 'consolidate-root-domains', 'cloud-assets-dns', 'wildcard-workflow', 'nuclei'],
    wildcard: ['consolidate-round-2', 'consolidate-round-2', 'url-workflow', 'nuclei'],
    url: ['endpoints', 'request-flows', 'attack-vectors', 'threat-model-results', 'xss'],
  };

  it.each(['company', 'wildcard', 'url'])('puts the line under the number of every %s lesson', (base) => {
    for (const section of WORKFLOWS[base].sections) {
      const expected = section.kind === 'attack' ? 'Findings' : MARKS[base][section.id];
      expect([section.id, expected]).not.toEqual([section.id, undefined]);
      const items = keyMetricItems({
        workflow: WORKFLOWS[base],
        sectionId: section.id,
        ws: { activeTarget: TARGETS[base] },
      });
      expect([section.id, items.filter((item) => item.active).map((item) => item.label)])
        .toEqual([section.id, expected ? [expected] : []]);
    }
  });

  it.each(['company', 'wildcard', 'url'])('opens the lesson each %s number comes from', (base) => {
    const hrefs = Object.values(rowOf(base)).map((item) => item.href);
    expect(hrefs).toEqual(OPENS[base].map((id) => `#/${base}/${id}`));
    const linked = Object.values(rowOf(base, { hrefForSection: (path) => `#/t/${path}` })).map((item) => item.href);
    expect(linked[0]).toBe(`#/t/${OPENS[base][0]}`);
  });
});

describe('own workflows', () => {
  const own = (steps, id = 'cw-1') => ({ id, name: id, base: 'wildcard', steps });
  const items = (workflow, sectionId = 'overview', ws = {}) =>
    keyMetricItems({ workflow, sectionId, ws: { activeTarget: TARGETS.wildcard, targetProgress: progressOn(TARGETS.wildcard), ...ws } });

  it('show the numbers of their lessons and open one they have', () => {
    const workflow = resolveEffectiveWorkflow('wildcard', own([{ id: 'nuclei' }, { id: 'consolidate-round-3' }]));
    expect(items(workflow).map((item) => [item.label, item.href, item.side])).toEqual([
      ['Subdomains', '#/wildcard/consolidate-round-3', 'from lesson 2'],
      ['Live web servers', '#/wildcard/consolidate-round-3', 'from lesson 2'],
      ['Findings', '#/wildcard/nuclei', 'from lesson 1'],
    ]);
  });

  it('show no row when no lesson has a number', () => {
    const workflow = resolveEffectiveWorkflow('wildcard', own([{ id: 'notes', kind: 'manual', title: 'Take notes' }]));
    expect(items(workflow)).toEqual([]);
    expect(shownMetrics(workflow)).toEqual([]);
  });

  it('reach a lesson inside nested workflows, and mark it when it is open', () => {
    const deep = own([{ id: 'brute-force' }, { id: 'consolidate-round-2', parent: 'brute-force' }], 'deep');
    const middle = own([{ id: 'nuclei' }, { id: 'guess', kind: 'workflow', workflow_id: 'deep' }], 'middle');
    const outer = own([{ id: 'active-enumeration' }, { id: 'more', kind: 'workflow', workflow_id: 'middle' }], 'outer');
    const workflow = resolveEffectiveWorkflow('wildcard', outer, [deep, middle, outer]);

    const [subdomains, servers, findings] = items(workflow, 'more/guess/brute-force');
    expect(subdomains).toMatchObject({ label: 'Subdomains', href: '#/wildcard/more/guess/consolidate-round-2', side: 'from lesson 1', active: true });
    // The rail always shows the outer lesson, so that is the number to name.
    expect(servers).toMatchObject({ label: 'Live web servers', href: '#/wildcard/more/guess/consolidate-round-2', side: 'from lesson 2', active: false });
    expect(findings).toMatchObject({ label: 'Findings', href: '#/wildcard/more/nuclei', active: false });
    expect(items(workflow, 'more').some((item) => item.active)).toBe(false);
  });

  it('count finished targets of a URL workflow inside a nested workflow', () => {
    const inner = own([{ id: 'url-workflow' }], 'inner');
    const outer = own([{ id: 'pick', kind: 'workflow', workflow_id: 'inner' }], 'outer');
    const lessons = [{ path: 'url-workflow', state: 'open', nested: { over: 'targets', finished: 2 } }];
    const [picked] = items(resolveEffectiveWorkflow('wildcard', outer, [inner, outer]), 'overview', {
      childTargetCounts: { 'wildcard/url-workflow': 5 },
      targetProgress: progressOn(TARGETS.wildcard, [], [{ path: 'pick', state: 'open', nested: { over: 'lessons', lessons } }]),
    });
    expect(picked).toMatchObject({ value: 5, side: '2 finished', href: '#/wildcard/pick/url-workflow' });
  });

  it('count a lesson the user made for the built-in tools in it', () => {
    const workflow = resolveEffectiveWorkflow('wildcard', own([
      { id: 'mine', kind: 'custom', title: 'My guesses', moved_tools: ['wildcard/brute-force/shuffledns'] },
    ]));
    expect(items(workflow, 'mine')).toMatchObject([{ label: 'Subdomains', href: '#/wildcard/mine', active: true, side: 'from lesson 1' }]);
  });
});
