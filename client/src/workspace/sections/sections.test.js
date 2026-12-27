// @vitest-environment node
import { describe, test, expect } from 'vitest';
import {
  WORKFLOWS,
  validateSections,
  orderSections,
  displayIndex,
  placementsFor,
  ATTACK_SECTION_TITLES,
  ATTACK_SECTION_LEADS,
} from './index';
import { TOOL_NAMES } from '../../data/toolNames';
import { WORKFLOW_CARDS } from '../../data/workflowCards';
import { cloudEnumAssetCount, gauSubdomainCount } from './metricHelpers';
import { AUTO_SCAN_SECTIONS, AUTO_SCAN_STEP_SECTION } from '../../utils/autoScanConstants';

const EXPECTED_COMPANY_IDS = [
  'network-ranges',
  'live-web-servers',
  'url-workflow',
  'root-domains-no-key',
  'root-domains-api-key',
  'consolidate-root-domains',
  'wildcard-workflow',
  'cloud-assets-dns',
  'cloud-assets-brute-force',
  'attack-surface',
  'nuclei',
];

const EXPECTED_COMPANY_NUMS = [
  '1', '1.1', '1.1.1', '2', '3', '4', '4.1', '4.2', '5', '6', '6.1',
];

const EXPECTED_WILDCARD_IDS = [
  'active-enumeration',
  'subdomain-scraping',
  'consolidate-round-1',
  'brute-force',
  'consolidate-round-2',
  'javascript-discovery',
  'consolidate-round-3',
  'decision-point',
  'url-workflow',
  'nuclei',
];

const EXPECTED_WILDCARD_NUMS = [
  '1', '2', '3', '3.1', '3.1.1', '3.2', '3.2.1', '4', '4.1', '5',
];

const EXPECTED_URL_IDS = [
  'starting-point',
  'request-flows',
  'authentication',
  'authorization',
  'archive-js-mining',
  'live-crawling',
  'endpoints',
  'hidden-vectors-chunking',
  'hidden-vectors-brute-force',
  'access-bypass',
  'graphql',
  'sensitive-leak',
  'exposed-git',
  'attack-vectors',
  'xss',
  'sqli',
  'cmdi',
  'lfi',
  'redirect-ssrf',
  'cache',
  'smuggling',
  'misc',
  'threat-modeling',
  'threat-model-results',
];

const EXPECTED_URL_NUMS = [
  '1', '1.1', '2', '2.1', '3', '4',
  '5', '5.1', '5.2', '5.3', '5.4', '5.5', '5.6',
  '6', '6.1', '6.2', '6.3', '6.4', '6.5', '6.6', '6.7', '6.8',
  '7', '7.1',
];

describe('Workflow section configs (BUILD-SPEC 1.17 A1 + Nested Workflows)', () => {
  test('validateSections passes for all three workflows', () => {
    expect(validateSections(WORKFLOWS.company)).toBe(true);
    expect(validateSections(WORKFLOWS.wildcard)).toBe(true);
    expect(
      validateSections(WORKFLOWS.url, {
        attackTitles: ATTACK_SECTION_TITLES,
        attackLeads: ATTACK_SECTION_LEADS,
      })
    ).toBe(true);
  });

  test('Company (11), Wildcard (10), and URL (24) have exact expected ids, tree order, and dotted display numbers', () => {
    const companyOrdered = orderSections(WORKFLOWS.company.sections);
    expect(companyOrdered.map((s) => s.id)).toEqual(EXPECTED_COMPANY_IDS);
    expect(companyOrdered.map((s) => displayIndex(s, WORKFLOWS.company))).toEqual(EXPECTED_COMPANY_NUMS);

    const wildcardOrdered = orderSections(WORKFLOWS.wildcard.sections);
    expect(wildcardOrdered.map((s) => s.id)).toEqual(EXPECTED_WILDCARD_IDS);
    expect(wildcardOrdered.map((s) => displayIndex(s, WORKFLOWS.wildcard))).toEqual(EXPECTED_WILDCARD_NUMS);

    const urlOrdered = orderSections(WORKFLOWS.url.sections);
    expect(urlOrdered.map((s) => s.id)).toEqual(EXPECTED_URL_IDS);
    expect(urlOrdered.map((s) => displayIndex(s, WORKFLOWS.url))).toEqual(EXPECTED_URL_NUMS);
    expect(urlOrdered).toHaveLength(24);
  });

  test('validateSections rejects invalid parent order, depth > 3, unknown needs key, and unprovided needs key', () => {
    const baseSec = (overrides) => ({
      id: 'a',
      workflow: 'company',
      title: 'Step A',
      parent: null,
      needs: null,
      gives: [],
      kind: 'tools',
      summary: 'Summary.',
      headlineMetric: { kind: 'x', rule: 'sum', unit: 'items' },
      Body: () => null,
      ...overrides,
    });

    // Parent declared later in array
    expect(() =>
      validateSections({
        workflow: 'company',
        kpis: [],
        sections: [
          baseSec({ id: 'child', parent: 'late-parent', title: 'Child' }),
          baseSec({ id: 'late-parent', parent: null, title: 'Late parent' }),
        ],
      })
    ).toThrow(/earlier in the array/i);

    // Depth 4 (> 3 levels)
    expect(() =>
      validateSections({
        workflow: 'company',
        kpis: [],
        sections: [
          baseSec({ id: 'l1', parent: null, title: 'Level 1' }),
          baseSec({ id: 'l2', parent: 'l1', title: 'Level 2' }),
          baseSec({ id: 'l3', parent: 'l2', title: 'Level 3' }),
          baseSec({ id: 'l4', parent: 'l3', title: 'Level 4' }),
        ],
      })
    ).toThrow(/max of 3 levels/i);

    // Unknown needs key
    expect(() =>
      validateSections({
        workflow: 'company',
        kpis: [],
        sections: [baseSec({ id: 'a', needs: 'unknown_data_key' })],
      })
    ).toThrow(/unknown needs key/i);

    // Known needs key with no provider in workflow
    expect(() =>
      validateSections({
        workflow: 'company',
        kpis: [],
        sections: [baseSec({ id: 'a', needs: 'attack_vectors' })],
      })
    ).toThrow(/no step in company gives it/i);
  });

  test('no section id starts with a digit and every title <= 36 chars', () => {
    for (const wf of Object.values(WORKFLOWS)) {
      expect(wf.kpis.length).toBeLessThanOrEqual(6);
      for (const sec of wf.sections) {
        expect(/^[a-z]/.test(sec.id)).toBe(true);
        expect(sec.title.length).toBeLessThanOrEqual(36);
        expect(Boolean(sec.Body || placementsFor(sec).some((p) => typeof p.card === 'function'))).toBe(true);
      }
    }
  });

  test('Wildcard Auto scan sections agree with tree displayIndex and AUTO_SCAN_STEP_SECTION', () => {
    const autoScanIds = new Set(Object.values(AUTO_SCAN_STEP_SECTION));
    const ordered = orderSections(WORKFLOWS.wildcard.sections).filter((s) => autoScanIds.has(s.id));
    const derived = ordered.map((s) => ({
      id: s.id,
      index: displayIndex(s, WORKFLOWS.wildcard),
      title: s.title,
    }));
    expect(derived).toEqual(AUTO_SCAN_SECTIONS);

    const wildcardPlacements = WORKFLOW_CARDS.filter((p) => p.workflow === 'wildcard' && p.autoScan);
    expect(wildcardPlacements.length).toBeGreaterThan(0);
    for (const p of wildcardPlacements) {
      expect(AUTO_SCAN_STEP_SECTION[p.autoScan.step]).toBe(p.section);
    }
  });

  test('no summary contains a TOOL_NAMES display name, a section number, or a tool count', () => {
    const toolDisplayNames = [...new Set(Object.values(TOOL_NAMES).map((t) => t.name).filter(Boolean))];
    const secNumRe = /\bsections?\s+\d+/i;
    const toolCountRe = /\b(?:\d+|one|two|three|four|five|six|seven|eight|nine|ten)\s+tools?\b/i;

    for (const wf of Object.values(WORKFLOWS)) {
      for (const sec of wf.sections) {
        for (const field of [sec.summary, sec.howItWorks].filter(Boolean)) {
          expect(secNumRe.test(field), `${wf.workflow}/${sec.id} cites a section number`).toBe(false);
          expect(toolCountRe.test(field), `${wf.workflow}/${sec.id} states a tool count`).toBe(false);
        }
        for (const name of toolDisplayNames) {
          const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          const re = new RegExp(`(^|[^a-z0-9])${escaped}([^a-z0-9]|$)`, 'i');
          expect(re.test(sec.summary || ''), `${wf.workflow}/${sec.id} summary names "${name}"`).toBe(false);
        }
      }
    }
  });

  test('inserting a child under attack-vectors shifts only children of step 6', () => {
    const clonedSections = WORKFLOWS.url.sections.map((s) => ({ ...s }));
    const avIdx = clonedSections.findIndex((s) => s.id === 'attack-vectors');
    clonedSections.splice(avIdx + 1, 0, {
      id: 'ssrf-extra',
      workflow: 'url',
      title: 'Extra attack class',
      parent: 'attack-vectors',
      needs: 'attack_vectors',
      kind: 'attack',
      summary: 'Test an additional attack class.',
      headlineMetric: { kind: 'findings', rule: 'sum', unit: 'findings' },
      inputs: ['attack-vectors'],
      Body: () => null,
    });
    const clonedWf = { ...WORKFLOWS.url, sections: clonedSections };
    const ordered = orderSections(clonedWf.sections);

    expect(displayIndex(ordered.find((s) => s.id === 'attack-vectors'), clonedWf)).toBe('6');
    expect(displayIndex(ordered.find((s) => s.id === 'ssrf-extra'), clonedWf)).toBe('6.1');
    expect(displayIndex(ordered.find((s) => s.id === 'xss'), clonedWf)).toBe('6.2');
    expect(displayIndex(ordered.find((s) => s.id === 'threat-modeling'), clonedWf)).toBe('7');
    expect(displayIndex(ordered.find((s) => s.id === 'threat-model-results'), clonedWf)).toBe('7.1');
  });

  test('WORKFLOW_CARDS has PlacementRecord fields, 3 Wildcard round consolidate + httpx placements, and <7 cards per section', () => {
    for (const p of WORKFLOW_CARDS) {
      expect(typeof p.id).toBe('string');
      expect(typeof p.workflow).toBe('string');
      expect(typeof p.section).toBe('string');
      expect('after' in p).toBe(true);
      expect(typeof p.kind).toBe('string');
      expect(Array.isArray(p.toolKeys)).toBe(true);
    }

    for (const roundId of ['consolidate-round-1', 'consolidate-round-2', 'consolidate-round-3']) {
      const roundPlacements = WORKFLOW_CARDS.filter((p) => p.workflow === 'wildcard' && p.section === roundId);
      expect(roundPlacements.some((p) => p.tool === 'consolidate')).toBe(true);
      expect(roundPlacements.some((p) => p.tool === 'httpx')).toBe(true);
    }

    for (const wf of Object.values(WORKFLOWS)) {
      for (const sec of wf.sections) {
        const cards = placementsFor(sec).filter((p) => !p.pipeline);
        expect(cards.length).toBeLessThan(7);
      }
    }
  });

  test('headlines read the totals of the crawlers, count GAU hosts, and gate Round 2/3 by httpx freshness', () => {
    const headline = (wf, id, ws) => WORKFLOWS[wf].sections.find((s) => s.id === id).headlineValue(ws);
    const toolEndpointCounts = {
      waybackurls: { total: 5, direct: 3, adjacent: 2 },
      gau: { total: 4, direct: 4, adjacent: 0 },
      katana: { total: 775, direct: 700, adjacent: 75 },
    };
    expect(headline('url', 'archive-js-mining', { toolEndpointCounts })).toBe(9);
    expect(headline('url', 'live-crawling', { toolEndpointCounts })).toBe(775);
    expect(headline('url', 'live-crawling', {})).toBeNull();

    const gau = { result: ['a', 'a', 'b'].map((h, i) => JSON.stringify({ url: `https://${h}.x.example/${i}` })).join('\n') };
    expect(gauSubdomainCount(gau)).toBe(2);
    expect(headline('wildcard', 'subdomain-scraping', { mostRecentGauScan: gau })).toBe(2);
    expect(cloudEnumAssetCount({ result: JSON.stringify([{ platform: 'aws', target: 'x' }, { note: 'y' }]) })).toBe(1);

    // Round 2/3 freshness: hide httpx count until httpx ran at or after source scan
    const httpxPayload = { String: '{"url":"https://a.example"}\n{"url":"https://b.example"}', Valid: true };
    const olderHttpx = { status: 'success', created_at: '2026-12-26T10:00:00Z', result: httpxPayload };
    const newerHttpx = { status: 'success', created_at: '2026-12-26T12:00:00Z', result: httpxPayload };
    const bruteRun = { status: 'success', created_at: '2026-12-26T11:00:00Z', result: 'c.example' };
    expect(headline('wildcard', 'consolidate-round-2', { mostRecentHttpxScan: olderHttpx, mostRecentShuffleDNSScan: bruteRun })).toBeNull();
    expect(headline('wildcard', 'consolidate-round-2', { mostRecentHttpxScan: newerHttpx, mostRecentShuffleDNSScan: bruteRun })).toBe(2);
    expect(headline('wildcard', 'consolidate-round-2', { mostRecentHttpxScan: newerHttpx })).toBeNull();

    // A new httpx run does not hide what the last finished one found.
    const running = { status: 'running', created_at: '2026-12-26T13:00:00Z', result: null };
    const rerun = { mostRecentHttpxScan: running, httpxScans: [running, newerHttpx, olderHttpx], mostRecentShuffleDNSScan: bruteRun };
    expect(headline('wildcard', 'consolidate-round-1', rerun)).toBe(2);
    expect(headline('wildcard', 'consolidate-round-2', rerun)).toBe(2);
    expect(headline('wildcard', 'consolidate-round-2', { ...rerun, httpxScans: [running, olderHttpx] })).toBeNull();
  });
});
