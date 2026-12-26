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
import { ATTACK_TOOL_SECTIONS } from '../../data/attackTools';
import { TOOL_NAMES } from '../../data/toolNames';
import { WORKFLOW_CARDS } from '../../data/workflowCards';
import { cloudEnumAssetCount, gauSubdomainCount } from './metricHelpers';
import { SECTION_HELP } from '../../data/sectionHelp';
import { AUTO_SCAN_SECTIONS, AUTO_SCAN_STEP_SECTION } from '../../utils/autoScanConstants';

const EXPECTED_COMPANY_IDS = [
  'network-ranges',
  'live-web-servers',
  'root-domains-no-key',
  'root-domains-api-key',
  'consolidate-root-domains',
  'cloud-assets-dns',
  'cloud-assets-brute-force',
  'attack-surface',
  'nuclei',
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
  'nuclei',
];

const EXPECTED_URL_RECON_IDS = [
  'starting-point',
  'request-flows',
  'authentication',
  'authorization',
  'archive-js-mining',
  'live-crawling',
  'endpoints',
  'hidden-vectors-chunking',
  'hidden-vectors-brute-force',
  'attack-vectors',
];

const EXPECTED_URL_THREAT_IDS = [
  'threat-modeling',
  'threat-model-results',
];

describe('Workflow section configs (BUILD-SPEC 1.17 A1)', () => {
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

  test('Company (9), Wildcard (9), and URL (24) have exact expected ids, rail order, groups, and display numbers', () => {
    const companyOrdered = orderSections(WORKFLOWS.company.sections);
    expect(companyOrdered.map((s) => s.id)).toEqual(EXPECTED_COMPANY_IDS);
    expect(companyOrdered.map((s) => displayIndex(s, WORKFLOWS.company))).toEqual([
      '01', '02', '03', '04', '05', '06', '07', '08', '09',
    ]);

    const wildcardOrdered = orderSections(WORKFLOWS.wildcard.sections);
    expect(wildcardOrdered.map((s) => s.id)).toEqual(EXPECTED_WILDCARD_IDS);
    expect(wildcardOrdered.map((s) => displayIndex(s, WORKFLOWS.wildcard))).toEqual([
      '01', '02', '03', '04', '05', '06', '07', '08', '09',
    ]);

    const urlOrdered = orderSections(WORKFLOWS.url.sections);
    const attackKeys = ATTACK_TOOL_SECTIONS.map((s) => s.key);
    expect(urlOrdered.map((s) => s.id)).toEqual([
      ...EXPECTED_URL_RECON_IDS,
      ...attackKeys,
      ...EXPECTED_URL_THREAT_IDS,
    ]);
    expect(urlOrdered).toHaveLength(24);

    const reconNums = urlOrdered
      .filter((s) => s.group === 'recon')
      .map((s) => displayIndex(s, WORKFLOWS.url));
    const attackNums = urlOrdered
      .filter((s) => s.group === 'attack-tools')
      .map((s) => displayIndex(s, WORKFLOWS.url));
    const threatNums = urlOrdered
      .filter((s) => s.group === 'threat-modeling')
      .map((s) => displayIndex(s, WORKFLOWS.url));

    expect(reconNums).toEqual(['01', '02', '03', '04', '05', '06', '07', '08', '09', '10']);
    expect(attackNums).toEqual(['01', '02', '03', '04', '05', '06', '07', '08', '09', '10', '11', '12']);
    expect(threatNums).toEqual(['01', '02']);
  });

  test('no section id starts with a digit, every title <= 36 chars, and every helpKey exists in SECTION_HELP', () => {
    for (const wf of Object.values(WORKFLOWS)) {
      expect(wf.kpis.length).toBeLessThanOrEqual(6);
      for (const sec of wf.sections) {
        expect(/^[a-z]/.test(sec.id)).toBe(true);
        expect(sec.title.length).toBeLessThanOrEqual(36);
        expect(Boolean(sec.Body || placementsFor(sec).some((p) => typeof p.card === 'function'))).toBe(true);
        if (sec.helpKey) {
          expect(SECTION_HELP[sec.helpKey], `Missing SECTION_HELP.${sec.helpKey}`).toBeDefined();
        }
      }
    }
  });

  test('Wildcard sections agree with AUTO_SCAN_SECTIONS and AUTO_SCAN_STEP_SECTION', () => {
    const ordered = orderSections(WORKFLOWS.wildcard.sections);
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

  test('inserting a test section after attack-vectors shifts only Attack tools display numbers', () => {
    const clonedSections = WORKFLOWS.url.sections.map((s) => ({ ...s }));
    const xss = clonedSections.find((s) => s.id === 'xss');
    xss.after = 'ssrf-extra';
    clonedSections.push({
      id: 'ssrf-extra',
      workflow: 'url',
      title: 'Extra attack class',
      after: 'attack-vectors',
      group: 'attack-tools',
      kind: 'tools',
      summary: 'Test an additional attack class.',
      headlineMetric: { kind: 'findings', rule: 'sum', unit: 'findings' },
      inputs: ['attack-vectors'],
      Body: () => null,
    });
    const clonedWf = { ...WORKFLOWS.url, sections: clonedSections };
    const ordered = orderSections(clonedWf.sections);

    expect(displayIndex(ordered.find((s) => s.id === 'attack-vectors'), clonedWf)).toBe('10');
    expect(displayIndex(ordered.find((s) => s.id === 'ssrf-extra'), clonedWf)).toBe('01');
    expect(displayIndex(ordered.find((s) => s.id === 'xss'), clonedWf)).toBe('02');
    expect(displayIndex(ordered.find((s) => s.id === 'threat-modeling'), clonedWf)).toBe('01');
    expect(displayIndex(ordered.find((s) => s.id === 'threat-model-results'), clonedWf)).toBe('02');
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

  test('headlines read the totals of the crawlers and count GAU hosts, not GAU lines', () => {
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
  });
});
