import { describe, expect, it } from 'vitest';
import { WORKFLOWS } from '../workspace/sections';
import { WORKFLOW_CARDS } from './workflowCards';
import { ATTACK_TOOL_SECTIONS } from './attackTools';
import { LESSON_TEXT, NOTHING_FOUND_TEXT, getLessonText, getStepText } from './lessonText';

const EXPECTED_BUILTIN_STEPS = [
  // Company
  'company/network-ranges/amass-intel',
  'company/network-ranges/metabigor-company',
  'company/network-ranges/consolidate',
  'company/live-web-servers/ip-port',
  'company/live-web-servers/company-metadata',
  'company/root-domains-no-key/google-dorking',
  'company/root-domains-no-key/ctl-company',
  'company/root-domains-no-key/reverse-whois',
  'company/root-domains-api-key/securitytrails-company',
  'company/root-domains-api-key/github-recon',
  'company/root-domains-api-key/shodan-company',
  'company/root-domains-api-key/censys-company',
  'company/consolidate-root-domains/consolidate',
  'company/consolidate-root-domains/investigate',
  'company/cloud-assets-dns/amass-enum-company',
  'company/cloud-assets-dns/dnsx-company',
  'company/cloud-assets-brute-force/cloud-enum',
  'company/cloud-assets-brute-force/katana-company',
  'company/attack-surface/consolidate',
  'company/attack-surface/investigate-fqdns',
  'company/nuclei/nuclei',
  // Wildcard
  'wildcard/active-enumeration/amass',
  'wildcard/subdomain-scraping/sublist3r',
  'wildcard/subdomain-scraping/assetfinder',
  'wildcard/subdomain-scraping/gau',
  'wildcard/subdomain-scraping/ctl',
  'wildcard/subdomain-scraping/subfinder',
  'wildcard/consolidate-round-1/consolidate',
  'wildcard/consolidate-round-1/httpx',
  'wildcard/brute-force/shuffledns',
  'wildcard/brute-force/cewl',
  'wildcard/consolidate-round-2/consolidate',
  'wildcard/consolidate-round-2/httpx',
  'wildcard/javascript-discovery/gospider',
  'wildcard/javascript-discovery/subdomainizer',
  'wildcard/consolidate-round-3/consolidate',
  'wildcard/consolidate-round-3/httpx',
  'wildcard/decision-point/metadata',
  'wildcard/nuclei/nuclei',
  // URL
  'url/starting-point/manual-crawl',
  'url/starting-point/replay-requests',
  'url/starting-point/waf-probe',
  'url/request-flows/flow-detection',
  'url/request-flows/flow-builder',
  'url/authentication/authentication',
  'url/authorization/client-identity-patterns',
  'url/authorization/policy-access',
  'url/authorization/role-access',
  'url/authorization/discretionary-access',
  'url/archive-js-mining/waybackurls',
  'url/archive-js-mining/linkfinder-url',
  'url/archive-js-mining/gau-url',
  'url/live-crawling/katana-url',
  'url/live-crawling/gospider-url',
  'url/endpoints/consolidate',
  'url/endpoints/endpoint-scan',
  'url/hidden-vectors-chunking/arjun',
  'url/hidden-vectors-chunking/x8',
  'url/hidden-vectors-brute-force/ffuf',
  'url/attack-vectors/consolidate',
  'url/attack-vectors/reflection-probe',
  'url/attack-vectors/triage',
  'url/threat-modeling/stride',
  'url/threat-model-results/review',
];

describe('lessonText completeness and copy rules', () => {
  it('covers every built-in lesson across company, wildcard, and url workflows', () => {
    const allSections = [];
    for (const wf of Object.values(WORKFLOWS)) {
      for (const sec of wf.sections || []) {
        const key = `${wf.workflow}/${sec.id}`;
        allSections.push(key);
        const entry = getLessonText(wf.workflow, sec.id);
        expect(entry, `Missing lessonText entry for ${key}`).toBeTruthy();
        expect(typeof entry.why).toBe('string');
        expect(entry.why.trim().length).toBeGreaterThan(10);
        expect(typeof entry.won).toBe('function');
        expect(typeof entry.won(0)).toBe('string');
        expect(typeof entry.won(5)).toBe('string');
        expect(entry.won(5).trim().length).toBeGreaterThan(5);
      }
    }
    expect(allSections.length).toBe(45);
    expect(Object.keys(LESSON_TEXT).length).toBe(45);
  });

  it('covers every built-in step, placement, and attack tool', () => {
    for (const stepKey of EXPECTED_BUILTIN_STEPS) {
      const st = getStepText(stepKey);
      expect(st, `Missing step text for ${stepKey}`).toBeTruthy();
      expect(st.line.trim().length).toBeGreaterThan(5);
    }

    for (const sec of ATTACK_TOOL_SECTIONS) {
      for (const tool of sec.tools) {
        const stepKey = `url/${sec.key}/${tool.key}`;
        const st = getStepText(stepKey);
        expect(st, `Missing attack tool step text for ${stepKey}`).toBeTruthy();
        expect(st.line.trim().length).toBeGreaterThan(5);
      }
    }

    for (const p of WORKFLOW_CARDS) {
      if (p.section === 'overview' || p.kind === 'pipeline' || !p.tool) continue;
      if (p.id === 'url/authorization/authorization') continue;
      const st = getStepText(p.id);
      expect(st, `Missing placement step text for ${p.id}`).toBeTruthy();
    }
  });

  it('uses plain zero-result copy and contains zero em or en dashes', () => {
    expect(LESSON_TEXT['company/network-ranges'].won(0)).toBe(NOTHING_FOUND_TEXT);
    expect(LESSON_TEXT['wildcard/subdomain-scraping'].won(0)).toBe(NOTHING_FOUND_TEXT);
    expect(LESSON_TEXT['url/xss'].won(0)).toBe(NOTHING_FOUND_TEXT);

    const dashRe = /[\u2013\u2014]/;
    for (const [k, entry] of Object.entries(LESSON_TEXT)) {
      expect(dashRe.test(entry.why), `Dash in why for ${k}`).toBe(false);
      expect(dashRe.test(entry.won(0)), `Dash in won(0) for ${k}`).toBe(false);
      expect(dashRe.test(entry.won(3)), `Dash in won(3) for ${k}`).toBe(false);
      for (const [sk, st] of Object.entries(entry.steps || {})) {
        expect(dashRe.test(st.line || ''), `Dash in line for ${sk}`).toBe(false);
        expect(dashRe.test(st.look || ''), `Dash in look for ${sk}`).toBe(false);
      }
    }
  });
});
