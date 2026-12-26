import {
  WildcardActiveEnumerationBody,
  WildcardSubdomainScrapingBody,
  WildcardConsolidateRound1Body,
  WildcardBruteForceBody,
  WildcardConsolidateRound2Body,
  WildcardJavascriptDiscoveryBody,
  WildcardConsolidateRound3Body,
  WildcardDecisionPointBody,
  WildcardNucleiBody,
} from '../wildcard/WildcardSectionBodies';
import { countLines } from '../../scan/adapters';
import { getHttpxResultsCount } from '../../utils/scanMetrics';
import { gauSubdomainCount, sumOrNull } from './metricHelpers';

export function resolveWildcardRoundSection(ws = {}) {
  const step = ws.autoScan?.currentStep || ws.autoScanCurrentStep;
  if (step === 'consolidate_round2' || step === 'httpx_round2') return 'consolidate-round-2';
  if (step === 'consolidate_round3' || step === 'httpx_round3') return 'consolidate-round-3';
  return 'consolidate-round-1';
}

function scanCountOrNull(scan) {
  if (!scan) return null;
  const count = countLines(scan.result);
  return count !== null ? count : (scan.status === 'success' || scan.status === 'completed' ? 0 : null);
}

export const WILDCARD_SECTIONS = [
  {
    id: 'active-enumeration',
    workflow: 'wildcard',
    title: 'Active enumeration',
    after: null,
    group: null,
    kind: 'tools',
    summary: "Map the wildcard's subdomains, DNS records and cloud domains with active enumeration.",
    headlineMetric: { kind: 'subdomains', rule: 'single', unit: 'subdomains' },
    inputs: [],
    kbArticle: null,
    helpKey: 'amass',
    jobs: [{ key: 'amass' }],
    headlineValue: (ws) =>
      ws.mostRecentAmassScanStatus || (ws.subdomains?.length > 0) ? (ws.subdomains?.length ?? 0) : null,
    Body: WildcardActiveEnumerationBody,
  },
  {
    id: 'subdomain-scraping',
    workflow: 'wildcard',
    title: 'Subdomain scraping',
    after: 'active-enumeration',
    group: null,
    kind: 'tools',
    summary:
      'Collect subdomains from public datasets, archives and certificate logs, without sending traffic to the target. Everything found here feeds {{section:consolidate-round-1}}.',
    headlineMetric: { kind: 'subdomains', rule: 'sum', unit: 'subdomains found' },
    inputs: [],
    kbArticle: null,
    helpKey: 'subdomainScraping',
    jobs: [
      { key: 'sublist3r' },
      { key: 'assetfinder' },
      { key: 'gau' },
      { key: 'ctl' },
      { key: 'subfinder' },
    ],
    headlineValue: (ws) => sumOrNull([
      scanCountOrNull(ws.mostRecentSublist3rScan),
      scanCountOrNull(ws.mostRecentAssetfinderScan),
      gauSubdomainCount(ws.mostRecentGauScan) ?? scanCountOrNull(ws.mostRecentGauScan),
      scanCountOrNull(ws.mostRecentCTLScan),
      scanCountOrNull(ws.mostRecentSubfinderScan),
    ]),
    Body: WildcardSubdomainScrapingBody,
  },
  {
    id: 'consolidate-round-1',
    workflow: 'wildcard',
    title: 'Consolidate and probe, round 1',
    after: 'subdomain-scraping',
    group: null,
    kind: 'pipeline',
    summary: 'Merge every subdomain found so far and probe them for live web servers.',
    headlineMetric: { kind: 'live-web-servers', rule: 'single', unit: 'live web servers' },
    inputs: ['active-enumeration', 'subdomain-scraping'],
    kbArticle: null,
    helpKey: 'consolidationRound1',
    jobs: [
      { key: 'consolidate', busy: (ws) => Boolean(ws.isConsolidating), sectionFor: resolveWildcardRoundSection },
      { key: 'httpx', sectionFor: resolveWildcardRoundSection },
    ],
    headlineValue: (ws) => (ws.mostRecentHttpxScan ? getHttpxResultsCount(ws.mostRecentHttpxScan) : null),
    Body: WildcardConsolidateRound1Body,
  },
  {
    id: 'brute-force',
    workflow: 'wildcard',
    title: 'Brute force',
    after: 'consolidate-round-1',
    group: null,
    kind: 'tools',
    summary: 'Guess more subdomains by brute force, with a general wordlist and one built from the live sites.',
    headlineMetric: { kind: 'subdomains', rule: 'sum', unit: 'subdomains found' },
    inputs: ['consolidate-round-1'],
    kbArticle: null,
    helpKey: 'bruteForce',
    jobs: [
      { key: 'shuffledns' },
      { key: 'cewl' },
      { key: 'shufflednscustom' },
    ],
    headlineValue: (ws) => sumOrNull([
      scanCountOrNull(ws.mostRecentShuffleDNSScan),
      scanCountOrNull(ws.mostRecentShuffleDNSCustomScan),
    ]),
    Body: WildcardBruteForceBody,
  },
  {
    id: 'consolidate-round-2',
    workflow: 'wildcard',
    title: 'Consolidate and probe, round 2',
    after: 'brute-force',
    group: null,
    kind: 'pipeline',
    summary: 'Merge again with the results of {{section:brute-force}} and probe the new subdomains.',
    headlineMetric: { kind: 'live-web-servers', rule: 'single', unit: 'live web servers' },
    inputs: ['consolidate-round-1', 'brute-force'],
    kbArticle: null,
    helpKey: 'consolidationRound2',
    jobs: [],
    headlineValue: (ws) => (ws.mostRecentHttpxScan ? getHttpxResultsCount(ws.mostRecentHttpxScan) : null),
    Body: WildcardConsolidateRound2Body,
  },
  {
    id: 'javascript-discovery',
    workflow: 'wildcard',
    title: 'JavaScript and link discovery',
    after: 'consolidate-round-2',
    group: null,
    kind: 'tools',
    summary: 'Crawl the live web servers for subdomains in links and JavaScript.',
    headlineMetric: { kind: 'subdomains', rule: 'sum', unit: 'subdomains found' },
    inputs: ['consolidate-round-2'],
    kbArticle: null,
    helpKey: 'javascriptDiscovery',
    jobs: [
      { key: 'gospider' },
      { key: 'subdomainizer' },
    ],
    headlineValue: (ws) => sumOrNull([
      scanCountOrNull(ws.mostRecentGoSpiderScan),
      scanCountOrNull(ws.mostRecentSubdomainizerScan),
    ]),
    Body: WildcardJavascriptDiscoveryBody,
  },
  {
    id: 'consolidate-round-3',
    workflow: 'wildcard',
    title: 'Consolidate and probe, round 3',
    after: 'javascript-discovery',
    group: null,
    kind: 'pipeline',
    summary: 'The final merge and probe before you choose targets.',
    headlineMetric: { kind: 'live-web-servers', rule: 'single', unit: 'live web servers' },
    inputs: ['consolidate-round-2', 'javascript-discovery'],
    kbArticle: null,
    helpKey: 'consolidationRound3',
    jobs: [],
    headlineValue: (ws) => (ws.mostRecentHttpxScan ? getHttpxResultsCount(ws.mostRecentHttpxScan) : null),
    Body: WildcardConsolidateRound3Body,
  },
  {
    id: 'decision-point',
    workflow: 'wildcard',
    title: 'Decision point',
    after: 'consolidate-round-3',
    group: null,
    kind: 'decision',
    summary: 'Capture metadata on every live web server and pick the targets worth your time.',
    headlineMetric: { kind: 'servers-profiled', rule: 'single', unit: 'servers profiled' },
    inputs: ['consolidate-round-3'],
    kbArticle: null,
    helpKey: 'decisionPoint',
    jobs: [
      { key: 'metadata' },
      { key: 'nuclei-screenshot' },
    ],
    headlineValue: (ws) => {
      const scan = ws.mostRecentMetaDataScan;
      if (!scan) return null;
      if (scan.status === 'success' || scan.status === 'completed' || scan.status === 'cancelled') {
        return typeof scan.total_urls === 'number' ? scan.total_urls : null;
      }
      return null;
    },
    Body: WildcardDecisionPointBody,
  },
  {
    id: 'nuclei',
    workflow: 'wildcard',
    title: 'Nuclei scanning',
    after: 'decision-point',
    group: null,
    kind: 'tools',
    summary: 'Scan the live web servers for known vulnerabilities with templates.',
    headlineMetric: { kind: 'findings', rule: 'single', unit: 'findings' },
    inputs: ['consolidate-round-3'],
    kbArticle: null,
    helpKey: 'wildcardNucleiScanning',
    jobs: [{ key: 'nuclei' }],
    headlineValue: (ws) =>
      typeof ws.getWildcardNucleiTotalFindings === 'function' && ws.mostRecentWildcardNucleiScan
        ? ws.getWildcardNucleiTotalFindings()
        : null,
    impactfulValue: (ws) =>
      typeof ws.getWildcardNucleiImpactfulFindings === 'function'
        ? ws.getWildcardNucleiImpactfulFindings()
        : 0,
    Body: WildcardNucleiBody,
  },
];

function hasScreenshotRunEnded(ws = {}) {
  const ended = (scan) => {
    const s = String(scan?.status || '').toLowerCase();
    return s === 'success' || s === 'completed' || s === 'cancelled';
  };
  return ended(ws.mostRecentMetaDataScan) || ended(ws.mostRecentNucleiScreenshotScan);
}

export const WILDCARD_WORKFLOW = {
  workflow: 'wildcard',
  type: 'Wildcard',
  groups: [],
  sections: WILDCARD_SECTIONS,
  kpis: [
    {
      kind: 'subdomains-found',
      label: 'Subdomains found',
      value: (ws) => sumOrNull([
        WILDCARD_SECTIONS[0].headlineValue(ws),
        WILDCARD_SECTIONS[1].headlineValue(ws),
        WILDCARD_SECTIONS[3].headlineValue(ws),
        WILDCARD_SECTIONS[5].headlineValue(ws),
      ]),
      from: ['active-enumeration', 'subdomain-scraping', 'brute-force', 'javascript-discovery'],
    },
    {
      kind: 'unique-subdomains',
      label: 'Unique subdomains',
      value: (ws) =>
        Array.isArray(ws.consolidatedSubdomains) && ws.consolidatedSubdomains.length > 0
          ? ws.consolidatedSubdomains.length
          : (typeof ws.consolidatedCount === 'number' && ws.consolidatedCount > 0 ? ws.consolidatedCount : null),
      from: (ws) => [resolveWildcardRoundSection(ws)],
    },
    {
      kind: 'live-web-servers',
      label: 'Live web servers',
      value: (ws) => (ws.mostRecentHttpxScan ? getHttpxResultsCount(ws.mostRecentHttpxScan) : null),
      from: (ws) => [resolveWildcardRoundSection(ws)],
    },
    {
      kind: 'screenshots',
      label: 'Screenshots',
      value: (ws) => (hasScreenshotRunEnded(ws) && typeof ws.screenshotCount === 'number' ? ws.screenshotCount : null),
      from: ['decision-point'],
    },
    {
      kind: 'findings',
      label: 'Findings',
      value: (ws) => WILDCARD_SECTIONS[8].headlineValue(ws),
      from: ['nuclei'],
      impactful: (ws) => WILDCARD_SECTIONS[8].impactfulValue(ws),
    },
  ],
  moreResults: [],
  overviewJobs: [{ key: 'auto-scan', confirmCancel: true }],
};

export default WILDCARD_WORKFLOW;
