import React from 'react';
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
import NestedWorkflowStepBody from '../shared/NestedWorkflowStepBody';
import { countLines } from '../../scan/adapters';
import { formatCount, parseServerTime } from '../../utils/formatters';
import {
  countedRun,
  gauSubdomainCount,
  httpxServerCount,
  lastRunCount,
  listCount,
  sumOrNull,
} from './metricHelpers';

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

function scanTimestamp(scan) {
  if (!scan || typeof scan !== 'object') return null;
  const raw = scan.completed_at || scan.updated_at || scan.created_at;
  const parsed = parseServerTime(raw);
  return typeof parsed === 'number' && Number.isFinite(parsed) ? parsed : null;
}

function latestTimestamp(scans = []) {
  let max = null;
  for (const s of scans) {
    const ts = scanTimestamp(s);
    if (ts !== null && (max === null || ts > max)) max = ts;
  }
  return max;
}

// While httpx runs again, the counts stay those of the last finished run.
const lastHttpxRun = (ws) => countedRun(ws.mostRecentHttpxScan, ws.httpxScans, httpxServerCount) || ws.mostRecentHttpxScan;
const liveServers = (ws) => lastRunCount(ws.mostRecentHttpxScan, ws.httpxScans, httpxServerCount);

// The server consolidates by itself during an Auto scan.
const autoScanConsolidates = ({ autoScan } = {}) =>
  ['running', 'pausing', 'cancelling'].includes(autoScan?.status)
  && String(autoScan.currentStep || '').startsWith('consolidate');

function isRoundHttpxFresh(httpxScan, sourceScans) {
  if (!httpxScan) return false;
  const sourceTs = latestTimestamp(sourceScans);
  if (sourceTs === null) return false;
  const httpxTs = scanTimestamp(httpxScan);
  if (httpxTs === null) return false;
  return httpxTs >= sourceTs;
}

export const WILDCARD_SECTIONS = [
  {
    id: 'active-enumeration',
    workflow: 'wildcard',
    category: 'recon',
    title: 'Active enumeration',
    parent: null,
    needs: null,
    gives: null,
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
    category: 'recon',
    title: 'Subdomain scraping',
    parent: null,
    needs: null,
    gives: null,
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
    category: 'recon',
    title: 'Consolidate and probe, round 1',
    parent: null,
    needs: null,
    gives: 'live_web_servers',
    kind: 'pipeline',
    summary: 'Merge every subdomain found so far and probe them for live web servers.',
    headlineMetric: { kind: 'live-web-servers', rule: 'single', unit: 'live web servers' },
    inputs: ['active-enumeration', 'subdomain-scraping'],
    kbArticle: null,
    helpKey: 'consolidationRound1',
    jobs: [
      { key: 'consolidate', busy: (ws) => Boolean(ws.isConsolidating) || autoScanConsolidates(ws), sectionFor: resolveWildcardRoundSection },
      { key: 'httpx', sectionFor: resolveWildcardRoundSection },
    ],
    headlineValue: liveServers,
    Body: WildcardConsolidateRound1Body,
  },
  {
    id: 'brute-force',
    workflow: 'wildcard',
    category: 'recon',
    title: 'Brute force',
    parent: 'consolidate-round-1',
    needs: null,
    gives: 'brute_force_results',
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
    category: 'recon',
    title: 'Consolidate and probe, round 2',
    parent: 'brute-force',
    needs: 'brute_force_results',
    gives: 'live_web_servers',
    kind: 'pipeline',
    summary: 'Merge again with the results of {{section:brute-force}} and probe the new subdomains.',
    headlineMetric: { kind: 'live-web-servers', rule: 'single', unit: 'live web servers' },
    inputs: ['consolidate-round-1', 'brute-force'],
    kbArticle: null,
    helpKey: 'consolidationRound2',
    jobs: [],
    headlineValue: (ws) => {
      const fresh = isRoundHttpxFresh(lastHttpxRun(ws), [
        ws.mostRecentShuffleDNSScan,
        ws.mostRecentShuffleDNSCustomScan,
        ws.mostRecentCeWLScan,
      ]);
      return fresh ? liveServers(ws) : null;
    },
    Body: WildcardConsolidateRound2Body,
  },
  {
    id: 'javascript-discovery',
    workflow: 'wildcard',
    category: 'recon',
    title: 'JavaScript and link discovery',
    parent: 'consolidate-round-1',
    needs: 'live_web_servers',
    gives: 'crawl_results',
    kind: 'tools',
    summary: 'Crawl the live web servers for subdomains in links and JavaScript.',
    headlineMetric: { kind: 'subdomains', rule: 'sum', unit: 'subdomains found' },
    inputs: ['consolidate-round-1'],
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
    category: 'recon',
    title: 'Consolidate and probe, round 3',
    parent: 'javascript-discovery',
    needs: 'crawl_results',
    gives: 'live_web_servers',
    kind: 'pipeline',
    summary: 'The final merge and probe before you choose targets.',
    headlineMetric: { kind: 'live-web-servers', rule: 'single', unit: 'live web servers' },
    inputs: ['consolidate-round-2', 'javascript-discovery'],
    kbArticle: null,
    helpKey: 'consolidationRound3',
    jobs: [],
    headlineValue: (ws) => {
      const fresh = isRoundHttpxFresh(lastHttpxRun(ws), [
        ws.mostRecentGoSpiderScan,
        ws.mostRecentSubdomainizerScan,
      ]);
      return fresh ? liveServers(ws) : null;
    },
    Body: WildcardConsolidateRound3Body,
  },
  {
    id: 'decision-point',
    workflow: 'wildcard',
    category: 'recon',
    title: 'Decision point',
    parent: null,
    needs: 'live_web_servers',
    gives: null,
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
    id: 'url-workflow',
    workflow: 'wildcard',
    category: 'enumeration',
    also: ['testing'],
    title: 'URL workflow',
    parent: 'decision-point',
    needs: 'live_web_servers',
    gives: null,
    kind: 'workflow',
    opens: 'url',
    summary: 'Work each live web server in its own URL workflow. Every one is a URL target linked to {{target}}.',
    headlineMetric: { kind: 'url-targets', rule: 'single', unit: 'URL targets' },
    inputs: ['decision-point'],
    kbArticle: null,
    helpKey: null,
    jobs: [],
    headlineValue: (ws) => {
      const count = ws.childTargetCounts?.['wildcard/url-workflow'];
      return typeof count === 'number' && count > 0 ? count : null;
    },
    Body: ({ ws, section }) => (
      <NestedWorkflowStepBody
        ws={ws}
        childType="URL"
        sectionId={section?.id || 'url-workflow'}
        workflowId={section?.workflowId || null}
      />
    ),
  },
  {
    id: 'nuclei',
    workflow: 'wildcard',
    category: 'testing',
    title: 'Nuclei scanning',
    parent: null,
    needs: 'live_web_servers',
    gives: null,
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

const WILDCARD_BY_ID = new Map(WILDCARD_SECTIONS.map((s) => [s.id, s]));
const wildcardHeadline = (id, ws) => WILDCARD_BY_ID.get(id)?.headlineValue?.(ws) ?? null;

export const WILDCARD_WORKFLOW = {
  workflow: 'wildcard',
  type: 'Wildcard',
  groups: [],
  sections: WILDCARD_SECTIONS,
  kpis: [
    {
      kind: 'subdomains',
      label: 'Subdomains',
      noun: 'subdomains',
      value: (ws) =>
        listCount(
          ws.consolidatedCount,
          ws,
          'wildcard/consolidate-round-1/consolidate',
          'wildcard/consolidate-round-2/consolidate',
          'wildcard/consolidate-round-3/consolidate'
        ),
      loaded: (ws) => ws.consolidatedCount !== null,
      from: [
        'active-enumeration',
        'subdomain-scraping',
        'consolidate-round-1',
        'brute-force',
        'consolidate-round-2',
        'javascript-discovery',
        'consolidate-round-3',
      ],
      opens: 'consolidate-round-2',
      marks: ['active-enumeration', 'subdomain-scraping', 'brute-force', 'javascript-discovery'],
      feeds: [
        'amass',
        'sublist3r',
        'assetfinder',
        'gau',
        'ctl',
        'subfinder',
        'consolidate',
        'shuffledns',
        'cewl',
        'shufflednscustom',
        'gospider',
        'subdomainizer',
      ],
      // Every round has the same changes: the lesson's own are the web servers, the subdomains are in its step.
      changes: { section: 'consolidate-round-1', step: 'wildcard/consolidate-round-1/consolidate' },
    },
    {
      kind: 'live-web-servers',
      label: 'Live web servers',
      noun: 'live web servers',
      value: liveServers,
      from: ['consolidate-round-1', 'consolidate-round-2', 'consolidate-round-3'],
      opens: 'consolidate-round-2',
      marks: ['consolidate-round-1', 'consolidate-round-2', 'consolidate-round-3'],
      feeds: ['httpx'],
      changes: { section: 'consolidate-round-1' },
    },
    {
      kind: 'targets-picked',
      label: 'URL targets picked',
      noun: 'URL targets picked',
      value: (ws) => wildcardHeadline('url-workflow', ws),
      from: ['url-workflow', 'decision-point'],
      opens: 'url-workflow',
      marks: ['decision-point', 'url-workflow'],
      feeds: [],
      detail: (ws, { finished } = {}) => (finished > 0 ? `${formatCount(finished)} finished` : ''),
    },
    {
      kind: 'findings',
      label: 'Findings',
      noun: 'findings',
      value: (ws) => wildcardHeadline('nuclei', ws),
      from: ['nuclei'],
      opens: 'nuclei',
      marks: ['nuclei'],
      feeds: ['nuclei'],
    },
  ],
  moreResults: [
    {
      kind: 'subdomains-found',
      label: 'Subdomains found',
      value: (ws) => sumOrNull([
        wildcardHeadline('active-enumeration', ws),
        wildcardHeadline('subdomain-scraping', ws),
        wildcardHeadline('brute-force', ws),
        wildcardHeadline('javascript-discovery', ws),
      ]),
      from: ['active-enumeration', 'subdomain-scraping', 'brute-force', 'javascript-discovery'],
    },
    {
      kind: 'screenshots',
      label: 'Screenshots',
      value: (ws) => (hasScreenshotRunEnded(ws) && typeof ws.screenshotCount === 'number' ? ws.screenshotCount : null),
      from: ['decision-point'],
    },
  ],
  overviewJobs: [{ key: 'auto-scan', confirmCancel: true }],
};

export default WILDCARD_WORKFLOW;
