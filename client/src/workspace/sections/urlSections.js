import React from 'react';
import { ATTACK_TOOL_SECTIONS } from '../../data/attackTools';
import {
  URLStartingPointBody,
  URLRequestFlowsBody,
  URLAuthenticationBody,
  URLAuthorizationBody,
  URLArchiveJsMiningBody,
  URLLiveCrawlingBody,
  URLEndpointsBody,
  URLHiddenVectorsChunkingBody,
  URLHiddenVectorsBruteForceBody,
  URLAttackVectorsBody,
} from '../url/URLReconSectionBodies';
import {
  URLAttackToolSectionBody,
  URLThreatModelingBody,
  URLThreatModelResultsBody,
} from '../url/URLAttackSectionBodies';
import {
  sumOrNull,
  attackSectionFindings,
  threatFlowMappedSummary,
} from './metricHelpers';

export const URL_RAIL_GROUPS = [
  { id: 'recon', label: 'Recon', order: 1 },
  { id: 'attack-tools', label: 'Attack tools', order: 2 },
  { id: 'threat-modeling', label: 'Threat modeling', order: 3 },
];

export const ATTACK_SECTION_TITLES = {
  xss: 'Cross-site scripting',
  sqli: 'SQL and NoSQL injection',
  cmdi: 'Command injection and SSTI',
  lfi: 'Local file inclusion',
  'redirect-ssrf': 'Server-side request forgery',
  cache: 'Web cache poisoning',
  smuggling: 'Request smuggling',
  'access-bypass': '403 and access bypass',
  graphql: 'GraphQL',
  'sensitive-leak': 'Secrets and data leaks',
  'exposed-git': 'Exposed Git directories',
  misc: 'Miscellaneous',
};

export const ATTACK_SECTION_LEADS = {
  xss: "Find inputs that let you run your own script in a user's browser.",
  sqli: 'Find inputs that reach a SQL or NoSQL query.',
  cmdi: 'Find inputs that reach a system command or a server-side template.',
  lfi: 'Find inputs that make the server read a local file.',
  'redirect-ssrf': 'Find inputs that redirect users or make the server send requests where you point it.',
  cache: 'Find responses a cache stores and serves to other users.',
  smuggling: 'Find front-end and back-end servers that disagree on where a request ends.',
  'access-bypass': 'Find pages that answer 403 but open with a changed path, method or header.',
  graphql: 'Find GraphQL endpoints and test what their schema exposes.',
  'sensitive-leak': 'Find secrets and sensitive data the target exposes.',
  'exposed-git': 'Find Git directories the server exposes and rebuild the code from them.',
  misc: 'Test file uploads, JSON web tokens and prototype pollution.',
};

const RECON_SECTIONS = [
  {
    id: 'starting-point',
    workflow: 'url',
    title: 'Starting point',
    after: null,
    group: 'recon',
    kind: 'tools',
    summary: 'Crawl the app by hand with the extension recording, then probe its routing and WAF.',
    headlineMetric: { kind: 'direct-endpoints', rule: 'single', unit: 'direct endpoints' },
    inputs: [],
    kbArticle: null,
    helpKey: 'urlManualCrawling',
    jobs: [{ key: 'waf-probe' }],
    headlineValue: (ws) =>
      typeof ws.manualCrawlDirectCount === 'number' && ws.manualCrawlDirectCount > 0
        ? ws.manualCrawlDirectCount
        : null,
    Body: URLStartingPointBody,
  },
  {
    id: 'request-flows',
    workflow: 'url',
    title: 'HTTP request flows',
    after: 'starting-point',
    group: 'recon',
    kind: 'analysis',
    summary: 'Turn the recorded requests into flows you can replay, edit and build on.',
    headlineMetric: { kind: 'flows', rule: 'single', unit: 'flows' },
    inputs: [],
    kbArticle: null,
    helpKey: 'urlHttpRequestFlows',
    jobs: [{ key: 'flow-detection' }],
    headlineValue: (ws) =>
      ws.flowCardMetrics?.flows?.available ? ws.flowCardMetrics.flows.value : null,
    Body: URLRequestFlowsBody,
  },
  {
    id: 'authentication',
    workflow: 'url',
    title: 'Authentication',
    after: 'request-flows',
    group: 'recon',
    kind: 'form',
    summary: 'Record how the app signs users in and keep its sessions alive.',
    headlineMetric: { kind: 'auth-flows', rule: 'single', unit: 'auth flows' },
    inputs: [],
    kbArticle: null,
    helpKey: 'urlAuthentication',
    jobs: [],
    headlineValue: (ws) =>
      typeof ws.authFlowCounts?.total === 'number' && ws.authFlowCounts.total > 0
        ? ws.authFlowCounts.total
        : null,
    Body: URLAuthenticationBody,
  },
  {
    id: 'authorization',
    workflow: 'url',
    title: 'Authorization',
    after: 'authentication',
    group: 'recon',
    kind: 'form',
    summary: 'Model who can do what: identities, roles and access rules.',
    headlineMetric: { kind: 'access-rules', rule: 'single', unit: 'access rules' },
    inputs: [],
    kbArticle: null,
    helpKey: 'urlAuthorization',
    jobs: [],
    headlineValue: (ws) =>
      typeof ws.authzCounts?.rules === 'number' && ws.authzCounts.rules > 0
        ? ws.authzCounts.rules
        : null,
    Body: URLAuthorizationBody,
  },
  {
    id: 'archive-js-mining',
    workflow: 'url',
    title: 'Archive and JavaScript mining',
    after: 'authorization',
    group: 'recon',
    kind: 'tools',
    summary: 'Pull past URLs from web archives and endpoints from JavaScript files.',
    headlineMetric: { kind: 'endpoints', rule: 'sum', unit: 'endpoints found' },
    inputs: [],
    kbArticle: null,
    helpKey: 'urlDiscovery',
    jobs: [
      { key: 'waybackurls' },
      { key: 'linkfinder-url' },
      { key: 'gau-url' },
    ],
    headlineValue: (ws) => {
      const c = ws.toolEndpointCounts || {};
      return sumOrNull([
        typeof c.waybackurls === 'number' ? c.waybackurls : null,
        typeof c.linkfinder === 'number' ? c.linkfinder : null,
        typeof c.gau === 'number' ? c.gau : null,
      ]);
    },
    Body: URLArchiveJsMiningBody,
  },
  {
    id: 'live-crawling',
    workflow: 'url',
    title: 'Live target crawling',
    after: 'archive-js-mining',
    group: 'recon',
    kind: 'tools',
    summary: 'Crawl the live app for endpoints.',
    headlineMetric: { kind: 'endpoints', rule: 'sum', unit: 'endpoints found' },
    inputs: [],
    kbArticle: null,
    helpKey: 'urlDiscovery',
    jobs: [
      { key: 'katana-url' },
      { key: 'gospider-url' },
    ],
    headlineValue: (ws) => {
      const c = ws.toolEndpointCounts || {};
      return sumOrNull([
        typeof c.katana === 'number' ? c.katana : null,
        typeof c.gospider === 'number' ? c.gospider : null,
      ]);
    },
    Body: URLLiveCrawlingBody,
  },
  {
    id: 'endpoints',
    workflow: 'url',
    title: 'Target URL endpoints',
    after: 'live-crawling',
    group: 'recon',
    kind: 'pipeline',
    summary: 'Merge every endpoint found so far and check which ones are real.',
    headlineMetric: { kind: 'endpoints', rule: 'unique', unit: 'endpoints' },
    inputs: ['starting-point', 'archive-js-mining', 'live-crawling'],
    kbArticle: null,
    helpKey: 'urlTargetEndpoints',
    jobs: [
      { key: 'consolidate-endpoints', busy: (ws) => Boolean(ws.isConsolidatingEndpoints) },
      { key: 'endpoint-scan' },
    ],
    headlineValue: (ws) =>
      typeof ws.consolidatedEndpointCount === 'number' && ws.consolidatedEndpointCount > 0
        ? ws.consolidatedEndpointCount
        : null,
    Body: URLEndpointsBody,
  },
  {
    id: 'hidden-vectors-chunking',
    workflow: 'url',
    title: 'Hidden vectors: chunking',
    after: 'endpoints',
    group: 'recon',
    kind: 'tools',
    summary: 'Find hidden parameters by sending candidate names in chunks.',
    headlineMetric: { kind: 'parameters', rule: 'sum', unit: 'parameters found' },
    inputs: ['endpoints'],
    kbArticle: null,
    helpKey: 'urlHiddenAttackVectorFuzzingChunking',
    jobs: [
      { key: 'arjun' },
      { key: 'x8' },
    ],
    headlineValue: (ws) => {
      if (!ws.mostRecentArjunScan && !ws.mostRecentX8Scan) return null;
      return (ws.mostRecentArjunScan?.parameters_found || 0) + (ws.mostRecentX8Scan?.parameters_found || 0);
    },
    Body: URLHiddenVectorsChunkingBody,
  },
  {
    id: 'hidden-vectors-brute-force',
    workflow: 'url',
    title: 'Hidden vectors: brute force',
    after: 'hidden-vectors-chunking',
    group: 'recon',
    kind: 'tools',
    summary: 'Brute-force hidden content and parameters with wordlists.',
    headlineMetric: { kind: 'findings', rule: 'single', unit: 'findings' },
    inputs: ['endpoints'],
    kbArticle: null,
    helpKey: 'urlHiddenAttackVectorFuzzingBruteForce',
    jobs: [{ key: 'ffuf' }],
    headlineValue: (ws) =>
      ws.ffufRun || (typeof ws.ffufFindingCount === 'number' && ws.ffufFindingCount > 0)
        ? Number(ws.ffufFindingCount || 0)
        : null,
    Body: URLHiddenVectorsBruteForceBody,
  },
  {
    id: 'attack-vectors',
    workflow: 'url',
    title: 'Consolidate attack vectors',
    after: 'hidden-vectors-brute-force',
    group: 'recon',
    kind: 'pipeline',
    summary: 'Turn endpoints into a ranked list of inputs to attack.',
    headlineMetric: { kind: 'attack-vectors', rule: 'unique', unit: 'attack vectors' },
    inputs: ['endpoints', 'hidden-vectors-chunking', 'hidden-vectors-brute-force'],
    kbArticle: null,
    howItWorks:
      'Consolidate gathers every input point from {{section:endpoints}}, {{section:hidden-vectors-chunking}} and {{section:hidden-vectors-brute-force}}. Investigate sends a harmless marker to each and records where it reflects. Triage ranks the vectors so every section in Attack tools starts with the most promising ones.',
    helpKey: 'urlConsolidateAttackVectors',
    jobs: [
      { key: 'consolidate-attack-vectors', busy: (ws) => Boolean(ws.isConsolidatingAttackVectors) },
      { key: 'reflection-probe' },
      { key: 'triage' },
    ],
    headlineValue: (ws) =>
      typeof ws.attackVectorCounts?.total === 'number' && ws.attackVectorCounts.total > 0
        ? ws.attackVectorCounts.total
        : null,
    Body: URLAttackVectorsBody,
  },
];

const ATTACK_SECTIONS = ATTACK_TOOL_SECTIONS.map((sec, idx) => ({
  id: sec.key,
  workflow: 'url',
  title: ATTACK_SECTION_TITLES[sec.key] || sec.title,
  after: idx === 0 ? 'attack-vectors' : ATTACK_TOOL_SECTIONS[idx - 1].key,
  group: 'attack-tools',
  kind: 'tools',
  summary: `${ATTACK_SECTION_LEADS[sec.key] || ''} Each tool's Configure picks which vectors it runs on.`,
  headlineMetric: { kind: 'findings', rule: 'sum', unit: 'findings' },
  inputs: ['attack-vectors'],
  kbArticle: null,
  helpKey: `attackTools:${sec.key}`,
  actions: (ws) => [
    { label: 'Attack vectors', onClick: () => ws.handleOpenUniqueAttackVectorsModal?.() },
  ],
  jobs: sec.tools.map((t) => ({ key: t.key })),
  headlineValue: (ws) => attackSectionFindings(ws, sec.tools),
  eligibleVectorsCount: (ws) => {
    const first = sec.tools[0];
    const elig = first ? ws.vectorToolStatus?.[first.key]?.eligibility : null;
    return typeof elig?.eligible === 'number' ? elig.eligible : null;
  },
  Body: ({ ws }) => <URLAttackToolSectionBody ws={ws} section={sec} />,
}));

const LAST_ATTACK_KEY = ATTACK_TOOL_SECTIONS[ATTACK_TOOL_SECTIONS.length - 1].key;

const THREAT_SECTIONS = [
  {
    id: 'threat-modeling',
    workflow: 'url',
    title: 'Threat modeling',
    after: LAST_ATTACK_KEY,
    group: 'threat-modeling',
    kind: 'form',
    summary: 'Model threats with STRIDE: questions, mechanisms, objects and controls.',
    headlineMetric: { kind: 'model-details', rule: 'sum', unit: 'model details' },
    inputs: [],
    kbArticle: null,
    helpKey: 'threatModeling',
    jobs: [],
    headlineValue: (ws) => {
      const c = ws.threatModelCounts;
      if (!c) return null;
      const sum = (c.questions || 0) + (c.mechanisms || 0) + (c.notableObjects || 0) + (c.securityControls || 0);
      return sum > 0 ? sum : null;
    },
    Body: URLThreatModelingBody,
  },
  {
    id: 'threat-model-results',
    workflow: 'url',
    title: 'Threat model results',
    after: 'threat-modeling',
    group: 'threat-modeling',
    kind: 'analysis',
    summary: 'Every documented threat by STRIDE category, with its status and evidence.',
    headlineMetric: { kind: 'threats', rule: 'single', unit: 'threats' },
    inputs: ['threat-modeling'],
    kbArticle: null,
    helpKey: 'urlThreatModelResults',
    jobs: [],
    headlineValue: (ws) =>
      typeof ws.threatModelResultCount === 'number' && ws.threatModelResultCount > 0
        ? ws.threatModelResultCount
        : null,
    summaryCount: (ws) => threatFlowMappedSummary(ws),
    Body: URLThreatModelResultsBody,
  },
];

export const URL_SECTIONS = [
  ...RECON_SECTIONS,
  ...ATTACK_SECTIONS,
  ...THREAT_SECTIONS,
];

export const URL_WORKFLOW = {
  workflow: 'url',
  type: 'URL',
  groups: URL_RAIL_GROUPS,
  sections: URL_SECTIONS,
  kpis: [
    {
      kind: 'endpoints',
      label: 'Endpoints',
      value: (ws) => RECON_SECTIONS[6].headlineValue(ws),
      from: ['endpoints'],
    },
    {
      kind: 'parameters',
      label: 'Parameters found',
      value: (ws) => RECON_SECTIONS[7].headlineValue(ws),
      from: ['hidden-vectors-chunking'],
    },
    {
      kind: 'fuzz-findings',
      label: 'Fuzz findings',
      value: (ws) => RECON_SECTIONS[8].headlineValue(ws),
      from: ['hidden-vectors-brute-force'],
    },
    {
      kind: 'attack-vectors',
      label: 'Attack vectors',
      value: (ws) => RECON_SECTIONS[9].headlineValue(ws),
      from: ['attack-vectors'],
    },
    {
      kind: 'tool-findings',
      label: 'Tool findings',
      value: (ws) => sumOrNull(ATTACK_SECTIONS.map((s) => s.headlineValue(ws))),
      from: ['xss'],
      footer: (ws) => {
        const scannedTools = Object.values(ws.vectorToolStatus || {}).filter((st) => Boolean(st?.scan)).length;
        return scannedTools > 0
          ? `from ${scannedTools} ${scannedTools === 1 ? 'tool' : 'tools'}`
          : 'from Attack tools';
      },
    },
    {
      kind: 'threats',
      label: 'Threats',
      value: (ws) => THREAT_SECTIONS[1].headlineValue(ws),
      from: ['threat-model-results'],
    },
  ],
  moreResults: [],
  overviewJobs: [],
};

export default URL_WORKFLOW;
