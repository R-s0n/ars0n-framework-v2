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
import { countOf, formatCount } from '../../utils/formatters';
import {
  sumOrNull,
  attackSectionFindings,
  attackToolsCounted,
  listCount,
  threatFlowMappedSummary,
} from './metricHelpers';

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

// Four attack sections operate on endpoint/URL lists directly and never read
// attack vectors: they sit under `endpoints`, stay open, and omit the vector
// configure sentence.
const ENDPOINT_ATTACK_ORDER = ['access-bypass', 'graphql', 'sensitive-leak', 'exposed-git'];
const VECTOR_ATTACK_ORDER = ['xss', 'sqli', 'cmdi', 'lfi', 'redirect-ssrf', 'cache', 'smuggling', 'misc'];
const ENDPOINT_ATTACK_SET = new Set(ENDPOINT_ATTACK_ORDER);

const ATTACK_MAP = new Map(
  ATTACK_TOOL_SECTIONS.map((sec) => {
    const isEndpointFed = ENDPOINT_ATTACK_SET.has(sec.key);
    const isMisc = sec.key === 'misc';
    const lead = ATTACK_SECTION_LEADS[sec.key] || '';
    return [
      sec.key,
      {
        id: sec.key,
        workflow: 'url',
        category: 'testing',
        title: ATTACK_SECTION_TITLES[sec.key] || sec.title,
        parent: isEndpointFed ? 'endpoints' : 'attack-vectors',
        needs: isEndpointFed || isMisc ? null : 'attack_vectors',
        gives: null,
        kind: 'attack',
        summary: isEndpointFed
          ? lead
          : `${lead} Each tool's Configure picks which vectors it runs on.`,
        headlineMetric: { kind: 'findings', rule: 'sum', unit: 'findings' },
        inputs: isEndpointFed ? ['endpoints'] : ['attack-vectors'],
        kbArticle: null,
        helpKey: `attackTools:${sec.key}`,
        actions: isEndpointFed
          ? undefined
          : (ws) => [
              { label: 'Attack vectors', onClick: () => ws.handleOpenUniqueAttackVectorsModal?.() },
            ],
        jobs: sec.tools.map((t) => ({ key: t.key })),
        headlineValue: (ws) => attackSectionFindings(ws, sec.tools),
        eligibleVectorsCount: isEndpointFed
          ? undefined
          : (ws) => {
              const first = sec.tools[0];
              const elig = first ? ws.vectorToolStatus?.[first.key]?.eligibility : null;
              return typeof elig?.eligible === 'number' ? elig.eligible : null;
            },
        Body: ({ ws }) => <URLAttackToolSectionBody ws={ws} section={sec} />,
      },
    ];
  })
);

const ENDPOINT_ATTACK_SECTIONS = ENDPOINT_ATTACK_ORDER
  .map((k) => ATTACK_MAP.get(k))
  .filter(Boolean);

const VECTOR_ATTACK_SECTIONS = [
  ...VECTOR_ATTACK_ORDER.map((k) => ATTACK_MAP.get(k)).filter(Boolean),
  ...[...ATTACK_MAP.values()].filter(
    (s) => !ENDPOINT_ATTACK_SET.has(s.id) && !VECTOR_ATTACK_ORDER.includes(s.id)
  ),
];

const ALL_ATTACK_SECTIONS = [...ENDPOINT_ATTACK_SECTIONS, ...VECTOR_ATTACK_SECTIONS];

export const URL_SECTIONS = [
  {
    id: 'starting-point',
    workflow: 'url',
    category: 'enumeration',
    title: 'Starting point',
    parent: null,
    needs: null,
    gives: null,
    kind: 'tools',
    summary: 'Record the app while you use it, replay and change its requests, then probe its routing and WAF.',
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
    category: 'enumeration',
    title: 'HTTP request flows',
    parent: 'starting-point',
    needs: null,
    gives: null,
    kind: 'analysis',
    summary: 'Find the requests that belong together, then build your own flows to test the logic of the app.',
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
    category: 'enumeration',
    title: 'Authentication',
    parent: null,
    needs: null,
    gives: null,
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
    category: 'enumeration',
    title: 'Authorization',
    parent: 'authentication',
    needs: null,
    gives: null,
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
    category: 'enumeration',
    title: 'Archive and JavaScript mining',
    parent: null,
    needs: null,
    gives: null,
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
        c.waybackurls?.total ?? null,
        c.linkfinder?.total ?? null,
        c.gau?.total ?? null,
      ]);
    },
    Body: URLArchiveJsMiningBody,
  },
  {
    id: 'live-crawling',
    workflow: 'url',
    category: 'enumeration',
    title: 'Live target crawling',
    parent: null,
    needs: null,
    gives: null,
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
        c.katana?.total ?? null,
        c.gospider?.total ?? null,
      ]);
    },
    Body: URLLiveCrawlingBody,
  },
  {
    id: 'endpoints',
    workflow: 'url',
    category: 'enumeration',
    title: 'Target URL endpoints',
    parent: null,
    needs: null,
    gives: 'valid_endpoints',
    keepChildrenOpen: true,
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
    category: 'enumeration',
    title: 'Hidden vectors: chunking',
    parent: 'endpoints',
    needs: 'valid_endpoints',
    gives: null,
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
    category: 'enumeration',
    title: 'Hidden vectors: brute force',
    parent: 'endpoints',
    needs: null,
    gives: null,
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
  ...ENDPOINT_ATTACK_SECTIONS,
  {
    id: 'attack-vectors',
    workflow: 'url',
    category: 'enumeration',
    title: 'Consolidate attack vectors',
    parent: null,
    needs: null,
    gives: 'attack_vectors',
    foldLabel: 'attack steps',
    kind: 'pipeline',
    summary: 'Turn endpoints into a ranked list of inputs to attack.',
    headlineMetric: { kind: 'attack-vectors', rule: 'unique', unit: 'attack vectors' },
    inputs: ['endpoints', 'hidden-vectors-chunking', 'hidden-vectors-brute-force'],
    kbArticle: null,
    howItWorks:
      'Consolidate gathers every input point from {{section:endpoints}}, {{section:hidden-vectors-chunking}} and {{section:hidden-vectors-brute-force}}. Investigate sends a harmless marker to each and records where it reflects. Triage ranks the vectors so every attack step starts with the most promising ones.',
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
  ...VECTOR_ATTACK_SECTIONS,
  {
    id: 'threat-modeling',
    workflow: 'url',
    category: 'testing',
    title: 'Threat modeling',
    parent: null,
    needs: null,
    gives: null,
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
    category: 'testing',
    title: 'Threat model results',
    parent: 'threat-modeling',
    needs: null,
    gives: null,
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

const URL_BY_ID = new Map(URL_SECTIONS.map((s) => [s.id, s]));
const urlHeadline = (id, ws) => URL_BY_ID.get(id)?.headlineValue?.(ws) ?? null;

const ATTACK_IDS = ALL_ATTACK_SECTIONS.map((s) => s.id);

function requestFlowTotals(ws) {
  const { flows, built_flows: built } = ws.flowCardMetrics || {};
  if (!flows?.available) return null;
  const totals = { detected: Number(flows.value) || 0, built: built?.available ? Number(built.value) || 0 : 0 };
  // Without a recorded request nothing has looked for flows yet.
  return totals.detected + totals.built > 0 || flows.parts?.captures > 0 ? totals : null;
}

export const URL_WORKFLOW = {
  workflow: 'url',
  type: 'URL',
  groups: [],
  sections: URL_SECTIONS,
  kpis: [
    {
      kind: 'endpoints',
      label: 'Endpoints',
      noun: 'endpoints',
      value: (ws) => listCount(ws.consolidatedEndpointCount, ws, 'url/endpoints/consolidate'),
      loaded: (ws) => ws.consolidatedEndpointCount !== null,
      from: ['starting-point', 'archive-js-mining', 'live-crawling', 'endpoints'],
      opens: 'endpoints',
      marks: ['starting-point', 'archive-js-mining', 'live-crawling', 'endpoints'],
      feeds: ['waybackurls', 'linkfinder-url', 'gau-url', 'katana-url', 'gospider-url', 'consolidate-endpoints'],
    },
    {
      kind: 'request-flows',
      label: 'Request flows',
      noun: 'request flows',
      value: (ws) => {
        const totals = requestFlowTotals(ws);
        return totals && totals.detected + totals.built;
      },
      loaded: (ws) => ws.flowCardMetrics !== null,
      from: ['request-flows'],
      opens: 'request-flows',
      marks: ['request-flows'],
      feeds: ['flow-detection'],
      note: (ws) => {
        const totals = requestFlowTotals(ws);
        return totals?.built ? `${formatCount(totals.detected)} detected, ${formatCount(totals.built)} built by you` : '';
      },
    },
    {
      kind: 'attack-vectors',
      label: 'Attack vectors',
      noun: 'attack vectors',
      value: (ws) => listCount(ws.attackVectorCounts?.total, ws, 'url/attack-vectors/consolidate'),
      loaded: (ws) => typeof ws.attackVectorCounts?.total === 'number',
      from: ['hidden-vectors-chunking', 'hidden-vectors-brute-force', 'attack-vectors'],
      opens: 'attack-vectors',
      marks: ['hidden-vectors-chunking', 'hidden-vectors-brute-force', 'attack-vectors'],
      feeds: ['arjun', 'x8', 'ffuf', 'consolidate-attack-vectors'],
    },
    {
      kind: 'threats',
      label: 'Threats',
      noun: 'threats',
      value: (ws) =>
        listCount(ws.threatModelResultCount, ws, 'url/threat-modeling/stride', 'url/threat-model-results/review'),
      loaded: (ws) => ws.threatModelResultCount !== null,
      from: ['threat-modeling', 'threat-model-results'],
      opens: 'threat-model-results',
      marks: ['threat-modeling', 'threat-model-results'],
      feeds: [],
    },
    {
      kind: 'findings',
      label: 'Findings',
      noun: 'findings',
      value: (ws) =>
        ws.vectorToolsLoaded === false ? null : sumOrNull(ALL_ATTACK_SECTIONS.map((s) => s.headlineValue(ws))),
      loaded: (ws) => ws.vectorToolsLoaded !== false,
      from: ['xss', ...ATTACK_IDS.filter((id) => id !== 'xss')],
      opens: 'xss',
      marks: ATTACK_IDS,
      feeds: ALL_ATTACK_SECTIONS.flatMap((s) => s.jobs.map((job) => job.key)),
      detail: (ws) => {
        const tools = attackToolsCounted(ws);
        return tools > 0 ? `from ${countOf(tools, 'tools')}` : '';
      },
    },
  ],
  moreResults: [
    {
      kind: 'parameters',
      label: 'Parameters found',
      value: (ws) => urlHeadline('hidden-vectors-chunking', ws),
      from: ['hidden-vectors-chunking'],
    },
    {
      kind: 'fuzz-findings',
      label: 'Fuzz findings',
      value: (ws) => urlHeadline('hidden-vectors-brute-force', ws),
      from: ['hidden-vectors-brute-force'],
    },
  ],
  overviewJobs: [],
};

export default URL_WORKFLOW;
