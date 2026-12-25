import {
  CompanyNetworkRangesBody,
  CompanyLiveWebServersBody,
  CompanyRootDomainsNoKeyBody,
  CompanyRootDomainsApiKeyBody,
  CompanyConsolidateRootDomainsBody,
  CompanyCloudAssetsDnsBody,
  CompanyCloudAssetsBruteForceBody,
  CompanyAttackSurfaceBody,
  CompanyNucleiBody,
} from '../company/CompanySectionBodies';
import {
  domainsFromScan,
  cloudEnumAssetCount,
  sumOrNull,
  attackSurfaceTotal,
} from './metricHelpers';

export const COMPANY_SECTIONS = [
  {
    id: 'network-ranges',
    workflow: 'company',
    title: 'ASN and network ranges',
    after: null,
    group: null,
    kind: 'tools',
    summary: 'Find the ASNs and network ranges the company owns.',
    headlineMetric: { kind: 'network-ranges', rule: 'sum', unit: 'network ranges found' },
    inputs: [],
    kbArticle: null,
    helpKey: 'companyNetworkRanges',
    jobs: [
      { key: 'amass-intel' },
      { key: 'metabigor-company' },
    ],
    headlineValue: (ws) => sumOrNull([
      ws.mostRecentAmassIntelScan ? (ws.amassIntelNetworkRanges?.length ?? 0) : null,
      ws.mostRecentMetabigorCompanyScan ? (ws.metabigorNetworkRanges?.length ?? 0) : null,
    ]),
    Body: CompanyNetworkRangesBody,
  },
  {
    id: 'live-web-servers',
    workflow: 'company',
    title: 'Live web servers (on-prem)',
    after: 'network-ranges',
    group: null,
    kind: 'pipeline',
    summary: 'Consolidate the network ranges, scan them for live IPs and find the web servers on them.',
    headlineMetric: { kind: 'live-web-servers', rule: 'single', unit: 'live web servers' },
    inputs: ['network-ranges'],
    kbArticle: null,
    helpKey: 'companyLiveWebServers',
    jobs: [
      { key: 'consolidate-network-ranges', busy: (ws) => Boolean(ws.isConsolidatingNetworkRanges) },
      { key: 'ip-port' },
      { key: 'company-metadata' },
    ],
    headlineValue: (ws) =>
      ws.mostRecentIPPortScan && typeof ws.mostRecentIPPortScan.live_web_servers_found === 'number'
        ? ws.mostRecentIPPortScan.live_web_servers_found
        : null,
    Body: CompanyLiveWebServersBody,
  },
  {
    id: 'root-domains-no-key',
    workflow: 'company',
    title: 'Root domains (no API key)',
    after: 'live-web-servers',
    group: null,
    kind: 'tools',
    summary: 'Find root domains with sources that need no API key.',
    headlineMetric: { kind: 'domains', rule: 'sum', unit: 'domains found' },
    inputs: [],
    kbArticle: null,
    helpKey: 'companyRootDomainDiscovery',
    jobs: [
      { key: 'ctl-company' },
      { key: 'google-dorking', busy: (ws) => Boolean(ws.isGoogleDorkingScanning) },
    ],
    headlineValue: (ws) => {
      const ctl = domainsFromScan(ws.mostRecentCTLCompanyScan);
      const gd = ws.googleDorkingDomains?.length || 0;
      const rw = ws.reverseWhoisDomains?.length || 0;
      if (ctl === null && gd === 0 && rw === 0) return null;
      return (ctl || 0) + gd + rw;
    },
    Body: CompanyRootDomainsNoKeyBody,
  },
  {
    id: 'root-domains-api-key',
    workflow: 'company',
    title: 'Root domains (API key)',
    after: 'root-domains-no-key',
    group: null,
    kind: 'tools',
    summary: 'Find root domains the company owns using paid and keyed data sources.',
    headlineMetric: { kind: 'domains', rule: 'sum', unit: 'domains found' },
    inputs: [],
    kbArticle: null,
    howItWorks:
      'These tools need an API key or a paid plan. Each finds root domains the company owns that no-key sources miss. Keys live in Settings, API keys; a card without its key says so and links there.',
    helpKey: 'companyRootDomainDiscoveryAPI',
    actions: (ws) => [
      { label: 'API keys', onClick: () => ws.setShowAPIKeysConfigModal?.(true) },
    ],
    jobs: [
      { key: 'securitytrails-company' },
      { key: 'github-recon' },
      { key: 'shodan-company' },
      { key: 'censys-company' },
    ],
    headlineValue: (ws) => sumOrNull([
      domainsFromScan(ws.mostRecentSecurityTrailsCompanyScan),
      domainsFromScan(ws.mostRecentGitHubReconScan),
      domainsFromScan(ws.mostRecentShodanCompanyScan),
      domainsFromScan(ws.mostRecentCensysCompanyScan),
    ]),
    Body: CompanyRootDomainsApiKeyBody,
  },
  {
    id: 'consolidate-root-domains',
    workflow: 'company',
    title: 'Consolidate root domains',
    after: 'root-domains-api-key',
    group: null,
    kind: 'pipeline',
    summary:
      'Merge every root domain from {{section:root-domains-no-key}} and {{section:root-domains-api-key}}, investigate them and create wildcard targets.',
    headlineMetric: { kind: 'root-domains', rule: 'unique', unit: 'root domains' },
    inputs: ['root-domains-no-key', 'root-domains-api-key'],
    kbArticle: null,
    helpKey: 'companyConsolidateRootDomains',
    jobs: [
      { key: 'consolidate-company-domains', busy: (ws) => Boolean(ws.isConsolidatingCompanyDomains) },
      { key: 'investigate' },
    ],
    headlineValue: (ws) =>
      typeof ws.consolidatedCompanyDomainsCount === 'number' && ws.consolidatedCompanyDomainsCount > 0
        ? ws.consolidatedCompanyDomainsCount
        : null,
    Body: CompanyConsolidateRootDomainsBody,
  },
  {
    id: 'cloud-assets-dns',
    workflow: 'company',
    title: 'Cloud assets (DNS)',
    after: 'consolidate-root-domains',
    group: null,
    kind: 'tools',
    summary: 'Enumerate DNS for the root domains to find cloud-hosted assets.',
    headlineMetric: { kind: 'cloud-assets', rule: 'single', unit: 'cloud assets' },
    inputs: ['consolidate-root-domains'],
    kbArticle: null,
    helpKey: 'companySubdomainEnumeration',
    jobs: [
      { key: 'amass-enum-company' },
      { key: 'dnsx-company' },
    ],
    headlineValue: (ws) =>
      ws.mostRecentAmassEnumCompanyScanStatus || (ws.amassEnumCompanyCloudDomains?.length > 0)
        ? (ws.amassEnumCompanyCloudDomains?.length ?? 0)
        : null,
    Body: CompanyCloudAssetsDnsBody,
  },
  {
    id: 'cloud-assets-brute-force',
    workflow: 'company',
    title: 'Cloud assets (brute force and crawl)',
    after: 'cloud-assets-dns',
    group: null,
    kind: 'tools',
    summary: 'Guess cloud storage names and crawl for more cloud assets.',
    headlineMetric: { kind: 'cloud-assets', rule: 'sum', unit: 'cloud assets found' },
    inputs: ['consolidate-root-domains'],
    kbArticle: null,
    helpKey: 'companyBruteForceCrawl',
    jobs: [
      { key: 'cloud-enum' },
      { key: 'katana-company' },
    ],
    headlineValue: (ws) => sumOrNull([
      cloudEnumAssetCount(ws.mostRecentCloudEnumScan),
      ws.mostRecentKatanaCompanyScanStatus || (ws.katanaCompanyCloudAssets?.length > 0)
        ? (ws.katanaCompanyCloudAssets?.length ?? 0)
        : null,
    ]),
    Body: CompanyCloudAssetsBruteForceBody,
  },
  {
    id: 'attack-surface',
    workflow: 'company',
    title: 'Full attack surface',
    after: 'cloud-assets-brute-force',
    group: null,
    kind: 'pipeline',
    summary: "{{target}}'s consolidated attack surface: explore it, manage it and map it.",
    headlineMetric: { kind: 'assets', rule: 'sum', unit: 'assets' },
    inputs: [
      'network-ranges',
      'live-web-servers',
      'consolidate-root-domains',
      'cloud-assets-dns',
      'cloud-assets-brute-force',
    ],
    kbArticle: null,
    helpKey: 'companyDecisionPoint',
    jobs: [
      { key: 'consolidate-attack-surface', busy: (ws) => Boolean(ws.isConsolidatingAttackSurface) },
      { key: 'investigate-fqdns', busy: (ws) => Boolean(ws.isInvestigatingFQDNs) },
    ],
    headlineValue: (ws) => attackSurfaceTotal(ws),
    Body: CompanyAttackSurfaceBody,
  },
  {
    id: 'nuclei',
    workflow: 'company',
    title: 'Nuclei scanning',
    after: 'attack-surface',
    group: null,
    kind: 'tools',
    summary: 'Scan the attack surface for known vulnerabilities with templates.',
    headlineMetric: { kind: 'findings', rule: 'single', unit: 'findings' },
    inputs: ['attack-surface'],
    kbArticle: null,
    helpKey: 'companyNucleiScanning',
    jobs: [{ key: 'nuclei' }],
    headlineValue: (ws) =>
      typeof ws.getNucleiTotalFindings === 'function' && ws.mostRecentNucleiScan
        ? ws.getNucleiTotalFindings()
        : null,
    impactfulValue: (ws) =>
      typeof ws.getNucleiImpactfulFindings === 'function' ? ws.getNucleiImpactfulFindings() : 0,
    Body: CompanyNucleiBody,
  },
];

export const COMPANY_WORKFLOW = {
  workflow: 'company',
  type: 'Company',
  groups: [],
  sections: COMPANY_SECTIONS,
  kpis: [
    {
      kind: 'network-ranges',
      label: 'Network ranges',
      value: (ws) => COMPANY_SECTIONS[0].headlineValue(ws),
      from: ['network-ranges'],
    },
    {
      kind: 'ip-addresses',
      label: 'IP addresses',
      value: (ws) => (attackSurfaceTotal(ws) === null ? null : Number(ws.attackSurfaceIPAddressesCount || 0)),
      from: ['attack-surface'],
      footer: (ws) => (attackSurfaceTotal(ws) === null ? 'After Consolidate in {{section:attack-surface}}' : null),
    },
    {
      kind: 'root-domains',
      label: 'Root domains',
      value: (ws) => COMPANY_SECTIONS[4].headlineValue(ws),
      from: ['consolidate-root-domains'],
    },
    {
      kind: 'cloud-assets',
      label: 'Cloud assets',
      value: (ws) => COMPANY_SECTIONS[5].headlineValue(ws),
      from: ['cloud-assets-dns'],
    },
    {
      kind: 'live-web-servers',
      label: 'Live web servers',
      value: (ws) => COMPANY_SECTIONS[1].headlineValue(ws),
      from: ['live-web-servers'],
    },
    {
      kind: 'findings',
      label: 'Findings',
      value: (ws) => COMPANY_SECTIONS[8].headlineValue(ws),
      from: ['nuclei'],
    },
  ],
  moreResults: [
    {
      kind: 'asns',
      label: 'ASNs',
      value: (ws) => (attackSurfaceTotal(ws) === null ? null : Number(ws.attackSurfaceASNsCount || 0)),
      from: ['attack-surface'],
    },
    {
      kind: 'dns-records',
      label: 'DNS records',
      value: (ws) =>
        ws.mostRecentDNSxCompanyScanStatus || (ws.dnsxCompanyDnsRecords?.length > 0)
          ? (ws.dnsxCompanyDnsRecords?.length ?? 0)
          : null,
      from: ['cloud-assets-dns'],
    },
  ],
  overviewJobs: [],
};

export default COMPANY_WORKFLOW;
