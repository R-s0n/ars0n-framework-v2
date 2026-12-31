import React from 'react';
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
import NestedWorkflowStepBody from '../shared/NestedWorkflowStepBody';
import { countOf, formatCount } from '../../utils/formatters';
import {
  domainsFromScan,
  cloudAssetTotal,
  cloudEnumAssetCount,
  lastRunCount,
  listCount,
  rangeCount,
  sumOrNull,
  attackSurfaceTotal,
  webServersFound,
} from './metricHelpers';

export const COMPANY_SECTIONS = [
  {
    id: 'network-ranges',
    workflow: 'company',
    category: 'recon',
    title: 'ASN and network ranges',
    parent: null,
    needs: null,
    gives: 'network_ranges',
    kind: 'tools',
    summary: 'Find the ASNs and network ranges the company owns, then consolidate them.',
    headlineMetric: { kind: 'network-ranges', rule: 'sum', unit: 'network ranges found' },
    inputs: [],
    kbArticle: null,
    helpKey: 'companyNetworkRanges',
    jobs: [
      { key: 'amass-intel' },
      { key: 'metabigor-company' },
      { key: 'consolidate-network-ranges', busy: (ws) => Boolean(ws.isConsolidatingNetworkRanges) },
    ],
    headlineValue: (ws) => {
      if (typeof ws.consolidatedNetworkRangesCount === 'number' && ws.consolidatedNetworkRangesCount > 0) {
        return ws.consolidatedNetworkRangesCount;
      }
      return sumOrNull([
        rangeCount(ws.mostRecentAmassIntelScan, ws.amassIntelScans, ws.amassIntelNetworkRanges),
        rangeCount(ws.mostRecentMetabigorCompanyScan, ws.metabigorCompanyScans, ws.metabigorNetworkRanges),
      ]);
    },
    Body: CompanyNetworkRangesBody,
  },
  {
    id: 'live-web-servers',
    workflow: 'company',
    category: 'recon',
    title: 'Live web servers (on-prem)',
    parent: 'network-ranges',
    needs: 'network_ranges',
    gives: 'onprem_live_web_servers',
    kind: 'pipeline',
    summary: 'Scan the consolidated network ranges for live IPs and find the web servers on them.',
    headlineMetric: { kind: 'live-web-servers', rule: 'single', unit: 'live web servers' },
    inputs: ['network-ranges'],
    kbArticle: null,
    helpKey: 'companyLiveWebServers',
    jobs: [
      { key: 'ip-port' },
      { key: 'company-metadata' },
    ],
    headlineValue: (ws) => lastRunCount(ws.mostRecentIPPortScan, ws.ipPortScans, webServersFound),
    Body: CompanyLiveWebServersBody,
  },
  {
    id: 'url-workflow',
    workflow: 'company',
    category: 'enumeration',
    also: ['testing'],
    title: 'URL workflow',
    parent: 'live-web-servers',
    needs: 'onprem_live_web_servers',
    gives: null,
    kind: 'workflow',
    opens: 'url',
    summary: 'Work each on-prem live web server in its own URL workflow.',
    headlineMetric: { kind: 'url-targets', rule: 'single', unit: 'URL targets' },
    inputs: ['live-web-servers'],
    kbArticle: null,
    helpKey: null,
    jobs: [],
    headlineValue: (ws) => {
      const count = ws.childTargetCounts?.['company/url-workflow'];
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
    id: 'root-domains-no-key',
    workflow: 'company',
    category: 'recon',
    title: 'Root domains (no API key)',
    parent: null,
    needs: null,
    gives: 'root_domains',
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
    category: 'recon',
    title: 'Root domains (API key)',
    parent: null,
    needs: null,
    gives: 'root_domains',
    kind: 'tools',
    summary: 'Find root domains the company owns using paid and keyed data sources.',
    headlineMetric: { kind: 'domains', rule: 'sum', unit: 'domains found' },
    inputs: [],
    kbArticle: null,
    howItWorks:
      'These tools need an API key or a paid plan. Each finds root domains the company owns that no-key sources miss. An admin saves the keys in Settings, API keys; a card without its key says so.',
    helpKey: 'companyRootDomainDiscoveryAPI',
    actions: (ws) => (ws.isAdmin ? [
      { label: 'API keys', onClick: () => ws.handleOpenSettingsApiKeys?.() },
    ] : []),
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
    category: 'recon',
    title: 'Consolidate root domains',
    parent: null,
    needs: 'root_domains',
    gives: 'consolidated_root_domains',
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
    id: 'wildcard-workflow',
    workflow: 'company',
    category: 'recon',
    title: 'Wildcard workflow',
    parent: 'consolidate-root-domains',
    needs: 'consolidated_root_domains',
    gives: null,
    kind: 'workflow',
    opens: 'wildcard',
    summary: 'Work each root domain in its own Wildcard workflow. Every one is a wildcard target linked to {{target}}.',
    headlineMetric: { kind: 'wildcard-targets', rule: 'single', unit: 'wildcard targets' },
    inputs: ['consolidate-root-domains'],
    kbArticle: null,
    helpKey: null,
    jobs: [],
    headlineValue: (ws) => {
      const count = ws.childTargetCounts?.['company/wildcard-workflow'];
      return typeof count === 'number' && count > 0 ? count : null;
    },
    Body: ({ ws, section }) => (
      <NestedWorkflowStepBody
        ws={ws}
        childType="Wildcard"
        sectionId={section?.id || 'wildcard-workflow'}
        workflowId={section?.workflowId || null}
      />
    ),
  },
  {
    id: 'cloud-assets-dns',
    workflow: 'company',
    category: 'recon',
    title: 'Cloud assets (DNS)',
    parent: 'consolidate-root-domains',
    needs: 'consolidated_root_domains',
    gives: null,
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
    category: 'recon',
    title: 'Cloud assets (brute force and crawl)',
    parent: null,
    needs: null,
    gives: null,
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
      lastRunCount(ws.mostRecentCloudEnumScan, ws.cloudEnumScans, cloudEnumAssetCount),
      ws.mostRecentKatanaCompanyScanStatus || (ws.katanaCompanyCloudAssets?.length > 0)
        ? (ws.katanaCompanyCloudAssets?.length ?? 0)
        : null,
    ]),
    Body: CompanyCloudAssetsBruteForceBody,
  },
  {
    id: 'attack-surface',
    workflow: 'company',
    category: 'recon',
    title: 'Full attack surface',
    parent: null,
    needs: null,
    gives: 'attack_surface_assets',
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
    category: 'testing',
    title: 'Nuclei scanning',
    parent: 'attack-surface',
    needs: 'attack_surface_assets',
    gives: null,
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

const COMPANY_BY_ID = new Map(COMPANY_SECTIONS.map((s) => [s.id, s]));
const companyHeadline = (id, ws) => COMPANY_BY_ID.get(id)?.headlineValue?.(ws) ?? null;

export const COMPANY_WORKFLOW = {
  workflow: 'company',
  type: 'Company',
  groups: [],
  sections: COMPANY_SECTIONS,
  kpis: [
    {
      kind: 'network-ranges',
      label: 'Network ranges',
      noun: 'network ranges',
      value: (ws) =>
        ws.consolidatedNetworkRangesCount === null
          ? null
          : companyHeadline('network-ranges', ws)
            ?? listCount(ws.consolidatedNetworkRangesCount, ws, 'company/network-ranges/consolidate'),
      loaded: (ws) => ws.consolidatedNetworkRangesCount !== null,
      from: ['network-ranges'],
      opens: 'network-ranges',
      marks: ['network-ranges'],
      feeds: ['amass-intel', 'metabigor-company', 'consolidate-network-ranges'],
      changes: { section: 'network-ranges' },
    },
    {
      kind: 'live-web-servers',
      label: 'Live web servers',
      noun: 'live web servers',
      value: (ws) => companyHeadline('live-web-servers', ws),
      from: ['live-web-servers'],
      opens: 'live-web-servers',
      marks: ['live-web-servers'],
      feeds: ['ip-port'],
      changes: { section: 'live-web-servers' },
    },
    {
      kind: 'root-domains',
      label: 'Root domains',
      noun: 'root domains',
      value: (ws) =>
        listCount(ws.consolidatedCompanyDomainsCount, ws, 'company/consolidate-root-domains/consolidate'),
      loaded: (ws) => ws.consolidatedCompanyDomainsCount !== null,
      from: ['root-domains-no-key', 'root-domains-api-key', 'consolidate-root-domains'],
      opens: 'consolidate-root-domains',
      marks: ['root-domains-no-key', 'root-domains-api-key', 'consolidate-root-domains'],
      feeds: [
        'ctl-company',
        'google-dorking',
        'securitytrails-company',
        'github-recon',
        'shodan-company',
        'censys-company',
        'consolidate-company-domains',
      ],
      changes: { section: 'consolidate-root-domains' },
      detail: (ws, { candidates } = {}) => {
        // While the first Investigate is on, when it failed, and for a run from before it looked at owners,
        // there is a run but nobody's domains are known.
        const { run, counts: { theirs } = {} } = candidates || {};
        if (!['success', 'cancelled'].includes(run?.status) || run.legacy || typeof theirs !== 'number') return '';
        return theirs === 1 ? '1 is theirs' : `${formatCount(theirs)} are theirs`;
      },
    },
    {
      kind: 'cloud-assets',
      label: 'Cloud assets',
      noun: 'cloud assets',
      value: cloudAssetTotal,
      from: ['cloud-assets-dns', 'cloud-assets-brute-force'],
      opens: 'cloud-assets-dns',
      marks: ['cloud-assets-dns', 'cloud-assets-brute-force'],
      feeds: ['amass-enum-company', 'cloud-enum', 'katana-company'],
    },
    {
      kind: 'targets-picked',
      label: 'Targets picked',
      noun: 'targets picked',
      value: (ws) => sumOrNull([companyHeadline('wildcard-workflow', ws), companyHeadline('url-workflow', ws)]),
      from: ['wildcard-workflow', 'url-workflow'],
      opens: 'wildcard-workflow',
      marks: ['wildcard-workflow', 'url-workflow'],
      feeds: [],
      detail: (ws) => {
        const wildcards = companyHeadline('wildcard-workflow', ws);
        const urls = companyHeadline('url-workflow', ws);
        return [wildcards && countOf(wildcards, 'wildcards'), urls && countOf(urls, 'URLs')].filter(Boolean).join(', ');
      },
    },
    {
      kind: 'findings',
      label: 'Findings',
      noun: 'findings',
      value: (ws) => companyHeadline('nuclei', ws),
      from: ['nuclei'],
      opens: 'nuclei',
      marks: ['nuclei'],
      feeds: ['nuclei'],
    },
  ],
  moreResults: [
    {
      kind: 'ip-addresses',
      label: 'IP addresses',
      value: (ws) => (attackSurfaceTotal(ws) === null ? null : Number(ws.attackSurfaceIPAddressesCount || 0)),
      from: ['attack-surface'],
    },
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
