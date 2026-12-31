import { ATTACK_TOOL_SECTIONS } from '../data/attackTools';
import { countURLToolEndpoints, getHttpxResultsCount } from '../utils/scanMetrics';
import { cloudEnumAssetCount, gauSubdomainCount } from '../workspace/sections/metricHelpers';
import {
  countLines,
  lastGood,
  fromLegacyRow,
  fromMetadataRow,
  fromParamScan,
  fromVectorStatus,
  fromFuzzRun,
  fromDetectRun,
  fromEndpointScan,
  fromReflection,
  fromTriage,
  fromWafScan,
  fromAutoScan,
  fromWildfire,
  fromSlowburn,
} from './adapters';

// What the latest run itself found, and what the last completed run found. A cancelled or failed run
// must not carry the number of the run before it.
function runCounts(row, rows, count) {
  const good = lastGood(rows);
  return { resultCount: count(row || good), lastGoodCount: count(good) };
}

const countResultLines = (run) => countLines(run?.result);
const countResultArray = (run) => countJsonArray(run?.result);

function resolveHttpxSectionKey(autoScanStep) {
  if (autoScanStep === 'consolidate_round2' || autoScanStep === 'httpx_round2') {
    return 'wildcard/consolidate-round-2';
  }
  if (autoScanStep === 'consolidate_round3' || autoScanStep === 'httpx_round3') {
    return 'wildcard/consolidate-round-3';
  }
  return 'wildcard/consolidate-round-1';
}

function countJsonArray(value) {
  if (Array.isArray(value)) return value.length;
  if (typeof value === 'string' && value.trim()) {
    try {
      const parsed = JSON.parse(value);
      if (Array.isArray(parsed)) return parsed.length;
    } catch {
      return countLines(value);
    }
  }
  return null;
}

/**
 * Build the complete scan bridge map from existing App.js state (BUILD-SPEC 2.11.4, 1.8.4-1.8.6).
 * Covers every Company, Wildcard, URL Recon, 31 attack tools, Auto scan, Wildfire, and Slowburn.
 */
export function buildScanSources(app = {}) {
  const targetId = app.activeTarget?.id || '';
  const targetType = app.activeTarget?.type || '';
  const sources = {};

  // Global runs (always included regardless of active target)
  sources.wildfire = fromWildfire({
    isRunning: Boolean(app.isWildfireRunning),
    progress: app.wildfireProgress || null,
  });
  sources.slowburn = fromSlowburn({
    isRunning: Boolean(app.isSlowburnRunning),
    progress: app.slowburnProgress || null,
  });

  // Company workflow tools
  if (!targetType || targetType === 'Company') {
    sources['amass-intel'] = fromLegacyRow({
      toolKey: 'amass-intel',
      targetId,
      sectionKey: 'company/network-ranges',
      row: app.mostRecentAmassIntelScan,
      rows: app.amassIntelScans,
      statusOverride: app.mostRecentAmassIntelScanStatus,
      isScanning: Boolean(app.isAmassIntelScanning),
      resultCount: Array.isArray(app.amassIntelNetworkRanges) ? app.amassIntelNetworkRanges.length : null,
      resultNoun: 'network ranges',
      openResults: app.handleOpenAmassIntelResultsModal,
    });
    sources['metabigor-company'] = fromLegacyRow({
      toolKey: 'metabigor-company',
      targetId,
      sectionKey: 'company/network-ranges',
      row: app.mostRecentMetabigorCompanyScan,
      rows: app.metabigorCompanyScans,
      statusOverride: app.mostRecentMetabigorCompanyScanStatus,
      isScanning: Boolean(app.isMetabigorCompanyScanning),
      resultCount: Array.isArray(app.metabigorNetworkRanges) ? app.metabigorNetworkRanges.length : null,
      resultNoun: 'network ranges',
      openResults: app.handleOpenMetabigorCompanyResultsModal,
    });
    sources['ip-port'] = fromLegacyRow({
      toolKey: 'ip-port',
      targetId,
      sectionKey: 'company/live-web-servers',
      row: app.mostRecentIPPortScan,
      rows: app.ipPortScans,
      statusOverride: app.mostRecentIPPortScanStatus,
      isScanning: Boolean(app.isIPPortScanning),
      resultCount: typeof app.mostRecentIPPortScan?.live_web_servers_found === 'number'
        ? app.mostRecentIPPortScan.live_web_servers_found
        : null,
      resultNoun: 'live web servers',
      openResults: app.handleOpenLiveWebServersResultsModal,
    });
    sources['company-metadata'] = fromMetadataRow({
      toolKey: 'company-metadata',
      targetId,
      sectionKey: 'company/live-web-servers',
      row: app.mostRecentCompanyMetaDataScan,
      rows: app.companyMetaDataScans,
      isScanning: Boolean(app.isCompanyMetaDataScanning),
      openResults: app.handleOpenLiveWebServersResultsModal,
    });
    sources['ctl-company'] = fromLegacyRow({
      toolKey: 'ctl-company',
      targetId,
      sectionKey: 'company/root-domains-no-key',
      row: app.mostRecentCTLCompanyScan,
      rows: app.ctlCompanyScans,
      statusOverride: app.mostRecentCTLCompanyScanStatus,
      isScanning: Boolean(app.isCTLCompanyScanning),
      ...runCounts(app.mostRecentCTLCompanyScan, app.ctlCompanyScans, countResultLines),
      resultNoun: 'domains',
      openResults: app.handleOpenCTLCompanyResultsModal,
    });
    sources['securitytrails-company'] = fromLegacyRow({
      toolKey: 'securitytrails-company',
      targetId,
      sectionKey: 'company/root-domains-api-key',
      row: app.mostRecentSecurityTrailsCompanyScan,
      rows: app.securityTrailsCompanyScans,
      statusOverride: app.mostRecentSecurityTrailsCompanyScanStatus,
      isScanning: Boolean(app.isSecurityTrailsCompanyScanning),
      ...runCounts(app.mostRecentSecurityTrailsCompanyScan, app.securityTrailsCompanyScans, countResultArray),
      resultNoun: 'domains',
      openResults: app.handleOpenSecurityTrailsCompanyResultsModal,
    });
    sources['github-recon'] = fromLegacyRow({
      toolKey: 'github-recon',
      targetId,
      sectionKey: 'company/root-domains-api-key',
      row: app.mostRecentGitHubReconScan,
      rows: app.gitHubReconScans,
      statusOverride: app.mostRecentGitHubReconScanStatus,
      isScanning: Boolean(app.isGitHubReconScanning),
      ...runCounts(app.mostRecentGitHubReconScan, app.gitHubReconScans, countResultArray),
      resultNoun: 'domains',
      openResults: app.handleOpenGitHubReconResultsModal,
    });
    sources['shodan-company'] = fromLegacyRow({
      toolKey: 'shodan-company',
      targetId,
      sectionKey: 'company/root-domains-api-key',
      row: app.mostRecentShodanCompanyScan,
      rows: app.shodanCompanyScans,
      statusOverride: app.mostRecentShodanCompanyScanStatus,
      isScanning: Boolean(app.isShodanCompanyScanning),
      ...runCounts(app.mostRecentShodanCompanyScan, app.shodanCompanyScans, countResultArray),
      resultNoun: 'domains',
      openResults: app.handleOpenShodanCompanyResultsModal,
    });
    sources['censys-company'] = fromLegacyRow({
      toolKey: 'censys-company',
      targetId,
      sectionKey: 'company/root-domains-api-key',
      row: app.mostRecentCensysCompanyScan,
      rows: app.censysCompanyScans,
      statusOverride: app.mostRecentCensysCompanyScanStatus,
      isScanning: Boolean(app.isCensysCompanyScanning),
      ...runCounts(app.mostRecentCensysCompanyScan, app.censysCompanyScans, countResultArray),
      resultNoun: 'domains',
      openResults: app.handleOpenCensysCompanyResultsModal,
    });
    sources.investigate = fromLegacyRow({
      toolKey: 'investigate',
      targetId,
      sectionKey: 'company/consolidate-root-domains',
      row: app.mostRecentInvestigateScan,
      rows: app.investigateScans,
      statusOverride: app.mostRecentInvestigateScanStatus,
      isScanning: Boolean(app.isInvestigateScanning),
      progress:
        app.mostRecentInvestigateScan?.progress_total > 0
          ? {
              done: app.mostRecentInvestigateScan.progress_done || 0,
              total: app.mostRecentInvestigateScan.progress_total,
              noun: 'Domain',
              step: app.mostRecentInvestigateScan.progress_label || null,
            }
          : null,
      phase: app.mostRecentInvestigateScan?.progress_label || null,
      currentItem: app.mostRecentInvestigateScan?.progress_item || null,
      resultCount: typeof app.consolidatedCompanyDomainsCount === 'number'
        ? app.consolidatedCompanyDomainsCount
        : null,
      resultNoun: 'root domains',
    });
    sources['amass-enum-company'] = fromLegacyRow({
      toolKey: 'amass-enum-company',
      targetId,
      sectionKey: 'company/cloud-assets-dns',
      row: app.mostRecentAmassEnumCompanyScan,
      rows: app.amassEnumCompanyScans,
      statusOverride: app.mostRecentAmassEnumCompanyScanStatus,
      isScanning: Boolean(app.isAmassEnumCompanyScanning),
      resultCount: Array.isArray(app.amassEnumCompanyCloudDomains)
        ? app.amassEnumCompanyCloudDomains.length
        : null,
      resultNoun: 'cloud assets',
      openResults: app.handleOpenAmassEnumCompanyResultsModal,
    });
    sources['dnsx-company'] = fromLegacyRow({
      toolKey: 'dnsx-company',
      targetId,
      sectionKey: 'company/cloud-assets-dns',
      row: app.mostRecentDNSxCompanyScan,
      rows: app.dnsxCompanyScans,
      statusOverride: app.mostRecentDNSxCompanyScanStatus,
      isScanning: Boolean(app.isDNSxCompanyScanning),
      resultCount: Array.isArray(app.dnsxCompanyDnsRecords) ? app.dnsxCompanyDnsRecords.length : null,
      resultNoun: 'DNS records',
      openResults: app.handleOpenDNSxCompanyResultsModal,
    });
    sources['cloud-enum'] = fromLegacyRow({
      toolKey: 'cloud-enum',
      targetId,
      sectionKey: 'company/cloud-assets-brute-force',
      row: app.mostRecentCloudEnumScan,
      rows: app.cloudEnumScans,
      statusOverride: app.mostRecentCloudEnumScanStatus,
      isScanning: Boolean(app.isCloudEnumScanning),
      ...runCounts(app.mostRecentCloudEnumScan, app.cloudEnumScans, cloudEnumAssetCount),
      resultNoun: 'cloud assets',
      openResults: app.handleOpenCloudEnumResultsModal,
    });
    sources['katana-company'] = fromLegacyRow({
      toolKey: 'katana-company',
      targetId,
      sectionKey: 'company/cloud-assets-brute-force',
      row: app.mostRecentKatanaCompanyScan,
      rows: app.katanaCompanyScans,
      statusOverride: app.mostRecentKatanaCompanyScanStatus,
      isScanning: Boolean(app.isKatanaCompanyScanning),
      resultCount: Array.isArray(app.katanaCompanyCloudAssets)
        ? app.katanaCompanyCloudAssets.length
        : null,
      resultNoun: 'cloud assets',
      openResults: app.handleOpenKatanaCompanyResultsModal,
    });
    sources.nuclei = fromLegacyRow({
      toolKey: 'nuclei',
      targetId,
      sectionKey: 'company/nuclei',
      row: app.mostRecentNucleiScan,
      rows: app.nucleiScans,
      statusOverride: app.mostRecentNucleiScanStatus,
      isScanning: Boolean(app.isNucleiScanning),
      resultCount: typeof app.nucleiTotalFindings === 'number' ? app.nucleiTotalFindings : null,
      resultNoun: 'findings',
      openResults: app.handleOpenNucleiResultsModal,
    });
  }

  // Wildcard workflow tools
  if (!targetType || targetType === 'Wildcard') {
    const autoScanStep = app.autoScan?.currentStep || app.autoScanCurrentStep || null;
    sources['auto-scan'] = fromAutoScan({
      targetId,
      autoScan: app.autoScan || null,
    });
    sources.amass = fromLegacyRow({
      toolKey: 'amass',
      targetId,
      sectionKey: 'wildcard/active-enumeration',
      row: app.mostRecentAmassScan,
      rows: app.amassScans,
      statusOverride: app.mostRecentAmassScanStatus,
      isScanning: Boolean(app.isScanning),
      resultCount: Array.isArray(app.subdomains) ? app.subdomains.length : null,
      resultNoun: 'subdomains',
      openResults: app.handleOpenSubdomainsModal,
    });
    sources.sublist3r = fromLegacyRow({
      toolKey: 'sublist3r',
      targetId,
      sectionKey: 'wildcard/subdomain-scraping',
      row: app.mostRecentSublist3rScan,
      rows: app.sublist3rScans,
      statusOverride: app.mostRecentSublist3rScanStatus,
      isScanning: Boolean(app.isSublist3rScanning),
      ...runCounts(app.mostRecentSublist3rScan, app.sublist3rScans, countResultLines),
      resultNoun: 'subdomains',
      openResults: app.handleOpenSublist3rResultsModal,
    });
    sources.assetfinder = fromLegacyRow({
      toolKey: 'assetfinder',
      targetId,
      sectionKey: 'wildcard/subdomain-scraping',
      row: app.mostRecentAssetfinderScan,
      rows: app.assetfinderScans,
      statusOverride: app.mostRecentAssetfinderScanStatus,
      isScanning: Boolean(app.isAssetfinderScanning),
      ...runCounts(app.mostRecentAssetfinderScan, app.assetfinderScans, countResultLines),
      resultNoun: 'subdomains',
      openResults: app.handleOpenAssetfinderResultsModal,
    });
    sources.gau = fromLegacyRow({
      toolKey: 'gau',
      targetId,
      sectionKey: 'wildcard/subdomain-scraping',
      row: app.mostRecentGauScan,
      rows: app.gauScans,
      statusOverride: app.mostRecentGauScanStatus,
      isScanning: Boolean(app.isGauScanning),
      ...runCounts(app.mostRecentGauScan, app.gauScans, gauSubdomainCount),
      resultNoun: 'subdomains',
      openResults: app.handleOpenGauResultsModal,
    });
    sources.ctl = fromLegacyRow({
      toolKey: 'ctl',
      targetId,
      sectionKey: 'wildcard/subdomain-scraping',
      row: app.mostRecentCTLScan,
      rows: app.ctlScans,
      statusOverride: app.mostRecentCTLScanStatus,
      isScanning: Boolean(app.isCTLScanning),
      ...runCounts(app.mostRecentCTLScan, app.ctlScans, countResultLines),
      resultNoun: 'subdomains',
      openResults: app.handleOpenCTLResultsModal,
    });
    sources.subfinder = fromLegacyRow({
      toolKey: 'subfinder',
      targetId,
      sectionKey: 'wildcard/subdomain-scraping',
      row: app.mostRecentSubfinderScan,
      rows: app.subfinderScans,
      statusOverride: app.mostRecentSubfinderScanStatus,
      isScanning: Boolean(app.isSubfinderScanning),
      ...runCounts(app.mostRecentSubfinderScan, app.subfinderScans, countResultLines),
      resultNoun: 'subdomains',
      openResults: app.handleOpenSubfinderResultsModal,
    });
    sources.httpx = fromLegacyRow({
      toolKey: 'httpx',
      targetId,
      sectionKey: resolveHttpxSectionKey(autoScanStep),
      row: app.mostRecentHttpxScan,
      rows: app.httpxScans,
      statusOverride: app.mostRecentHttpxScanStatus,
      isScanning: Boolean(app.isHttpxScanning),
      ...runCounts(app.mostRecentHttpxScan, app.httpxScans, (run) => (run ? getHttpxResultsCount(run) : null)),
      resultNoun: 'live web servers',
      openResults: app.handleOpenHttpxResultsModal,
    });
    sources.shuffledns = fromLegacyRow({
      toolKey: 'shuffledns',
      targetId,
      sectionKey: 'wildcard/brute-force',
      row: app.mostRecentShuffleDNSScan,
      rows: app.shuffleDNSScans,
      statusOverride: app.mostRecentShuffleDNSScanStatus,
      isScanning: Boolean(app.isShuffleDNSScanning),
      ...runCounts(app.mostRecentShuffleDNSScan, app.shuffleDNSScans, countResultLines),
      resultNoun: 'subdomains',
      openResults: app.handleOpenShuffleDNSResultsModal,
    });
    sources.cewl = fromLegacyRow({
      toolKey: 'cewl',
      targetId,
      sectionKey: 'wildcard/brute-force',
      row: app.mostRecentCeWLScan,
      rows: app.cewlScans,
      statusOverride: app.mostRecentCeWLScanStatus,
      isScanning: Boolean(app.isCeWLScanning),
      // What its word list led to: CeWL's own result is the word list.
      resultCount: countLines(lastGood(app.shuffleDNSCustomScans)?.result),
      resultNoun: 'subdomains',
      phase: app.isCeWLScanning ? 'Building wordlist' : null,
      openResults: app.handleOpenCeWLResultsModal,
    });
    sources.shufflednscustom = fromLegacyRow({
      toolKey: 'shufflednscustom',
      targetId,
      sectionKey: 'wildcard/brute-force',
      row: app.mostRecentShuffleDNSCustomScan,
      rows: app.shuffleDNSCustomScans,
      statusOverride: app.mostRecentShuffleDNSCustomScanStatus,
      isScanning: false,
      ...runCounts(app.mostRecentShuffleDNSCustomScan, app.shuffleDNSCustomScans, countResultLines),
      resultNoun: 'subdomains',
      phase: 'Resolving with ShuffleDNS',
      openResults: app.handleOpenCeWLResultsModal,
    });
    sources.gospider = fromLegacyRow({
      toolKey: 'gospider',
      targetId,
      sectionKey: 'wildcard/javascript-discovery',
      row: app.mostRecentGoSpiderScan,
      rows: app.gospiderScans,
      statusOverride: app.mostRecentGoSpiderScanStatus,
      isScanning: Boolean(app.isGoSpiderScanning),
      ...runCounts(app.mostRecentGoSpiderScan, app.gospiderScans, countResultLines),
      resultNoun: 'subdomains',
      openResults: app.handleOpenGoSpiderResultsModal,
    });
    sources.subdomainizer = fromLegacyRow({
      toolKey: 'subdomainizer',
      targetId,
      sectionKey: 'wildcard/javascript-discovery',
      row: app.mostRecentSubdomainizerScan,
      rows: app.subdomainizerScans,
      statusOverride: app.mostRecentSubdomainizerScanStatus,
      isScanning: Boolean(app.isSubdomainizerScanning),
      ...runCounts(app.mostRecentSubdomainizerScan, app.subdomainizerScans, countResultLines),
      resultNoun: 'subdomains',
      openResults: app.handleOpenSubdomainizerResultsModal,
    });
    sources.metadata = fromMetadataRow({
      toolKey: 'metadata',
      targetId,
      sectionKey: 'wildcard/decision-point',
      row: app.mostRecentMetaDataScan,
      rows: app.MetaDataScans,
      isScanning: Boolean(app.isMetaDataScanning),
      openResults: app.handleOpenMetaDataModal,
    });
    sources['nuclei-screenshot'] = fromLegacyRow({
      toolKey: 'nuclei-screenshot',
      targetId,
      sectionKey: 'wildcard/overview',
      row: app.mostRecentNucleiScreenshotScan,
      rows: app.nucleiScreenshotScans,
      statusOverride: app.mostRecentNucleiScreenshotScanStatus,
      isScanning: Boolean(app.isNucleiScreenshotScanning),
      resultNoun: 'screenshots',
    });
    if (targetType === 'Wildcard' || !sources.nuclei) {
      sources.nuclei = fromLegacyRow({
        toolKey: 'nuclei',
        targetId,
        sectionKey: 'wildcard/nuclei',
        row: app.mostRecentWildcardNucleiScan,
        rows: app.wildcardNucleiScans,
        statusOverride: app.mostRecentWildcardNucleiScanStatus,
        isScanning: Boolean(app.isWildcardNucleiScanning),
        resultCount: typeof app.wildcardNucleiTotalFindings === 'number'
          ? app.wildcardNucleiTotalFindings
          : null,
        resultNoun: 'findings',
        openResults: app.handleOpenWildcardNucleiResultsModal,
      });
    }
  }

  // URL workflow tools
  if (!targetType || targetType === 'URL') {
    sources['waf-probe'] = fromWafScan({
      targetId,
      sectionKey: 'url/starting-point',
      row: app.mostRecentWAFProbeScan,
      rows: app.wafProbeScans,
      isScanning: Boolean(app.isWAFProbeScanning),
      runError: app.wafProbeRunError,
      openResults: app.handleOpenWAFProbeResultsModal,
    });
    sources['flow-detection'] = fromDetectRun({
      targetId,
      sectionKey: 'url/request-flows',
      run: app.detectRun,
      flowCount: app.flowCardMetrics?.flows?.available ? app.flowCardMetrics.flows.value : null,
      openResults: app.handleOpenRequestFlowsModal,
    });
    sources.waybackurls = fromLegacyRow({
      toolKey: 'waybackurls',
      targetId,
      sectionKey: 'url/archive-js-mining',
      row: app.mostRecentWaybackURLsScan,
      rows: app.waybackURLsScans,
      statusOverride: app.mostRecentWaybackURLsScanStatus,
      isScanning: Boolean(app.isWaybackURLsScanning),
      ...runCounts(app.mostRecentWaybackURLsScan, app.waybackURLsScans, countURLToolEndpoints),
      resultNoun: 'endpoints',
      openResults: app.handleOpenWaybackURLsResultsModal,
    });
    sources['linkfinder-url'] = fromLegacyRow({
      toolKey: 'linkfinder-url',
      targetId,
      sectionKey: 'url/archive-js-mining',
      row: app.mostRecentLinkFinderURLScan,
      rows: app.linkFinderURLScans,
      statusOverride: app.mostRecentLinkFinderURLScanStatus,
      isScanning: Boolean(app.isLinkFinderURLScanning),
      ...runCounts(app.mostRecentLinkFinderURLScan, app.linkFinderURLScans, countURLToolEndpoints),
      resultNoun: 'endpoints',
      openResults: app.handleOpenLinkFinderURLResultsModal,
    });
    sources['gau-url'] = fromLegacyRow({
      toolKey: 'gau-url',
      targetId,
      sectionKey: 'url/archive-js-mining',
      row: app.mostRecentGAUURLScan,
      rows: app.gauURLScans,
      statusOverride: app.mostRecentGAUURLScanStatus,
      isScanning: Boolean(app.isGAUURLScanning),
      ...runCounts(app.mostRecentGAUURLScan, app.gauURLScans, countURLToolEndpoints),
      resultNoun: 'endpoints',
      openResults: app.handleOpenGAUURLResultsModal,
    });
    sources['katana-url'] = fromLegacyRow({
      toolKey: 'katana-url',
      targetId,
      sectionKey: 'url/live-crawling',
      row: app.mostRecentKatanaURLScan,
      rows: app.katanaURLScans,
      statusOverride: app.mostRecentKatanaURLScanStatus,
      isScanning: Boolean(app.isKatanaURLScanning),
      ...runCounts(app.mostRecentKatanaURLScan, app.katanaURLScans, countURLToolEndpoints),
      resultNoun: 'endpoints',
      openResults: app.handleOpenKatanaURLResultsModal,
    });
    sources['gospider-url'] = fromLegacyRow({
      toolKey: 'gospider-url',
      targetId,
      sectionKey: 'url/live-crawling',
      row: app.mostRecentGoSpiderURLScan,
      rows: app.goSpiderURLScans,
      statusOverride: app.mostRecentGoSpiderURLScanStatus,
      isScanning: Boolean(app.isGoSpiderURLScanning),
      ...runCounts(app.mostRecentGoSpiderURLScan, app.goSpiderURLScans, countURLToolEndpoints),
      resultNoun: 'endpoints',
      openResults: app.handleOpenGoSpiderURLResultsModal,
    });
    sources['endpoint-scan'] = fromEndpointScan({
      targetId,
      sectionKey: 'url/endpoints',
      run: app.endpointScanRun,
      isRunning: Boolean(app.isEndpointScanRunning),
      endpointCount: typeof app.consolidatedEndpointCount === 'number' ? app.consolidatedEndpointCount : null,
      openResults: app.handleOpenEndpointScanResultsModal,
    });
    sources.arjun = fromParamScan({
      toolKey: 'arjun',
      targetId,
      sectionKey: 'url/hidden-vectors-chunking',
      row: app.mostRecentArjunScan,
      rows: app.arjunScans,
      isScanning: Boolean(app.isArjunScanning),
      openResults: app.handleOpenArjunResultsModal,
    });
    sources.x8 = fromParamScan({
      toolKey: 'x8',
      targetId,
      sectionKey: 'url/hidden-vectors-chunking',
      row: app.mostRecentX8Scan,
      rows: app.x8Scans,
      isScanning: Boolean(app.isX8Scanning),
      openResults: app.handleOpenX8ResultsModal,
    });
    sources.ffuf = fromFuzzRun({
      targetId,
      sectionKey: 'url/hidden-vectors-brute-force',
      run: app.ffufRun,
      isRunning: Boolean(app.isFFUFRunning),
      findingCount: typeof app.ffufFindingCount === 'number' ? app.ffufFindingCount : null,
      openResults: app.handleOpenFFUFURLResultsModal,
    });
    sources['reflection-probe'] = fromReflection({
      targetId,
      sectionKey: 'url/attack-vectors',
      state: app.attackVectorReflection,
      isProbing: Boolean(app.isProbingReflection),
      errorText: app.attackVectorReflectionError,
      openResults: app.handleOpenUniqueAttackVectorsModal,
    });
    sources.triage = fromTriage({
      targetId,
      sectionKey: 'url/attack-vectors',
      state: app.triageRunStatus,
      errorText: app.triageRunError,
      openResults: app.handleOpenTriageRunModal,
    });

    const vectorMap = app.vectorToolStatus || {};
    for (const section of ATTACK_TOOL_SECTIONS) {
      for (const tool of section.tools) {
        sources[tool.key] = fromVectorStatus({
          toolKey: tool.key,
          targetId,
          sectionKey: `url/${section.key}`,
          data: vectorMap[tool.key] || null,
          runs: [],
          openResults: app.handleOpenVectorToolResults
            ? () => app.handleOpenVectorToolResults(tool)
            : null,
        });
      }
    }
  }

  return sources;
}

export default buildScanSources;
