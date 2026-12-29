import React from 'react';
import { CardGrid, ToolCard, buildRequirementDisabledReason } from '../../components/ui';
import { TOOL_NAMES } from '../../data/toolNames';
import { useScanActions, useScanState } from '../../scan/useScanState';
import { useToolPreferences } from '../../scan/useToolPreferences';
import { countOf, formatCount, formatEstimate } from '../../utils/formatters';
import { nucleiEstimateSeconds, useNucleiPlan } from '../../hooks/useNucleiPlan';
import { calculateEstimatedScanSeconds, countNucleiSeverities } from '../../utils/scanMetrics';
import { domainsFromScan, cloudEnumAssetCount } from '../sections/metricHelpers';

function ScanToolCard({
  cardKey,
  toolKey,
  metrics,
  onStart,
  onResults,
  onHistory = null,
  onConfigure = null,
  more = undefined,
  setup = null,
  disabledReason = null,
  severity = null,
  span = 'auto',
}) {
  const scan = useScanState(toolKey);
  const { isTurnedOff } = useToolPreferences();
  const { start } = useScanActions(toolKey, { isTurnedOff });

  const actions = {
    primary: { onClick: () => start(onStart) },
    views: [{ label: 'Results', onClick: onResults, disabled: !scan.hasEverRun }],
    ...(onHistory ? { history: { onClick: onHistory } } : {}),
    ...(onConfigure ? { configure: { onClick: onConfigure } } : {}),
    ...(more ? { more } : {}),
  };

  return (
    <ToolCard
      cardKey={cardKey}
      toolKey={toolKey}
      scan={scan}
      span={span}
      metrics={metrics}
      severity={severity}
      setup={setup}
      disabledReason={disabledReason}
      actions={actions}
    />
  );
}

export function CompanyNetworkRangesBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const amassCount = ws.mostRecentAmassIntelScan ? (ws.amassIntelNetworkRanges?.length ?? 0) : 0;
  const metabigorCount = ws.mostRecentMetabigorCompanyScan ? (ws.metabigorNetworkRanges?.length ?? 0) : 0;
  const rangesCount = ws.consolidatedNetworkRangesCount || 0;
  const hasRawRanges = amassCount > 0 || metabigorCount > 0 || rangesCount > 0;

  const consolidateSteps = [
    {
      key: 'trim-network-ranges',
      name: 'Trim network ranges',
      optional: true,
      meta: 'Remove out-of-scope or oversized CIDRs before scanning.',
      action: {
        label: 'Open',
        onClick: ws.handleTrimNetworkRanges,
      },
    },
    {
      key: 'consolidate-network-ranges',
      name: 'Consolidate',
      state: ws.isConsolidatingNetworkRanges ? 'current' : rangesCount > 0 ? 'done' : 'idle',
      meta: hasRawRanges ? countOf(rangesCount, 'unique ranges') : 'Run Amass Intel or Metabigor first.',
      action: {
        label: 'Consolidate',
        tier: 'primary',
        busy: Boolean(ws.isConsolidatingNetworkRanges),
        onClick: ws.handleConsolidateNetworkRanges,
      },
    },
  ];

  return (
    <CardGrid
      sectionKey="company/network-ranges"
      cards={[
        {
          cardKey: 'company/network-ranges/amass-intel',
          toolKey: 'amass-intel',
          turnedOff: isTurnedOff('amass-intel'),
          element: (
            <ScanToolCard
              cardKey="company/network-ranges/amass-intel"
              toolKey="amass-intel"
              metrics={[{ label: 'Network ranges', value: amassCount }]}
              onStart={ws.startAmassIntelScan}
              onResults={ws.handleOpenAmassIntelResultsModal}
              onHistory={ws.handleOpenAmassIntelHistoryModal}
              onConfigure={() =>
                ws.setCompanyConfigTool({
                  key: 'amass_intel',
                  name: TOOL_NAMES['amass-intel'].name,
                })
              }
            />
          ),
        },
        {
          cardKey: 'company/network-ranges/metabigor-company',
          toolKey: 'metabigor-company',
          turnedOff: isTurnedOff('metabigor-company'),
          element: (
            <ScanToolCard
              cardKey="company/network-ranges/metabigor-company"
              toolKey="metabigor-company"
              metrics={[{ label: 'Network ranges', value: metabigorCount }]}
              onStart={ws.startMetabigorCompanyScan}
              onResults={ws.handleOpenMetabigorCompanyResultsModal}
              onHistory={ws.handleOpenMetabigorCompanyHistoryModal}
              onConfigure={() =>
                ws.setCompanyConfigTool({
                  key: 'metabigor_company',
                  name: TOOL_NAMES['metabigor-company'].name,
                })
              }
            />
          ),
        },
        {
          cardKey: 'company/network-ranges/consolidate',
          element: (
            <ToolCard
              cardKey="company/network-ranges/consolidate"
              kind="pipeline"
              title="Consolidate network ranges"
              description="Merge both lists and remove duplicates."
              metrics={[{ label: 'Unique ranges', value: rangesCount }]}
              steps={consolidateSteps}
              actions={{
                views: [
                  {
                    label: 'Results',
                    onClick: ws.handleTrimNetworkRanges,
                    disabled: rangesCount === 0,
                  },
                ],
              }}
            />
          ),
        },
      ]}
    />
  );
}

// Whose networks the scan is about to reach. A search by name also finds companies with a similar name.
export const rangeOwners = (ranges) => {
  const owners = [...new Set((ranges || []).map((r) => (r.organization || '').trim()).filter(Boolean))];
  if (owners.length === 0) return '';
  const more = owners.length - 3;
  return `${owners.slice(0, 3).join('; ')}${more > 0 ? ` and ${more} more` : ''}`;
};

export function CompanyLiveWebServersBody({ ws }) {
  const ipPortScan = useScanState('ip-port');
  const metaScan = useScanState('company-metadata');
  const ipPortActions = useScanActions('ip-port');
  const metaActions = useScanActions('company-metadata');

  const rangesCount = ws.consolidatedNetworkRangesCount || 0;
  const estSeconds = calculateEstimatedScanSeconds(ws.consolidatedNetworkRanges);
  const liveCount = ws.mostRecentIPPortScan?.live_web_servers_found ?? 0;
  const owners = rangeOwners(ws.consolidatedNetworkRanges);

  const steps = [
    {
      key: 'ip-port',
      name: TOOL_NAMES['ip-port'].name,
      toolKey: 'ip-port',
      scan: ipPortScan,
      meta: ipPortScan.hasEverRun ? countOf(liveCount, 'live web servers') : 'Not run yet',
      disabledReason:
        rangesCount === 0
          ? 'Consolidate network ranges in step 1 first: there are no ranges to scan yet.'
          : undefined,
      action: {
        label: 'Scan',
        tier: 'primary',
        disabled: rangesCount === 0,
        onClick: () => ipPortActions.start(ws.handleDiscoverLiveIPs),
      },
      cancelActions: ipPortActions,
    },
    {
      key: 'company-metadata',
      name: 'Capture metadata',
      toolKey: 'company-metadata',
      scan: metaScan,
      meta: metaScan.hasEverRun ? 'Captured' : 'Not run yet',
      disabledReason:
        liveCount === 0
          ? 'Run IP/Port scan first: no live web servers yet.'
          : undefined,
      action: {
        label: 'Capture',
        disabled: liveCount === 0,
        onClick: () => metaActions.start(ws.handlePortScanning),
      },
      cancelActions: metaActions,
    },
  ];

  return (
    <CardGrid
      sectionKey="company/live-web-servers"
      cards={[
        {
          cardKey: 'company/live-web-servers/pipeline',
          element: (
            <ToolCard
              cardKey="company/live-web-servers/pipeline"
              kind="pipeline"
              title="Discover live web servers"
              description={owners
                ? `Scan the network ranges of ${owners} for live hosts and capture metadata. Check that this is your target.`
                : 'Scan the consolidated network ranges for live hosts and capture metadata.'}
              metrics={[
                { label: 'Network ranges', value: rangesCount },
                { label: 'Est. scan time', value: formatEstimate(estSeconds) },
                { label: 'Live web servers', value: liveCount },
              ]}
              steps={steps}
              actions={{
                views: [
                  {
                    label: 'Results',
                    onClick: ws.handleLiveWebServersResults,
                    disabled: !ws.mostRecentIPPortScan?.scan_id,
                  },
                ],
                configure: {
                  onClick: () => ws.setShowIPPortScanConfigModal(true),
                },
              }}
            />
          ),
        },
      ]}
    />
  );
}

export function CompanyRootDomainsNoKeyBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const ctlCount = domainsFromScan(ws.mostRecentCTLCompanyScan) ?? 0;

  return (
    <CardGrid
      sectionKey="company/root-domains-no-key"
      cards={[
        {
          cardKey: 'company/root-domains-no-key/google-dorking',
          toolKey: 'google-dorking',
          turnedOff: isTurnedOff('google-dorking'),
          element: (
            <ToolCard
              cardKey="company/root-domains-no-key/google-dorking"
              toolKey="google-dorking"
              kind="manual"
              metrics={[
                {
                  label: 'Domains',
                  value: ws.googleDorkingDomains?.length ?? 0,
                  sub: 'added by hand',
                },
              ]}
              actions={{
                primary: {
                  label: 'Open dorking',
                  onClick: ws.startGoogleDorkingManualScan,
                },
                views: [
                  {
                    label: 'Results',
                    onClick: ws.handleOpenGoogleDorkingResultsModal,
                  },
                ],
              }}
            />
          ),
        },
        {
          cardKey: 'company/root-domains-no-key/ctl-company',
          toolKey: 'ctl-company',
          turnedOff: isTurnedOff('ctl-company'),
          element: (
            <ScanToolCard
              cardKey="company/root-domains-no-key/ctl-company"
              toolKey="ctl-company"
              metrics={[{ label: 'Domains', value: ctlCount }]}
              onStart={ws.startCTLCompanyScan}
              onResults={ws.handleOpenCTLCompanyResultsModal}
              onHistory={ws.handleOpenCTLCompanyHistoryModal}
            />
          ),
        },
        {
          cardKey: 'company/root-domains-no-key/reverse-whois',
          toolKey: 'reverse-whois',
          turnedOff: isTurnedOff('reverse-whois'),
          element: (
            <ToolCard
              cardKey="company/root-domains-no-key/reverse-whois"
              toolKey="reverse-whois"
              kind="manual"
              metrics={[
                {
                  label: 'Domains',
                  value: ws.reverseWhoisDomains?.length ?? 0,
                  sub: 'added by hand',
                },
              ]}
              actions={{
                primary: {
                  label: 'Open lookup',
                  onClick: ws.startReverseWhoisManualScan,
                },
                views: [
                  {
                    label: 'Results',
                    onClick: ws.handleOpenReverseWhoisResultsModal,
                  },
                ],
              }}
            />
          ),
        },
      ]}
    />
  );
}

export function CompanyRootDomainsApiKeyBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  // Only an admin can save a key.
  const keyHandlers = ws.isAdmin ? { onAddKey: () => ws.handleOpenSettingsApiKeys?.() } : { askAdmin: true };

  const items = [
    {
      cardKey: 'company/root-domains-api-key/securitytrails-company',
      toolKey: 'securitytrails-company',
      hasKey: Boolean(ws.hasSecurityTrailsApiKey),
      req: { apiKey: 'securitytrails' },
      scanObj: ws.mostRecentSecurityTrailsCompanyScan,
      onStart: ws.startSecurityTrailsCompanyScan,
      onResults: ws.handleOpenSecurityTrailsCompanyResultsModal,
      onHistory: ws.handleOpenSecurityTrailsCompanyHistoryModal,
    },
    {
      cardKey: 'company/root-domains-api-key/github-recon',
      toolKey: 'github-recon',
      hasKey: Boolean(ws.hasGitHubApiKey),
      req: { apiKey: 'github' },
      scanObj: ws.mostRecentGitHubReconScan,
      onStart: ws.startGitHubReconScan,
      onResults: ws.handleOpenGitHubReconResultsModal,
      onHistory: ws.handleOpenGitHubReconHistoryModal,
    },
    {
      cardKey: 'company/root-domains-api-key/shodan-company',
      toolKey: 'shodan-company',
      hasKey: Boolean(ws.hasShodanApiKey),
      req: { paidPlan: 'shodan' },
      scanObj: ws.mostRecentShodanCompanyScan,
      onStart: ws.startShodanCompanyScan,
      onResults: ws.handleOpenShodanCompanyResultsModal,
      onHistory: ws.handleOpenShodanCompanyHistoryModal,
    },
    {
      cardKey: 'company/root-domains-api-key/censys-company',
      toolKey: 'censys-company',
      hasKey: Boolean(ws.hasCensysApiKey),
      req: { paidPlan: 'censys' },
      scanObj: ws.mostRecentCensysCompanyScan,
      onStart: ws.startCensysCompanyScan,
      onResults: ws.handleOpenCensysCompanyResultsModal,
      onHistory: ws.handleOpenCensysCompanyHistoryModal,
    },
  ];

  return (
    <CardGrid
      sectionKey="company/root-domains-api-key"
      cards={items.map((item) => {
        const count = domainsFromScan(item.scanObj);
        const unmet = item.hasKey ? [] : [item.req];
        const disabledReason = item.hasKey
          ? null
          : buildRequirementDisabledReason(item.req, keyHandlers);

        return {
          cardKey: item.cardKey,
          toolKey: item.toolKey,
          turnedOff: isTurnedOff(item.toolKey),
          element: (
            <ScanToolCard
              cardKey={item.cardKey}
              toolKey={item.toolKey}
              metrics={[
                {
                  label: 'Domains',
                  value: count === null && !item.hasKey ? null : (count ?? 0),
                  emptyReason: !item.hasKey && count === null ? 'Not recorded' : undefined,
                },
              ]}
              setup={{ unmet }}
              disabledReason={disabledReason}
              onStart={item.onStart}
              onResults={item.onResults}
              onHistory={item.onHistory}
            />
          ),
        };
      })}
    />
  );
}

export function CompanyConsolidateRootDomainsBody({ ws }) {
  const invScan = useScanState('investigate');
  const invActions = useScanActions('investigate');

  const count = ws.consolidatedCompanyDomainsCount || 0;
  const createdWildcards = (ws.scopeTargets || []).filter((target) => {
    if (target.type !== 'Wildcard' || !target.scope_target) return false;
    const baseDomain = target.scope_target.startsWith('*.')
      ? target.scope_target.substring(2)
      : target.scope_target;
    return (ws.consolidatedCompanyDomains || []).some((item) => {
      const domain = typeof item === 'string' ? item : item?.domain;
      return domain && domain.toLowerCase() === baseDomain.toLowerCase();
    });
  }).length;

  const steps = [
    {
      key: 'trim-root-domains',
      name: 'Trim root domains',
      optional: true,
      meta: 'Exclude out-of-scope domains before creating Wildcard targets.',
      action: {
        label: 'Open',
        onClick: ws.handleOpenTrimRootDomainsModal,
      },
    },
    {
      key: 'consolidate-company-domains',
      name: 'Consolidate',
      state: ws.isConsolidatingCompanyDomains ? 'current' : count > 0 ? 'done' : 'idle',
      meta: countOf(count, 'unique root domains'),
      action: {
        label: 'Consolidate',
        tier: 'primary',
        busy: Boolean(ws.isConsolidatingCompanyDomains),
        onClick: ws.handleConsolidateCompanyDomains,
      },
    },
    {
      key: 'investigate',
      name: 'Investigate',
      toolKey: 'investigate',
      scan: invScan,
      meta: invScan.hasEverRun ? 'Completed' : 'Not run yet',
      disabledReason: count === 0 ? 'Run Consolidate first: there are no root domains yet.' : undefined,
      action: {
        label: 'Probe',
        disabled: count === 0,
        onClick: () => invActions.start(ws.handleInvestigateRootDomains),
      },
      cancelActions: invActions,
    },
    {
      key: 'add-wildcard-targets',
      name: 'Add wildcard targets',
      state: createdWildcards > 0 ? 'done' : 'idle',
      meta: `${formatCount(createdWildcards)} created`,
      disabledReason: count === 0 ? 'Run Consolidate first: there are no root domains yet.' : undefined,
      action: {
        label: 'Open',
        disabled: count === 0,
        onClick: ws.handleOpenAddWildcardTargetsModal,
      },
    },
  ];

  return (
    <CardGrid
      sectionKey="company/consolidate-root-domains"
      cards={[
        {
          cardKey: 'company/consolidate-root-domains/pipeline',
          element: (
            <ToolCard
              cardKey="company/consolidate-root-domains/pipeline"
              kind="pipeline"
              title="Consolidate root domains"
              description="Merge discovered root domains, probe which ones resolve and add Wildcard targets."
              metrics={[
                { label: 'Unique root domains', value: count },
                { label: 'Wildcard targets created', value: createdWildcards },
              ]}
              steps={steps}
            />
          ),
        },
      ]}
    />
  );
}

export function CompanyCloudAssetsDnsBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();

  return (
    <CardGrid
      sectionKey="company/cloud-assets-dns"
      cards={[
        {
          cardKey: 'company/cloud-assets-dns/amass-enum-company',
          toolKey: 'amass-enum-company',
          turnedOff: isTurnedOff('amass-enum-company'),
          element: (
            <ScanToolCard
              cardKey="company/cloud-assets-dns/amass-enum-company"
              toolKey="amass-enum-company"
              metrics={[
                { label: 'Domains scanned', value: ws.amassEnumScannedDomainsCount || 0 },
                { label: 'Cloud assets', value: ws.amassEnumCompanyCloudDomains?.length ?? 0 },
              ]}
              onStart={ws.startAmassEnumCompanyScan}
              onResults={ws.handleOpenAmassEnumCompanyResultsModal}
              onHistory={ws.handleOpenAmassEnumCompanyHistoryModal}
              onConfigure={ws.handleOpenAmassEnumConfigModal}
            />
          ),
        },
        {
          cardKey: 'company/cloud-assets-dns/dnsx-company',
          toolKey: 'dnsx-company',
          turnedOff: isTurnedOff('dnsx-company'),
          element: (
            <ScanToolCard
              cardKey="company/cloud-assets-dns/dnsx-company"
              toolKey="dnsx-company"
              metrics={[
                { label: 'Domains scanned', value: ws.dnsxScannedDomainsCount || 0 },
                { label: 'DNS records', value: ws.dnsxCompanyDnsRecords?.length ?? 0 },
              ]}
              onStart={ws.startDNSxCompanyScan}
              onResults={ws.handleOpenDNSxCompanyResultsModal}
              onHistory={ws.handleOpenDNSxCompanyHistoryModal}
              onConfigure={ws.handleOpenDNSxConfigModal}
            />
          ),
        },
      ]}
    />
  );
}

export function CompanyCloudAssetsBruteForceBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const cloudCount = cloudEnumAssetCount(ws.mostRecentCloudEnumScan) ?? 0;

  return (
    <CardGrid
      sectionKey="company/cloud-assets-brute-force"
      cards={[
        {
          cardKey: 'company/cloud-assets-brute-force/cloud-enum',
          toolKey: 'cloud-enum',
          turnedOff: isTurnedOff('cloud-enum'),
          element: (
            <ScanToolCard
              cardKey="company/cloud-assets-brute-force/cloud-enum"
              toolKey="cloud-enum"
              metrics={[{ label: 'Cloud assets', value: cloudCount }]}
              onStart={ws.startCloudEnumScan}
              onResults={ws.handleOpenCloudEnumResultsModal}
              onHistory={ws.handleOpenCloudEnumHistoryModal}
              onConfigure={ws.handleOpenCloudEnumConfigModal}
            />
          ),
        },
        {
          cardKey: 'company/cloud-assets-brute-force/katana-company',
          toolKey: 'katana-company',
          turnedOff: isTurnedOff('katana-company'),
          element: (
            <ScanToolCard
              cardKey="company/cloud-assets-brute-force/katana-company"
              toolKey="katana-company"
              metrics={[{ label: 'Cloud assets', value: ws.katanaCompanyCloudAssets?.length ?? 0 }]}
              onStart={ws.startKatanaCompanyScan}
              onResults={ws.handleOpenKatanaCompanyResultsModal}
              onHistory={ws.handleOpenKatanaCompanyHistoryModal}
              onConfigure={ws.handleOpenKatanaCompanyConfigModal}
            />
          ),
        },
      ]}
    />
  );
}

export function CompanyAttackSurfaceBody({ ws }) {
  const steps = [
    {
      key: 'consolidate-attack-surface',
      name: 'Consolidate',
      state: ws.isConsolidatingAttackSurface ? 'current' : 'idle',
      meta: 'Merge every discovered ASN, network range, IP, domain, cloud asset and web server.',
      action: {
        label: 'Consolidate',
        tier: 'primary',
        busy: Boolean(ws.isConsolidatingAttackSurface),
        onClick: ws.handleConsolidateAttackSurface,
      },
    },
    {
      key: 'investigate-fqdns',
      name: 'Investigate',
      state: ws.isInvestigatingFQDNs ? 'current' : 'idle',
      meta: 'Resolve discovered FQDNs and confirm live web servers.',
      action: {
        label: 'Probe',
        busy: Boolean(ws.isInvestigatingFQDNs),
        onClick: ws.handleInvestigateFQDNs,
      },
    },
  ];

  return (
    <CardGrid
      sectionKey="company/attack-surface"
      cards={[
        {
          cardKey: 'company/attack-surface/pipeline',
          element: (
            <ToolCard
              cardKey="company/attack-surface/pipeline"
              kind="pipeline"
              title="Full attack surface"
              description="Consolidate every discovered asset across the company, probe live hosts and explore the attack surface."
              metricsVariant="kpi"
              metrics={[
                { label: 'ASNs', value: ws.attackSurfaceASNsCount || 0 },
                { label: 'Network ranges', value: ws.attackSurfaceNetworkRangesCount || 0 },
                { label: 'IP addresses', value: ws.attackSurfaceIPAddressesCount || 0 },
                { label: 'Domains', value: ws.attackSurfaceFQDNsCount || 0 },
                { label: 'Cloud assets', value: ws.attackSurfaceCloudAssetsCount || 0 },
                { label: 'Live web servers', value: ws.attackSurfaceLiveWebServersCount || 0 },
              ]}
              steps={steps}
              actions={{
                views: [
                  { label: 'Explore', onClick: ws.handleOpenExploreAttackSurfaceModal },
                  { label: 'Manage', onClick: ws.handleOpenManageAttackSurfaceModal },
                  { label: 'Visualize', onClick: ws.handleOpenAttackSurfaceVisualizationModal },
                ],
              }}
            />
          ),
        },
      ]}
    />
  );
}

export function CompanyNucleiBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const selTargets = ws.getNucleiSelectedTargetsCount?.() ?? 0;
  const plan = useNucleiPlan(ws.nucleiConfig);
  const estSeconds = nucleiEstimateSeconds(selTargets, plan.total, ws.nucleiConfig?.advanced_config?.rate_limit);
  const totalFindings = ws.getNucleiTotalFindings?.() ?? 0;
  const severities = countNucleiSeverities(ws.mostRecentNucleiScan?.result);
  const disabled = Boolean(ws.isNucleiScanDisabled?.());

  return (
    <CardGrid
      sectionKey="company/nuclei"
      cards={[
        {
          cardKey: 'company/nuclei/nuclei',
          toolKey: 'nuclei',
          turnedOff: isTurnedOff('nuclei'),
          element: (
            <ScanToolCard
              cardKey="company/nuclei/nuclei"
              toolKey="nuclei"
              span="full"
              metrics={[
                { label: 'Selected targets', value: selTargets },
                { label: 'Selected templates', value: plan.total, loading: plan.total === null && !plan.failed },
                { label: 'Est. scan time', value: formatEstimate(estSeconds) },
                { label: 'Findings', value: totalFindings },
              ]}
              severity={severities}
              disabledReason={
                disabled
                  ? {
                      text: 'Pick targets and templates in Configure first.',
                      link: { label: 'Configure', onClick: ws.handleOpenNucleiConfigModal },
                      setup: false,
                    }
                  : null
              }
              onStart={ws.startNucleiScan}
              onResults={ws.handleOpenNucleiResultsModal}
              onHistory={ws.handleOpenNucleiHistoryModal}
              onConfigure={ws.handleOpenNucleiConfigModal}
              more={[
                {
                  group: 'manage',
                  label: 'Tool settings',
                  onClick: () =>
                    ws.setCompanyConfigTool({
                      key: 'nuclei',
                      name: TOOL_NAMES.nuclei.name,
                    }),
                },
              ]}
            />
          ),
        },
      ]}
    />
  );
}
