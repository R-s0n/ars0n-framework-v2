import React, { useState } from 'react';
import { ToolCard } from '../../components/ui';
import { TOOL_NAMES } from '../../data/toolNames';
import { useWildcardCandidates } from '../../hooks/useWildcardCandidates';
import { useScanActions, useScanState } from '../../scan/useScanState';
import { useToolPreferences } from '../../scan/useToolPreferences';
import { countOf, formatCount, formatEstimate } from '../../utils/formatters';
import { calculateEstimatedScanSeconds } from '../../utils/scanMetrics';
import { SectionRegistryCardGrid } from '../sections/cardRegistry';
import { lastRunCount, webServersFound, wildcardCandidatesKey } from '../sections/metricHelpers';
import InvestigateCard from './InvestigateCard';

export function CompanyNetworkRangesBody({ ws }) {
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
      view: {
        label: 'Network ranges',
        onClick: () => ws.handleOpenAssetListModal?.({ kind: 'network_ranges', view: 'now' }),
        disabled: !hasRawRanges,
      },
    },
  ];

  return (
    <SectionRegistryCardGrid
      sectionKey="company/network-ranges"
      ws={ws}
      cards={[
        'company/network-ranges/amass-intel',
        'company/network-ranges/metabigor-company',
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

export function CompanyLiveWebServersBody({ ws }) {
  const ipPortScan = useScanState('ip-port');
  const metaScan = useScanState('company-metadata');
  const ipPortActions = useScanActions('ip-port');
  const metaActions = useScanActions('company-metadata');

  const rangesCount = ws.consolidatedNetworkRangesCount || 0;
  const estSeconds = calculateEstimatedScanSeconds(ws.consolidatedNetworkRanges);
  // Metadata is captured for the newest scan, even when the number is still that of the last finished one.
  const liveCount = ws.mostRecentIPPortScan?.live_web_servers_found ?? 0;
  const liveTotal = lastRunCount(ws.mostRecentIPPortScan, ws.ipPortScans, webServersFound) ?? 0;

  const steps = [
    {
      key: 'ip-port',
      name: TOOL_NAMES['ip-port'].name,
      toolKey: 'ip-port',
      scan: ipPortScan,
      meta: ipPortScan.hasEverRun ? countOf(liveTotal, 'live web servers') : 'Not run yet',
      disabledReason:
        rangesCount === 0
          ? { text: 'Consolidate network ranges in step 1 first: there are no ranges to scan yet.' }
          : undefined,
      action: {
        label: 'Scan',
        tier: 'primary',
        disabled: rangesCount === 0,
        onClick: () => ipPortActions.start(ws.handleDiscoverLiveIPs),
      },
      cancelActions: ipPortActions,
      view: {
        label: 'Web servers',
        onClick: () => ws.handleOpenAssetListModal?.({ kind: 'web_servers', view: 'now' }),
        disabled: !ipPortScan.hasEverRun && liveCount === 0,
      },
    },
    {
      key: 'company-metadata',
      name: 'Capture metadata',
      toolKey: 'company-metadata',
      scan: metaScan,
      meta: metaScan.hasEverRun ? 'Captured' : 'Not run yet',
      disabledReason:
        liveCount === 0
          ? {
              text: liveTotal > 0
                ? 'Run IP/Port scan again first: the newest scan has no live web servers.'
                : 'Run IP/Port scan first: no live web servers yet.',
            }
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
    <SectionRegistryCardGrid
      sectionKey="company/live-web-servers"
      ws={ws}
      cards={[
        {
          cardKey: 'company/live-web-servers/pipeline',
          element: (
            <ToolCard
              cardKey="company/live-web-servers/pipeline"
              kind="pipeline"
              title="Discover live web servers"
              description="Scan the consolidated network ranges for live hosts and capture metadata."
              metrics={[
                { label: 'Network ranges', value: rangesCount },
                { label: 'Est. scan time', value: formatEstimate(estSeconds) },
                { label: 'Live web servers', value: liveTotal },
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

  return (
    <SectionRegistryCardGrid
      sectionKey="company/root-domains-no-key"
      ws={ws}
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
        'company/root-domains-no-key/ctl-company',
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
  return (
    <SectionRegistryCardGrid
      sectionKey="company/root-domains-api-key"
      ws={ws}
      cards={[
        'company/root-domains-api-key/securitytrails-company',
        'company/root-domains-api-key/github-recon',
        'company/root-domains-api-key/shodan-company',
        'company/root-domains-api-key/censys-company',
      ]}
    />
  );
}

export function CompanyConsolidateRootDomainsBody({ ws }) {
  const invScan = useScanState('investigate');
  const invActions = useScanActions('investigate');
  const [reopenPicker, setReopenPicker] = useState(false);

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

  const targetId = ws.activeTarget?.type === 'Company' ? ws.activeTarget.id : null;
  const companyName = ws.activeTarget?.scope_target || '';
  const invRow = ws.mostRecentInvestigateScan || null;
  const refreshKey = `${wildcardCandidatesKey(ws)}|${createdWildcards}`;

  const { data: candidates } = useWildcardCandidates(targetId, {
    enabled: Boolean(targetId && count > 0),
    refreshKey,
  });

  const handleStartInvestigate = (confirmedDomain = '') => {
    return invActions.start(() => ws.handleInvestigateRootDomains?.(confirmedDomain));
  };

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
      view: {
        label: 'Root domains',
        onClick: () => ws.handleOpenAssetListModal?.({ kind: 'root_domains', view: 'now' }),
        disabled: count === 0,
      },
    },
    {
      key: 'investigate',
      name: 'Investigate',
      toolKey: 'investigate',
      scan: invScan,
      meta: invScan.hasEverRun ? 'Completed' : 'Not run yet',
      disabledReason:
        count === 0
          ? { text: 'Run Consolidate first: there are no root domains yet.' }
          : undefined,
      hideAction: count > 0,
      hideRunStripWhenLive: count > 0,
      action: {
        label: 'Probe',
        disabled: count === 0,
        onClick: () => setReopenPicker(true),
      },
      cancelActions: invActions,
      body:
        count > 0 ? (
          <InvestigateCard
            companyName={companyName}
            domainCount={count}
            candidates={candidates}
            liveScan={invScan}
            rawScan={invRow}
            startBusy={Boolean(invScan.isBusy && !invScan.isLive)}
            reopenPicker={reopenPicker}
            onDismissPicker={() => setReopenPicker(false)}
            onStart={handleStartInvestigate}
            onOpenChooser={ws.handleOpenAddWildcardTargetsModal}
          />
        ) : null,
    },
    {
      key: 'add-wildcard-targets',
      name: 'Choose wildcard targets',
      state: createdWildcards > 0 ? 'done' : 'idle',
      meta: `${formatCount(createdWildcards)} created`,
      disabledReason:
        count === 0
          ? { text: 'Run Consolidate first: there are no root domains yet.' }
          : undefined,
      action: {
        label: 'Choose targets',
        againLabel: 'Choose more',
        disabled: count === 0,
        onClick: ws.handleOpenAddWildcardTargetsModal,
      },
    },
  ];

  return (
    <SectionRegistryCardGrid
      sectionKey="company/consolidate-root-domains"
      ws={ws}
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
  return (
    <SectionRegistryCardGrid
      sectionKey="company/cloud-assets-dns"
      ws={ws}
      cards={[
        'company/cloud-assets-dns/amass-enum-company',
        'company/cloud-assets-dns/dnsx-company',
      ]}
    />
  );
}

export function CompanyCloudAssetsBruteForceBody({ ws }) {
  return (
    <SectionRegistryCardGrid
      sectionKey="company/cloud-assets-brute-force"
      ws={ws}
      cards={[
        'company/cloud-assets-brute-force/cloud-enum',
        'company/cloud-assets-brute-force/katana-company',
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
    <SectionRegistryCardGrid
      sectionKey="company/attack-surface"
      ws={ws}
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
  return (
    <SectionRegistryCardGrid
      sectionKey="company/nuclei"
      ws={ws}
      cards={['company/nuclei/nuclei']}
    />
  );
}
