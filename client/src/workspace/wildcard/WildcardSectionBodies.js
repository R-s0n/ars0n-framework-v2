import React from 'react';
import { CardGrid, ToolCard } from '../../components/ui';
import { TOOL_NAMES } from '../../data/toolNames';
import { useScanActions, useScanState } from '../../scan/useScanState';
import { useToolPreferences } from '../../scan/useToolPreferences';
import { countOf, formatCount, formatEstimate } from '../../utils/formatters';
import { nucleiEstimateSeconds, useNucleiPlan } from '../../hooks/useNucleiPlan';
import { countNucleiSeverities, getHttpxResultsCount } from '../../utils/scanMetrics';
import { resultRun } from '../../scan/resultRun';
import { countLines, gauSubdomainCount } from '../sections/metricHelpers';

function WildcardScanCard({
  cardKey,
  toolKey,
  sectionKey = null,
  metrics,
  onStart,
  onResults,
  onHistory = null,
  onConfigure = null,
  configureDisabled = false,
  more = undefined,
  disabledReason = null,
  severity = null,
  primaryLabel = undefined,
  span = 'auto',
}) {
  const scan = useScanState(toolKey);
  const { isTurnedOff } = useToolPreferences();
  const { start } = useScanActions(toolKey, { sectionKey, isTurnedOff });

  const actions = {
    primary: {
      ...(primaryLabel ? { label: primaryLabel } : {}),
      onClick: () => start(onStart),
    },
    views: [{ label: 'Results', onClick: onResults, disabled: !scan.hasEverRun }],
    ...(onHistory ? { history: { onClick: onHistory } } : {}),
    ...(onConfigure ? { configure: { onClick: onConfigure, disabled: configureDisabled } } : {}),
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
      disabledReason={disabledReason}
      actions={actions}
    />
  );
}

export function WildcardActiveEnumerationBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const lastScan = ws.scanHistory?.[ws.scanHistory.length - 1] || null;
  // The helper answers "---" without a scan.
  const totalRes = Number(ws.getResultLength?.(lastScan)) || 0;

  return (
    <CardGrid
      sectionKey="wildcard/active-enumeration"
      cards={[
        {
          cardKey: 'wildcard/active-enumeration/amass',
          toolKey: 'amass',
          turnedOff: isTurnedOff('amass'),
          element: (
            <WildcardScanCard
              cardKey="wildcard/active-enumeration/amass"
              toolKey="amass"
              sectionKey="wildcard/active-enumeration"
              span="full"
              metrics={[
                { label: 'Subdomains', value: ws.subdomains?.length ?? 0 },
                { label: 'DNS records', value: ws.dnsRecords?.length ?? 0 },
                { label: 'Cloud domains', value: ws.cloudDomains?.length ?? 0 },
                { label: 'Total results', value: totalRes },
              ]}
              onStart={ws.startAmassScan}
              onResults={ws.handleOpenAmassResults ? () => ws.handleOpenAmassResults('subdomains') : ws.handleOpenSubdomainsModal}
              onHistory={ws.handleOpenScanHistoryModal}
              onConfigure={() =>
                ws.setWildcardConfigTool({ key: 'amass', name: TOOL_NAMES.amass.name })
              }
              more={[
                { group: 'views', label: 'Infrastructure map', onClick: ws.handleOpenInfraModal },
              ]}
            />
          ),
        },
      ]}
    />
  );
}

// These two tools have no settings, so their cards show no Configure button.
const WITHOUT_SETTINGS = new Set(['sublist3r', 'assetfinder']);

export function WildcardSubdomainScrapingBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();

  const items = [
    {
      cardKey: 'wildcard/subdomain-scraping/sublist3r',
      toolKey: 'sublist3r',
      count: countLines(ws.mostRecentSublist3rScan?.result) ?? 0,
      onStart: ws.startSublist3rScan,
      onResults: ws.handleOpenSublist3rResultsModal,
    },
    {
      cardKey: 'wildcard/subdomain-scraping/assetfinder',
      toolKey: 'assetfinder',
      count: countLines(ws.mostRecentAssetfinderScan?.result) ?? 0,
      onStart: ws.startAssetfinderScan,
      onResults: ws.handleOpenAssetfinderResultsModal,
    },
    {
      cardKey: 'wildcard/subdomain-scraping/gau',
      toolKey: 'gau',
      count: gauSubdomainCount(ws.mostRecentGauScan) ?? 0,
      onStart: ws.startGauScan,
      onResults: ws.handleOpenGauResultsModal,
    },
    {
      cardKey: 'wildcard/subdomain-scraping/ctl',
      toolKey: 'ctl',
      count: countLines(ws.mostRecentCTLScan?.result) ?? 0,
      onStart: ws.startCTLScan,
      onResults: ws.handleOpenCTLResultsModal,
    },
    {
      cardKey: 'wildcard/subdomain-scraping/subfinder',
      toolKey: 'subfinder',
      count: countLines(ws.mostRecentSubfinderScan?.result) ?? 0,
      onStart: ws.startSubfinderScan,
      onResults: ws.handleOpenSubfinderResultsModal,
    },
  ];

  return (
    <CardGrid
      sectionKey="wildcard/subdomain-scraping"
      cards={items.map((item) => ({
        cardKey: item.cardKey,
        toolKey: item.toolKey,
        turnedOff: isTurnedOff(item.toolKey),
        element: (
          <WildcardScanCard
            cardKey={item.cardKey}
            toolKey={item.toolKey}
            sectionKey="wildcard/subdomain-scraping"
            metrics={[{ label: 'Subdomains', value: item.count }]}
            onStart={item.onStart}
            onResults={item.onResults}
            onHistory={ws.openRunHistory ? () => ws.openRunHistory(item.toolKey) : null}
            onConfigure={
              WITHOUT_SETTINGS.has(item.toolKey)
                ? null
                : () =>
                    ws.setWildcardConfigTool({
                      key: TOOL_NAMES[item.toolKey]?.configKey || item.toolKey,
                      name: TOOL_NAMES[item.toolKey]?.name || item.toolKey,
                    })
            }
          />
        ),
      }))}
    />
  );
}

function WildcardConsolidateRoundCard({ round, ws }) {
  const sectionKey = `wildcard/consolidate-round-${round}`;
  const cardKey = `${sectionKey}/pipeline`;
  const httpxScan = useScanState('httpx');
  const httpxActions = useScanActions('httpx', { sectionKey });

  const consolidatedCount = ws.consolidatedCount || 0;
  const hasSubdomains = (ws.consolidatedSubdomains?.length || 0) > 0;
  const liveCount = getHttpxResultsCount(resultRun(ws.mostRecentHttpxScan, ws.httpxScans));

  const steps = [
    {
      key: 'consolidate',
      name: 'Consolidate',
      state: ws.isConsolidating ? 'current' : consolidatedCount > 0 ? 'done' : 'idle',
      meta: countOf(consolidatedCount, 'unique subdomains'),
      action: {
        label: 'Consolidate',
        busy: Boolean(ws.isConsolidating),
        onClick: ws.handleConsolidate,
      },
      view: {
        label: 'Unique subdomains',
        onClick: ws.handleOpenUniqueSubdomainsModal,
        disabled: !hasSubdomains,
      },
    },
    {
      key: 'httpx',
      name: 'Probe live web servers',
      toolKey: 'httpx',
      scan: httpxScan,
      meta:
        round === 1 && !hasSubdomains
          ? 'Probes the base domain even with 0 subdomains.'
          : `${formatCount(liveCount)} live`,
      disabledReason:
        round !== 1 && !hasSubdomains
          ? 'Run Consolidate first: there are no subdomains to probe yet.'
          : undefined,
      action: {
        label: 'Probe',
        tier: 'primary',
        disabled: round !== 1 && !hasSubdomains,
        onClick: () => httpxActions.start(ws.startHttpxScan),
      },
      cancelActions: httpxActions,
      view: {
        label: 'Live web servers',
        onClick: ws.handleOpenHttpxResultsModal,
        disabled: !httpxScan.hasEverRun && liveCount === 0,
      },
    },
  ];

  return (
    <CardGrid
      sectionKey={sectionKey}
      cards={[
        {
          cardKey,
          element: (
            <ToolCard
              cardKey={cardKey}
              kind="pipeline"
              title="Consolidate and probe"
              description="Merge every subdomain found so far, then find which ones serve the web."
              metrics={[
                { label: 'Unique subdomains', value: consolidatedCount },
                { label: 'Live web servers', value: liveCount },
              ]}
              steps={steps}
              actions={{
                configure: { onClick: ws.handleOpenConfigureHttpxModal },
              }}
            />
          ),
        },
      ]}
    />
  );
}

export function WildcardConsolidateRound1Body({ ws }) {
  return <WildcardConsolidateRoundCard round={1} ws={ws} />;
}

export function WildcardConsolidateRound2Body({ ws }) {
  return <WildcardConsolidateRoundCard round={2} ws={ws} />;
}

export function WildcardConsolidateRound3Body({ ws }) {
  return <WildcardConsolidateRoundCard round={3} ws={ws} />;
}

export function WildcardBruteForceBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const shuffleCount = countLines(ws.mostRecentShuffleDNSScan?.result) ?? 0;
  const cewlCount = countLines(ws.mostRecentShuffleDNSCustomScan?.result) ?? 0;

  return (
    <CardGrid
      sectionKey="wildcard/brute-force"
      cards={[
        {
          cardKey: 'wildcard/brute-force/shuffledns',
          toolKey: 'shuffledns',
          turnedOff: isTurnedOff('shuffledns'),
          element: (
            <WildcardScanCard
              cardKey="wildcard/brute-force/shuffledns"
              toolKey="shuffledns"
              sectionKey="wildcard/brute-force"
              metrics={[{ label: 'Subdomains', value: shuffleCount }]}
              onStart={ws.startShuffleDNSScan}
              onResults={ws.handleOpenShuffleDNSResultsModal}
              onHistory={ws.openRunHistory ? () => ws.openRunHistory('shuffledns') : null}
              onConfigure={() =>
                ws.setWildcardConfigTool({ key: 'shuffledns', name: TOOL_NAMES.shuffledns.name })
              }
            />
          ),
        },
        {
          cardKey: 'wildcard/brute-force/cewl',
          toolKey: 'cewl',
          turnedOff: isTurnedOff('cewl'),
          element: (
            <WildcardScanCard
              cardKey="wildcard/brute-force/cewl"
              toolKey="cewl"
              sectionKey="wildcard/brute-force"
              metrics={[{ label: 'Subdomains', value: cewlCount }]}
              onStart={ws.startCeWLScan}
              onResults={ws.handleOpenCeWLResultsModal}
              onHistory={ws.openRunHistory ? () => ws.openRunHistory('cewl') : null}
              onConfigure={() =>
                ws.setWildcardConfigTool({ key: 'cewl', name: TOOL_NAMES.cewl.name })
              }
            />
          ),
        },
      ]}
    />
  );
}

export function WildcardJavascriptDiscoveryBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const gospiderCount = countLines(ws.mostRecentGoSpiderScan?.result) ?? 0;
  const subdomainizerCount = countLines(ws.mostRecentSubdomainizerScan?.result) ?? 0;

  return (
    <CardGrid
      sectionKey="wildcard/javascript-discovery"
      cards={[
        {
          cardKey: 'wildcard/javascript-discovery/gospider',
          toolKey: 'gospider',
          turnedOff: isTurnedOff('gospider'),
          element: (
            <WildcardScanCard
              cardKey="wildcard/javascript-discovery/gospider"
              toolKey="gospider"
              sectionKey="wildcard/javascript-discovery"
              metrics={[{ label: 'Subdomains', value: gospiderCount }]}
              onStart={ws.startGoSpiderScan}
              onResults={ws.handleOpenGoSpiderResultsModal}
              onHistory={ws.openRunHistory ? () => ws.openRunHistory('gospider') : null}
              onConfigure={() =>
                ws.setWildcardConfigTool({ key: 'gospider', name: TOOL_NAMES.gospider.name })
              }
            />
          ),
        },
        {
          cardKey: 'wildcard/javascript-discovery/subdomainizer',
          toolKey: 'subdomainizer',
          turnedOff: isTurnedOff('subdomainizer'),
          element: (
            <WildcardScanCard
              cardKey="wildcard/javascript-discovery/subdomainizer"
              toolKey="subdomainizer"
              sectionKey="wildcard/javascript-discovery"
              metrics={[{ label: 'Subdomains', value: subdomainizerCount }]}
              onStart={ws.startSubdomainizerScan}
              onResults={ws.handleOpenSubdomainizerResultsModal}
              onHistory={ws.openRunHistory ? () => ws.openRunHistory('subdomainizer') : null}
              onConfigure={() =>
                ws.setWildcardConfigTool({
                  key: 'subdomainizer',
                  name: TOOL_NAMES.subdomainizer.name,
                })
              }
            />
          ),
        },
      ]}
    />
  );
}

export function WildcardDecisionPointBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const metaScan = useScanState('metadata');

  const hasHttpx =
    resultRun(ws.mostRecentHttpxScan, ws.httpxScans)?.status === 'success' &&
    Array.isArray(ws.httpxScans) &&
    ws.httpxScans.length > 0;

  const totalUrls = ws.mostRecentMetaDataScan?.total_urls ?? 0;
  const hasMetaDataResults =
    metaScan.hasEverRun ||
    ws.mostRecentMetaDataScan?.status === 'success' ||
    ws.mostRecentMetaDataScan?.status === 'cancelled';

  return (
    <CardGrid
      sectionKey="wildcard/decision-point"
      cards={[
        {
          cardKey: 'wildcard/decision-point/metadata',
          toolKey: 'metadata',
          turnedOff: isTurnedOff('metadata'),
          element: (
            <WildcardScanCard
              cardKey="wildcard/decision-point/metadata"
              toolKey="metadata"
              sectionKey="wildcard/decision-point"
              span="full"
              primaryLabel="Capture metadata"
              metrics={[
                {
                  label: 'Web servers',
                  value: totalUrls,
                  sub: 'in the last run',
                },
              ]}
              disabledReason={
                !hasHttpx
                  ? {
                      text: 'Run a probe round first: no live web servers yet.',
                      setup: false,
                    }
                  : null
              }
              onStart={ws.startMetaDataScan}
              onResults={ws.handleOpenMetaDataModal}
              onHistory={ws.openRunHistory ? () => ws.openRunHistory('metadata') : null}
              onConfigure={ws.handleOpenConfigureMetaDataModal}
              configureDisabled={!hasHttpx}
              more={[
                {
                  group: 'views',
                  label: 'Recon summary',
                  onClick: ws.handleOpenReconResultsModal,
                },
                {
                  group: 'views',
                  label: 'ROI report',
                  onClick: ws.handleOpenROIReport,
                  disabled: !hasMetaDataResults,
                },
              ]}
            />
          ),
        },
      ]}
    />
  );
}

export function WildcardNucleiBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const selTargets = ws.getWildcardNucleiSelectedTargetsCount?.() ?? 0;
  const plan = useNucleiPlan(ws.wildcardNucleiConfig);
  const estSeconds = nucleiEstimateSeconds(selTargets, plan.total, ws.wildcardNucleiConfig?.advanced_config?.rate_limit);
  const totalFindings = ws.getWildcardNucleiTotalFindings?.() ?? 0;
  const severities = countNucleiSeverities(ws.mostRecentWildcardNucleiScan?.result);
  const disabled = Boolean(ws.isWildcardNucleiScanDisabled?.());

  return (
    <CardGrid
      sectionKey="wildcard/nuclei"
      cards={[
        {
          cardKey: 'wildcard/nuclei/nuclei',
          toolKey: 'nuclei',
          turnedOff: isTurnedOff('nuclei'),
          element: (
            <WildcardScanCard
              cardKey="wildcard/nuclei/nuclei"
              toolKey="nuclei"
              sectionKey="wildcard/nuclei"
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
                      link: { label: 'Configure', onClick: ws.handleOpenWildcardNucleiConfigModal },
                      setup: false,
                    }
                  : null
              }
              onStart={ws.startWildcardNucleiScan}
              onResults={ws.handleOpenWildcardNucleiResultsModal}
              onHistory={ws.handleOpenWildcardNucleiHistoryModal}
              onConfigure={ws.handleOpenWildcardNucleiConfigModal}
              more={[
                {
                  group: 'manage',
                  label: 'Tool settings',
                  onClick: () =>
                    ws.setWildcardConfigTool({ key: 'nuclei', name: TOOL_NAMES.nuclei.name }),
                },
              ]}
            />
          ),
        },
      ]}
    />
  );
}
