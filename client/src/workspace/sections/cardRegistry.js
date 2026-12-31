import React, { useMemo } from 'react';
import { Callout, CardGrid, ToolCard, buildRequirementDisabledReason } from '../../components/ui';
import { ATTACK_TOOL_SECTIONS } from '../../data/attackTools';
import { TOOL_NAMES } from '../../data/toolNames';
import { WORKFLOW_CARDS } from '../../data/workflowCards';
import { nucleiEstimateSeconds, useNucleiPlan } from '../../hooks/useNucleiPlan';
import { resultRun } from '../../scan/resultRun';
import { unprovenRun } from '../../scan/unprovenRun';
import { useScanActions, useScanState } from '../../scan/useScanState';
import { useToolPreferences } from '../../scan/useToolPreferences';
import { useSectionMovedTools } from '../../contexts/SectionOffToolsContext';
import { formatCount, formatEstimate, normalizeScanStatus, parseServerTime } from '../../utils/formatters';
import { countNucleiSeverities } from '../../utils/scanMetrics';
import {
  cloudEnumAssetCount,
  countLines,
  countedRun,
  countedVectorScan,
  domainsFromScan,
  gauSubdomainCount,
  lastRunCount,
  nucleiFindingCount,
} from './metricHelpers';

/**
 * Pipeline inner scan keys and workspace cards that stay inside their owning step
 * rather than moving between steps on the board (matches server nonMovableScanStepKeys).
 */
export const NON_MOVABLE_SCAN_CARD_KEYS = new Set([
  'company/live-web-servers/ip-port',
  'company/live-web-servers/company-metadata',
  'company/consolidate-root-domains/investigate',
  'company/attack-surface/investigate-fqdns',
  'wildcard/consolidate-round-1/httpx',
  'wildcard/consolidate-round-2/httpx',
  'wildcard/consolidate-round-3/httpx',
  'url/endpoints/endpoint-scan',
  'url/attack-vectors/reflection-probe',
  'url/attack-vectors/triage',
  'url/request-flows/flow-detection',
]);

// All standalone built-in kind:"scan" cards that can move between steps of the same workflow base.
export const MOVABLE_SCAN_CARDS = Object.freeze(
  WORKFLOW_CARDS.filter(
    (p) => p.kind === 'scan' && !p.pipeline && !NON_MOVABLE_SCAN_CARD_KEYS.has(p.id)
  )
);

const MOVABLE_BY_ID = new Map(MOVABLE_SCAN_CARDS.map((p) => [p.id, p]));

export function isMovableScanCard(cardKey, workflowBase = null) {
  const rec = MOVABLE_BY_ID.get(cardKey);
  if (!rec) return false;
  if (workflowBase && rec.workflow !== String(workflowBase).toLowerCase()) return false;
  return true;
}

export function movableScanCardsForWorkflow(workflowBase) {
  const base = String(workflowBase || '').toLowerCase();
  return MOVABLE_SCAN_CARDS.filter((p) => p.workflow === base);
}

// ---- Shared scan card primitives ----

function CompanyScanToolCard({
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

function WildcardScanCard({
  cardKey,
  toolKey,
  name = undefined,
  titleHref = undefined,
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
      name={name}
      titleHref={titleHref}
      scan={scan}
      span={span}
      metrics={metrics}
      severity={severity}
      disabledReason={disabledReason}
      actions={actions}
    />
  );
}

// CeWL has two runs: it collects the words, then the server tries them with ShuffleDNS. The card shows the one that
// is working, so it runs as long as the list on the left says so, and Cancel stops the right run.
function CeWLCard({ ws }) {
  const words = useScanState('cewl');
  const tries = useScanState('shufflednscustom');
  return (
    <WildcardScanCard
      cardKey="wildcard/brute-force/cewl"
      toolKey={tries.isLive && !words.isLive ? 'shufflednscustom' : 'cewl'}
      name={TOOL_NAMES.cewl.name}
      titleHref={TOOL_NAMES.cewl.upstream}
      sectionKey="wildcard/brute-force"
      metrics={[{ label: 'Subdomains', value: countLines(ws.mostRecentShuffleDNSCustomScan?.result) ?? 0 }]}
      onStart={ws.startCeWLScan}
      onResults={ws.handleOpenCeWLResultsModal}
      onHistory={ws.openRunHistory ? () => ws.openRunHistory('cewl') : null}
      onConfigure={() => ws.setWildcardConfigTool({ key: 'cewl', name: TOOL_NAMES.cewl.name })}
    />
  );
}

function UrlScanCard({
  cardKey,
  toolKey,
  sectionKey,
  metrics,
  onStart,
  onResults,
  onHistory = null,
  onConfigure = null,
  more = undefined,
  span = 'auto',
  resultsDisabledOverride = undefined,
  children = null,
}) {
  const scan = useScanState(toolKey);
  const { isTurnedOff } = useToolPreferences();
  const { start } = useScanActions(toolKey, { sectionKey, isTurnedOff });

  const resultsDisabled =
    resultsDisabledOverride !== undefined ? resultsDisabledOverride : !scan.hasEverRun;

  const actions = {
    primary: { onClick: () => start(onStart) },
    views: [{ label: 'Results', onClick: onResults, disabled: resultsDisabled }],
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
      actions={actions}
    >
      {children}
    </ToolCard>
  );
}

const SCAN_UNIT_META = {
  vector: { singular: 'Vector', plural: 'Vectors' },
  URL: { singular: 'URL', plural: 'URLs' },
  url: { singular: 'URL', plural: 'URLs' },
  endpoint: { singular: 'Endpoint', plural: 'Endpoints' },
  repository: { singular: 'Repository', plural: 'Repositories' },
  request: { singular: 'Request', plural: 'Requests' },
  token: { singular: 'Token', plural: 'Tokens' },
};

function scanUnitMeta(rawUnit) {
  return SCAN_UNIT_META[rawUnit] || SCAN_UNIT_META.vector;
}

function buildStandaloneScanState(tool, status) {
  const s = status?.scan;
  const unitInfo = scanUnitMeta(status?.eligibility?.scan_unit);
  if (!s) {
    return {
      toolKey: tool.key,
      name: TOOL_NAMES[tool.key]?.name || tool.name,
      status: 'not_run',
      label: 'Not run',
      tone: 'off',
      isLive: false,
      isBusy: false,
      hasEverRun: false,
      runCount: 0,
      canCancel: false,
    };
  }
  const norm = normalizeScanStatus(s.status, { pendingMeans: 'running' });
  const isLive = norm.key === 'running' || norm.key === 'queued' || norm.key === 'cancelling';
  const hasEverRun = !isLive && norm.key !== 'not_run';
  const unproven = unprovenRun(s);
  const shown = unproven ? normalizeScanStatus(unproven.status) : norm;
  return {
    toolKey: tool.key,
    name: TOOL_NAMES[tool.key]?.name || tool.name,
    status: shown.key,
    label: unproven?.label || shown.label,
    statusLabel: unproven?.label || null,
    partialReason: unproven?.summary || null,
    tone: shown.tone,
    isLive,
    isBusy: isLive,
    hasEverRun: hasEverRun || Boolean(s.finding_count > 0),
    runCount: hasEverRun ? 1 : 0,
    canCancel: isLive,
    progress:
      isLive && typeof s.eligible_vectors === 'number' && s.eligible_vectors > 0
        ? { done: s.completed_vectors || 0, total: s.eligible_vectors, noun: unitInfo.singular }
        : null,
    currentItem: s.current_host || null,
    startedAt: parseServerTime(s.created_at),
    finishedAt: parseServerTime(s.completed_at),
    error: s.error || unproven
      ? { summary: s.error || unproven.summary, detail: s.error || unproven.reason }
      : null,
  };
}

/**
 * Single URL Attack tool card built on ToolCard (BUILD-SPEC 2.16.4).
 * Works inside ScanStateProvider and standalone in unit tests.
 */
export function VectorScanCard({
  tool,
  sectionKey = null,
  status = null,
  disabled = false,
  onConfig = null,
  onScan = null,
  onResults = null,
  onHistory = null,
}) {
  const storeScan = useScanState(tool.key);
  const { isTurnedOff } = useToolPreferences();
  const { start } = useScanActions(tool.key, { sectionKey, isTurnedOff });

  const standaloneScan = useMemo(() => buildStandaloneScanState(tool, status), [tool, status]);
  const effectiveScan =
    storeScan && (storeScan.status !== 'not_run' || storeScan.hasEverRun || storeScan.startError)
      ? storeScan
      : standaloneScan;

  const eligibility = status?.eligibility || null;
  const rawUnit = eligibility?.scan_unit || 'vector';
  const unitInfo = scanUnitMeta(rawUnit);
  const scanCount = eligibility?.scan_count;
  const dedupes =
    rawUnit !== 'vector' &&
    scanCount !== undefined &&
    scanCount !== null &&
    scanCount !== eligibility?.eligible;

  let eligibilityMetric;
  if (!eligibility) {
    eligibilityMetric = {
      label: 'Eligible vectors',
      value: null,
      emptyReason: 'Not read yet',
    };
  } else if (rawUnit === 'vector') {
    eligibilityMetric = {
      label: 'Eligible vectors',
      value: eligibility.eligible,
      of: eligibility.total,
    };
  } else if (dedupes) {
    eligibilityMetric = {
      label: `${unitInfo.plural} to scan`,
      value: scanCount,
    };
  } else {
    eligibilityMetric = {
      label: `Eligible ${unitInfo.plural.toLowerCase()}`,
      value: eligibility.eligible,
      of: eligibility.total,
    };
  }

  const countedScan = countedVectorScan(status) || status?.scan;
  const findingsCount = countedScan?.finding_count ?? effectiveScan.resultCount ?? 0;
  const severityCounts = countedScan?.severity_counts || null;
  const cardKey = sectionKey ? `${sectionKey}/${tool.key}` : `url/attack-tools/${tool.key}`;

  const handlePrimaryClick = () => {
    if (!onScan) return;
    if (storeScan && storeScan.targetId) {
      start(() => onScan(tool));
    } else {
      onScan(tool);
    }
  };

  return (
    <ToolCard
      cardKey={cardKey}
      toolKey={TOOL_NAMES[tool.key] ? tool.key : null}
      title={TOOL_NAMES[tool.key] ? undefined : tool.name}
      titleHref={TOOL_NAMES[tool.key] ? undefined : (tool.url || null)}
      description={TOOL_NAMES[tool.key] ? undefined : (tool.oneLine || tool.description)}
      kind="scan"
      scan={effectiveScan}
      metrics={[
        eligibilityMetric,
        { label: 'Findings', value: findingsCount },
      ]}
      severity={findingsCount > 0 ? severityCounts : null}
      actions={{
        primary: {
          label: 'Scan',
          disabled,
          onClick: handlePrimaryClick,
        },
        views: [
          {
            label: 'Results',
            disabled: disabled || (!effectiveScan.hasEverRun && Boolean(status && !status.scan)),
            onClick: () => onResults?.(tool),
          },
        ],
        ...(onHistory ? { history: { onClick: () => onHistory(tool) } } : {}),
        configure: {
          disabled,
          onClick: () => onConfig?.(tool),
        },
      }}
    />
  );
}

// ---- Individual lifted scan card components by cardKey ----

function CompanyApiKeyScanCard({ ws, cardKey, toolKey, hasKey, req, scanObj, onStart, onResults, onHistory }) {
  const keyHandlers = ws.isAdmin ? { onAddKey: () => ws.handleOpenSettingsApiKeys?.() } : { askAdmin: true };
  const count = domainsFromScan(scanObj);
  const unmet = hasKey ? [] : [req];
  const disabledReason = hasKey ? null : buildRequirementDisabledReason(req, keyHandlers);
  return (
    <CompanyScanToolCard
      cardKey={cardKey}
      toolKey={toolKey}
      metrics={[
        {
          label: 'Domains',
          value: count === null && !hasKey ? null : (count ?? 0),
          emptyReason: !hasKey && count === null ? 'Not recorded' : undefined,
        },
      ]}
      setup={{ unmet }}
      disabledReason={disabledReason}
      onStart={onStart}
      onResults={onResults}
      onHistory={onHistory}
    />
  );
}

function CompanyNucleiCard({ ws }) {
  const selTargets = ws.getNucleiSelectedTargetsCount?.() ?? 0;
  const plan = useNucleiPlan(ws.nucleiConfig);
  const estSeconds = nucleiEstimateSeconds(selTargets, plan.total, ws.nucleiConfig?.advanced_config?.rate_limit);
  const totalFindings = ws.getNucleiTotalFindings?.() ?? 0;
  const severities = countNucleiSeverities(
    (countedRun(ws.mostRecentNucleiScan, ws.nucleiScans, nucleiFindingCount) || ws.mostRecentNucleiScan)?.result
  );
  const disabled = Boolean(ws.isNucleiScanDisabled?.());
  return (
    <CompanyScanToolCard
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
  );
}

function WildcardMetadataCard({ ws }) {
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
  );
}

function WildcardNucleiCard({ ws }) {
  const selTargets = ws.getWildcardNucleiSelectedTargetsCount?.() ?? 0;
  const plan = useNucleiPlan(ws.wildcardNucleiConfig);
  const estSeconds = nucleiEstimateSeconds(selTargets, plan.total, ws.wildcardNucleiConfig?.advanced_config?.rate_limit);
  const totalFindings = ws.getWildcardNucleiTotalFindings?.() ?? 0;
  const severities = countNucleiSeverities(
    (countedRun(ws.mostRecentWildcardNucleiScan, ws.wildcardNucleiScans, nucleiFindingCount)
      || ws.mostRecentWildcardNucleiScan)?.result
  );
  const disabled = Boolean(ws.isWildcardNucleiScanDisabled?.());

  return (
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
  );
}

function UrlWafProbeCard({ ws }) {
  const wafScan = useScanState('waf-probe');
  const waf = ws.wafProbeCard || {};
  const hasWafResults =
    wafScan.hasEverRun || (Array.isArray(ws.wafProbeScans) && ws.wafProbeScans.some((s) => s?.result));
  const postureEntry = waf.posture && ws.WAF_POSTURE ? ws.WAF_POSTURE[waf.posture] : null;

  let postureLead = null;
  let postureDanger = false;
  if (waf.topBlocker) {
    postureLead = waf.topBlocker;
    postureDanger = true;
  } else if (waf.state === 'ok' && waf.blockers > 0) {
    postureLead = `${waf.blockers} ${waf.blockers === 1 ? 'finding' : 'findings'} will break your scans`;
    postureDanger = true;
  } else if (postureEntry) {
    postureLead = postureEntry.text;
  }

  const wafDetails = [];
  if (waf.state === 'ok' && waf.rateLimited !== null && waf.rateLimited !== undefined) {
    wafDetails.push(
      `${waf.rateLimited ? 'Rate limiting observed under load' : 'No rate limiting observed under load'}${
        waf.concurrency ? ` | throughput plateaus at ${waf.concurrency} concurrent` : ''
      }`
    );
  }
  if (waf.state === 'ok' && waf.hostRoutingText) {
    wafDetails.push(waf.hostRoutingText);
  }

  return (
    <UrlScanCard
      cardKey="url/starting-point/waf-probe"
      toolKey="waf-probe"
      sectionKey="url/starting-point"
      metrics={[
        {
          label: 'Targets configured',
          value: waf.targetsInFlightRun || ws.wafProbeTargetCount,
        },
        {
          label: 'Targets scanned',
          value: waf.targetsScanned || null,
        },
        {
          label: 'Recommended req/s',
          value: waf.rate || null,
          title: waf.rateNote || undefined,
        },
        {
          label: 'Blockers',
          value: waf.state === 'ok' ? waf.blockers : null,
          tone: waf.blockers > 0 ? 'critical' : undefined,
          sub: waf.blockers > 0 ? 'blocking seen' : undefined,
        },
      ]}
      onStart={ws.startWAFProbeScan}
      onResults={ws.handleOpenWAFProbeResultsModal}
      onHistory={ws.handleOpenWAFProbeResultsModal}
      onConfigure={() => ws.setShowWAFProbeConfigModal(true)}
      resultsDisabledOverride={!hasWafResults}
    >
      {(postureLead || wafDetails.length > 0 || ws.wafProbeRunError || ws.wafProbeRunNote) && (
        <div className="af-waf-posture">
          {postureLead && (
            <div className={`af-waf-posture-lead${postureDanger ? ' is-danger' : ''}`}>
              {postureLead}
            </div>
          )}
          {wafDetails.map((line, i) => (
            <div key={i}>{line}</div>
          ))}
          {ws.wafProbeRunError && (
            <Callout tone="danger" compact>
              {ws.wafProbeRunError}
            </Callout>
          )}
          {ws.wafProbeRunNote && <Callout tone="info" compact>{ws.wafProbeRunNote}</Callout>}
        </div>
      )}
    </UrlScanCard>
  );
}

function UrlFfufCard({ ws }) {
  const scan = useScanState('ffuf');
  const steps = ws.ffufFlowSteps || { enabled: 0, total: 0 };
  const ffufDisplay = ws.ffufNotableCount === null ? (ws.ffufFindingCount ?? 0) : ws.ffufNotableCount;
  const storedSub =
    ws.ffufNotableCount !== null && ws.ffufNotableCount !== ws.ffufFindingCount
      ? `${formatCount(ws.ffufFindingCount ?? 0)} stored`
      : undefined;

  return (
    <UrlScanCard
      cardKey="url/hidden-vectors-brute-force/ffuf"
      toolKey="ffuf"
      sectionKey="url/hidden-vectors-brute-force"
      span="full"
      metrics={[
        {
          label: 'Scans enabled',
          value: steps.total > 0 ? steps.enabled : null,
          of: steps.total > 0 ? steps.total : null,
        },
        {
          label: 'Findings',
          value: ffufDisplay,
          sub: storedSub,
        },
      ]}
      onStart={ws.startFFUFFlow}
      onResults={ws.handleOpenFFUFURLResultsModal}
      onConfigure={ws.handleOpenFFUFConfigModal}
      resultsDisabledOverride={!ws.activeTarget || (!scan.hasEverRun && !ws.ffufRun)}
      more={[
        {
          group: 'manage',
          label: 'Tool settings',
          onClick: ws.handleOpenFFUFSettingsModal,
        },
      ]}
    />
  );
}

/**
 * Shared registry of all movable built-in kind:"scan" cards keyed by cardKey.
 * Moving a card to another step of the same workflow keeps its original cardKey so progress is preserved.
 */
export const SCAN_CARD_REGISTRY = {
  // ---- Company (12 scan cards) ----
  'company/network-ranges/amass-intel': ({ ws }) => (
    <CompanyScanToolCard
      cardKey="company/network-ranges/amass-intel"
      toolKey="amass-intel"
      metrics={[{ label: 'Network ranges', value: ws.mostRecentAmassIntelScan ? (ws.amassIntelNetworkRanges?.length ?? 0) : 0 }]}
      onStart={ws.startAmassIntelScan}
      onResults={ws.handleOpenAmassIntelResultsModal}
      onHistory={ws.handleOpenAmassIntelHistoryModal}
      onConfigure={() => ws.setCompanyConfigTool({ key: 'amass_intel', name: TOOL_NAMES['amass-intel'].name })}
    />
  ),
  'company/network-ranges/metabigor-company': ({ ws }) => (
    <CompanyScanToolCard
      cardKey="company/network-ranges/metabigor-company"
      toolKey="metabigor-company"
      metrics={[{ label: 'Network ranges', value: ws.mostRecentMetabigorCompanyScan ? (ws.metabigorNetworkRanges?.length ?? 0) : 0 }]}
      onStart={ws.startMetabigorCompanyScan}
      onResults={ws.handleOpenMetabigorCompanyResultsModal}
      onHistory={ws.handleOpenMetabigorCompanyHistoryModal}
      onConfigure={() => ws.setCompanyConfigTool({ key: 'metabigor_company', name: TOOL_NAMES['metabigor-company'].name })}
    />
  ),
  'company/root-domains-no-key/ctl-company': ({ ws }) => (
    <CompanyScanToolCard
      cardKey="company/root-domains-no-key/ctl-company"
      toolKey="ctl-company"
      metrics={[{ label: 'Domains', value: domainsFromScan(ws.mostRecentCTLCompanyScan) ?? 0 }]}
      onStart={ws.startCTLCompanyScan}
      onResults={ws.handleOpenCTLCompanyResultsModal}
      onHistory={ws.handleOpenCTLCompanyHistoryModal}
    />
  ),
  'company/root-domains-api-key/securitytrails-company': ({ ws }) => (
    <CompanyApiKeyScanCard
      ws={ws}
      cardKey="company/root-domains-api-key/securitytrails-company"
      toolKey="securitytrails-company"
      hasKey={Boolean(ws.hasSecurityTrailsApiKey)}
      req={{ apiKey: 'securitytrails' }}
      scanObj={ws.mostRecentSecurityTrailsCompanyScan}
      onStart={ws.startSecurityTrailsCompanyScan}
      onResults={ws.handleOpenSecurityTrailsCompanyResultsModal}
      onHistory={ws.handleOpenSecurityTrailsCompanyHistoryModal}
    />
  ),
  'company/root-domains-api-key/github-recon': ({ ws }) => (
    <CompanyApiKeyScanCard
      ws={ws}
      cardKey="company/root-domains-api-key/github-recon"
      toolKey="github-recon"
      hasKey={Boolean(ws.hasGitHubApiKey)}
      req={{ apiKey: 'github' }}
      scanObj={ws.mostRecentGitHubReconScan}
      onStart={ws.startGitHubReconScan}
      onResults={ws.handleOpenGitHubReconResultsModal}
      onHistory={ws.handleOpenGitHubReconHistoryModal}
    />
  ),
  'company/root-domains-api-key/shodan-company': ({ ws }) => (
    <CompanyApiKeyScanCard
      ws={ws}
      cardKey="company/root-domains-api-key/shodan-company"
      toolKey="shodan-company"
      hasKey={Boolean(ws.hasShodanApiKey)}
      req={{ paidPlan: 'shodan' }}
      scanObj={ws.mostRecentShodanCompanyScan}
      onStart={ws.startShodanCompanyScan}
      onResults={ws.handleOpenShodanCompanyResultsModal}
      onHistory={ws.handleOpenShodanCompanyHistoryModal}
    />
  ),
  'company/root-domains-api-key/censys-company': ({ ws }) => (
    <CompanyApiKeyScanCard
      ws={ws}
      cardKey="company/root-domains-api-key/censys-company"
      toolKey="censys-company"
      hasKey={Boolean(ws.hasCensysApiKey)}
      req={{ paidPlan: 'censys' }}
      scanObj={ws.mostRecentCensysCompanyScan}
      onStart={ws.startCensysCompanyScan}
      onResults={ws.handleOpenCensysCompanyResultsModal}
      onHistory={ws.handleOpenCensysCompanyHistoryModal}
    />
  ),
  'company/cloud-assets-dns/amass-enum-company': ({ ws }) => (
    <CompanyScanToolCard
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
  'company/cloud-assets-dns/dnsx-company': ({ ws }) => (
    <CompanyScanToolCard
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
  'company/cloud-assets-brute-force/cloud-enum': ({ ws }) => (
    <CompanyScanToolCard
      cardKey="company/cloud-assets-brute-force/cloud-enum"
      toolKey="cloud-enum"
      metrics={[{ label: 'Cloud assets', value: lastRunCount(ws.mostRecentCloudEnumScan, ws.cloudEnumScans, cloudEnumAssetCount) ?? 0 }]}
      onStart={ws.startCloudEnumScan}
      onResults={ws.handleOpenCloudEnumResultsModal}
      onHistory={ws.handleOpenCloudEnumHistoryModal}
      onConfigure={ws.handleOpenCloudEnumConfigModal}
    />
  ),
  'company/cloud-assets-brute-force/katana-company': ({ ws }) => (
    <CompanyScanToolCard
      cardKey="company/cloud-assets-brute-force/katana-company"
      toolKey="katana-company"
      metrics={[{ label: 'Cloud assets', value: ws.katanaCompanyCloudAssets?.length ?? 0 }]}
      onStart={ws.startKatanaCompanyScan}
      onResults={ws.handleOpenKatanaCompanyResultsModal}
      onHistory={ws.handleOpenKatanaCompanyHistoryModal}
      onConfigure={ws.handleOpenKatanaCompanyConfigModal}
    />
  ),
  'company/nuclei/nuclei': CompanyNucleiCard,

  // ---- Wildcard (12 scan cards) ----
  'wildcard/active-enumeration/amass': ({ ws }) => {
    const lastScan = ws.scanHistory?.[ws.scanHistory.length - 1] || null;
    const totalRes = Number(ws.getResultLength?.(lastScan)) || 0;
    return (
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
        onConfigure={() => ws.setWildcardConfigTool({ key: 'amass', name: TOOL_NAMES.amass.name })}
        more={[{ group: 'views', label: 'Infrastructure map', onClick: ws.handleOpenInfraModal }]}
      />
    );
  },
  'wildcard/subdomain-scraping/sublist3r': ({ ws }) => (
    <WildcardScanCard
      cardKey="wildcard/subdomain-scraping/sublist3r"
      toolKey="sublist3r"
      sectionKey="wildcard/subdomain-scraping"
      metrics={[{ label: 'Subdomains', value: countLines(ws.mostRecentSublist3rScan?.result) ?? 0 }]}
      onStart={ws.startSublist3rScan}
      onResults={ws.handleOpenSublist3rResultsModal}
      onHistory={ws.openRunHistory ? () => ws.openRunHistory('sublist3r') : null}
    />
  ),
  'wildcard/subdomain-scraping/assetfinder': ({ ws }) => (
    <WildcardScanCard
      cardKey="wildcard/subdomain-scraping/assetfinder"
      toolKey="assetfinder"
      sectionKey="wildcard/subdomain-scraping"
      metrics={[{ label: 'Subdomains', value: countLines(ws.mostRecentAssetfinderScan?.result) ?? 0 }]}
      onStart={ws.startAssetfinderScan}
      onResults={ws.handleOpenAssetfinderResultsModal}
      onHistory={ws.openRunHistory ? () => ws.openRunHistory('assetfinder') : null}
    />
  ),
  'wildcard/subdomain-scraping/gau': ({ ws }) => (
    <WildcardScanCard
      cardKey="wildcard/subdomain-scraping/gau"
      toolKey="gau"
      sectionKey="wildcard/subdomain-scraping"
      metrics={[{ label: 'Subdomains', value: gauSubdomainCount(ws.mostRecentGauScan) ?? 0 }]}
      onStart={ws.startGauScan}
      onResults={ws.handleOpenGauResultsModal}
      onHistory={ws.openRunHistory ? () => ws.openRunHistory('gau') : null}
      onConfigure={() => ws.setWildcardConfigTool({ key: TOOL_NAMES.gau?.configKey || 'gau', name: TOOL_NAMES.gau?.name || 'GAU' })}
    />
  ),
  'wildcard/subdomain-scraping/ctl': ({ ws }) => (
    <WildcardScanCard
      cardKey="wildcard/subdomain-scraping/ctl"
      toolKey="ctl"
      sectionKey="wildcard/subdomain-scraping"
      metrics={[{ label: 'Subdomains', value: countLines(ws.mostRecentCTLScan?.result) ?? 0 }]}
      onStart={ws.startCTLScan}
      onResults={ws.handleOpenCTLResultsModal}
      onHistory={ws.openRunHistory ? () => ws.openRunHistory('ctl') : null}
      onConfigure={() => ws.setWildcardConfigTool({ key: TOOL_NAMES.ctl?.configKey || 'ctl', name: TOOL_NAMES.ctl?.name || 'CTL' })}
    />
  ),
  'wildcard/subdomain-scraping/subfinder': ({ ws }) => (
    <WildcardScanCard
      cardKey="wildcard/subdomain-scraping/subfinder"
      toolKey="subfinder"
      sectionKey="wildcard/subdomain-scraping"
      metrics={[{ label: 'Subdomains', value: countLines(ws.mostRecentSubfinderScan?.result) ?? 0 }]}
      onStart={ws.startSubfinderScan}
      onResults={ws.handleOpenSubfinderResultsModal}
      onHistory={ws.openRunHistory ? () => ws.openRunHistory('subfinder') : null}
      onConfigure={() => ws.setWildcardConfigTool({ key: TOOL_NAMES.subfinder?.configKey || 'subfinder', name: TOOL_NAMES.subfinder?.name || 'Subfinder' })}
    />
  ),
  'wildcard/brute-force/shuffledns': ({ ws }) => (
    <WildcardScanCard
      cardKey="wildcard/brute-force/shuffledns"
      toolKey="shuffledns"
      sectionKey="wildcard/brute-force"
      metrics={[{ label: 'Subdomains', value: countLines(ws.mostRecentShuffleDNSScan?.result) ?? 0 }]}
      onStart={ws.startShuffleDNSScan}
      onResults={ws.handleOpenShuffleDNSResultsModal}
      onHistory={ws.openRunHistory ? () => ws.openRunHistory('shuffledns') : null}
      onConfigure={() => ws.setWildcardConfigTool({ key: 'shuffledns', name: TOOL_NAMES.shuffledns.name })}
    />
  ),
  'wildcard/brute-force/cewl': ({ ws }) => <CeWLCard ws={ws} />,
  'wildcard/javascript-discovery/gospider': ({ ws }) => (
    <WildcardScanCard
      cardKey="wildcard/javascript-discovery/gospider"
      toolKey="gospider"
      sectionKey="wildcard/javascript-discovery"
      metrics={[{ label: 'Subdomains', value: countLines(ws.mostRecentGoSpiderScan?.result) ?? 0 }]}
      onStart={ws.startGoSpiderScan}
      onResults={ws.handleOpenGoSpiderResultsModal}
      onHistory={ws.openRunHistory ? () => ws.openRunHistory('gospider') : null}
      onConfigure={() => ws.setWildcardConfigTool({ key: 'gospider', name: TOOL_NAMES.gospider.name })}
    />
  ),
  'wildcard/javascript-discovery/subdomainizer': ({ ws }) => (
    <WildcardScanCard
      cardKey="wildcard/javascript-discovery/subdomainizer"
      toolKey="subdomainizer"
      sectionKey="wildcard/javascript-discovery"
      metrics={[{ label: 'Subdomains', value: countLines(ws.mostRecentSubdomainizerScan?.result) ?? 0 }]}
      onStart={ws.startSubdomainizerScan}
      onResults={ws.handleOpenSubdomainizerResultsModal}
      onHistory={ws.openRunHistory ? () => ws.openRunHistory('subdomainizer') : null}
      onConfigure={() => ws.setWildcardConfigTool({ key: 'subdomainizer', name: TOOL_NAMES.subdomainizer.name })}
    />
  ),
  'wildcard/decision-point/metadata': WildcardMetadataCard,
  'wildcard/nuclei/nuclei': WildcardNucleiCard,

  // ---- URL Recon (9 scan cards) ----
  'url/starting-point/waf-probe': UrlWafProbeCard,
  'url/archive-js-mining/waybackurls': ({ ws }) => {
    const ahc = ws.archiveHostCounts || {};
    const counts = ws.toolEndpointCounts || {};
    return (
      <UrlScanCard
        cardKey="url/archive-js-mining/waybackurls"
        toolKey="waybackurls"
        sectionKey="url/archive-js-mining"
        metrics={[
          { label: 'Scan targets', value: ahc.waybackurls ? ahc.waybackurls.selected : null, of: ahc.waybackurls ? ahc.waybackurls.total : null },
          { label: 'Endpoints', value: counts.waybackurls?.total ?? 0 },
        ]}
        onStart={ws.startWaybackURLsScan}
        onResults={ws.handleOpenWaybackURLsResultsModal}
        onHistory={ws.openRunHistory ? () => ws.openRunHistory('waybackurls') : null}
        onConfigure={() => ws.setCrawlerConfigTool('waybackurls')}
      />
    );
  },
  'url/archive-js-mining/linkfinder-url': ({ ws }) => {
    const counts = ws.toolEndpointCounts || {};
    return (
      <UrlScanCard
        cardKey="url/archive-js-mining/linkfinder-url"
        toolKey="linkfinder-url"
        sectionKey="url/archive-js-mining"
        metrics={[
          { label: 'JS files', value: ws.linkFinderJS ? ws.linkFinderJS.scanned : null, of: ws.linkFinderJS ? ws.linkFinderJS.available : null },
          { label: 'Endpoints', value: counts.linkfinder?.total ?? 0 },
        ]}
        onStart={ws.startLinkFinderURLScan}
        onResults={ws.handleOpenLinkFinderURLResultsModal}
        onHistory={ws.openRunHistory ? () => ws.openRunHistory('linkfinder-url') : null}
        onConfigure={() => ws.setCrawlerConfigTool('linkfinder')}
      />
    );
  },
  'url/archive-js-mining/gau-url': ({ ws }) => {
    const ahc = ws.archiveHostCounts || {};
    const counts = ws.toolEndpointCounts || {};
    return (
      <UrlScanCard
        cardKey="url/archive-js-mining/gau-url"
        toolKey="gau-url"
        sectionKey="url/archive-js-mining"
        metrics={[
          { label: 'Scan targets', value: ahc.gau ? ahc.gau.selected : null, of: ahc.gau ? ahc.gau.total : null },
          { label: 'Endpoints', value: counts.gau?.total ?? 0 },
        ]}
        onStart={ws.startGAUURLScan}
        onResults={ws.handleOpenGAUURLResultsModal}
        onHistory={ws.openRunHistory ? () => ws.openRunHistory('gau-url') : null}
        onConfigure={() => ws.setCrawlerConfigTool('gau')}
      />
    );
  },
  'url/live-crawling/katana-url': ({ ws }) => {
    const ahc = ws.archiveHostCounts || {};
    const counts = ws.toolEndpointCounts || {};
    return (
      <UrlScanCard
        cardKey="url/live-crawling/katana-url"
        toolKey="katana-url"
        sectionKey="url/live-crawling"
        metrics={[
          { label: 'Scan targets', value: ahc.katana ? ahc.katana.selected : null, of: ahc.katana ? ahc.katana.total : null },
          { label: 'Endpoints', value: counts.katana?.total ?? 0 },
        ]}
        onStart={ws.startKatanaURLScan}
        onResults={ws.handleOpenKatanaURLResultsModal}
        onHistory={ws.openRunHistory ? () => ws.openRunHistory('katana-url') : null}
        onConfigure={() => ws.setCrawlerConfigTool('katana')}
      />
    );
  },
  'url/live-crawling/gospider-url': ({ ws }) => {
    const ahc = ws.archiveHostCounts || {};
    const counts = ws.toolEndpointCounts || {};
    return (
      <UrlScanCard
        cardKey="url/live-crawling/gospider-url"
        toolKey="gospider-url"
        sectionKey="url/live-crawling"
        metrics={[
          { label: 'Scan targets', value: ahc.gospider ? ahc.gospider.selected : null, of: ahc.gospider ? ahc.gospider.total : null },
          { label: 'Endpoints', value: counts.gospider?.total ?? 0 },
        ]}
        onStart={ws.startGoSpiderURLScan}
        onResults={ws.handleOpenGoSpiderURLResultsModal}
        onHistory={ws.openRunHistory ? () => ws.openRunHistory('gospider-url') : null}
        onConfigure={() => ws.setCrawlerConfigTool('gospider')}
      />
    );
  },
  'url/hidden-vectors-chunking/arjun': ({ ws }) => {
    const ptc = ws.paramTargetCounts || {};
    return (
      <UrlScanCard
        cardKey="url/hidden-vectors-chunking/arjun"
        toolKey="arjun"
        sectionKey="url/hidden-vectors-chunking"
        metrics={[
          { label: 'Targets enabled', value: ptc.arjun ? ptc.arjun.enabled : null, of: ptc.arjun ? ptc.arjun.total : null },
          { label: 'Parameters found', value: ws.mostRecentArjunScan?.parameters_found ?? 0 },
        ]}
        onStart={ws.startArjunScan}
        onResults={ws.handleOpenArjunResultsModal}
        onHistory={ws.openRunHistory ? () => ws.openRunHistory('arjun') : null}
        onConfigure={ws.handleOpenArjunConfigModal}
      />
    );
  },
  'url/hidden-vectors-chunking/x8': ({ ws }) => {
    const ptc = ws.paramTargetCounts || {};
    return (
      <UrlScanCard
        cardKey="url/hidden-vectors-chunking/x8"
        toolKey="x8"
        sectionKey="url/hidden-vectors-chunking"
        metrics={[
          { label: 'Targets enabled', value: ptc.x8 ? ptc.x8.enabled : null, of: ptc.x8 ? ptc.x8.total : null },
          { label: 'Parameters found', value: ws.mostRecentX8Scan?.parameters_found ?? 0 },
        ]}
        onStart={ws.startX8Scan}
        onResults={ws.handleOpenX8ResultsModal}
        onHistory={ws.openRunHistory ? () => ws.openRunHistory('x8') : null}
        onConfigure={ws.handleOpenX8ConfigModal}
      />
    );
  },
  'url/hidden-vectors-brute-force/ffuf': UrlFfufCard,
};

// Register all URL Attack VectorScanCard entries into SCAN_CARD_REGISTRY dynamically.
for (const section of ATTACK_TOOL_SECTIONS) {
  const secKey = `url/${section.key}`;
  for (const tool of section.tools || []) {
    const cardKey = `${secKey}/${tool.key}`;
    SCAN_CARD_REGISTRY[cardKey] = function RegisteredVectorCard({ ws }) {
      const { activeTarget, handleAttackToolAction, vectorToolStatus = {} } = ws;
      return (
        <VectorScanCard
          tool={tool}
          sectionKey={secKey}
          status={vectorToolStatus[tool.key]}
          disabled={!activeTarget}
          onConfig={(t) => handleAttackToolAction('Config', t)}
          onScan={(t) => handleAttackToolAction('Scan', t)}
          onResults={(t) => handleAttackToolAction('Results', t)}
          onHistory={
            ws.openRunHistory
              ? (t) => ws.openRunHistory(t.key, { category: section.key, sectionTitle: section.title })
              : null
          }
        />
      );
    };
  }
}

/**
 * Renders one registered built-in kind:"scan" card by its original cardKey.
 */
export function BuiltinScanCardByKey({ cardKey, ws }) {
  const Comp = SCAN_CARD_REGISTRY[cardKey];
  if (!Comp) return null;
  return <Comp ws={ws} />;
}

/**
 * Renders a section's cards from the shared registry, automatically omitting scan cards
 * that were moved out to another step on the board and appending any scan cards moved in.
 */
export function SectionRegistryCardGrid({ sectionKey, cards = [], ws }) {
  const { isTurnedOff } = useToolPreferences();
  const { movedOut, movedIn } = useSectionMovedTools();

  const movedInSet = new Set(Array.isArray(movedIn) ? movedIn : []);
  const finalCards = [];
  const renderedKeys = new Set();

  for (const entry of cards) {
    if (!entry) continue;
    const ck = typeof entry === 'string' ? entry : entry.cardKey;
    if (ck && movedOut?.has(ck) && !movedInSet.has(ck)) {
      continue;
    }
    if (typeof entry === 'string') {
      const meta = MOVABLE_BY_ID.get(entry);
      const toolKey = meta?.tool || entry.split('/').pop();
      renderedKeys.add(entry);
      finalCards.push({
        cardKey: entry,
        toolKey,
        turnedOff: isTurnedOff(toolKey),
        element: <BuiltinScanCardByKey cardKey={entry} ws={ws} />,
      });
    } else {
      if (ck) renderedKeys.add(ck);
      finalCards.push(entry);
    }
  }

  for (const mk of movedIn || []) {
    if (!mk || renderedKeys.has(mk) || !SCAN_CARD_REGISTRY[mk]) continue;
    const meta = MOVABLE_BY_ID.get(mk);
    const toolKey = meta?.tool || mk.split('/').pop();
    renderedKeys.add(mk);
    finalCards.push({
      cardKey: mk,
      toolKey,
      turnedOff: isTurnedOff(toolKey),
      element: <BuiltinScanCardByKey cardKey={mk} ws={ws} />,
    });
  }

  return <CardGrid sectionKey={sectionKey} cards={finalCards} />;
}
