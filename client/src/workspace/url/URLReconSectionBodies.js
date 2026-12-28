import React from 'react';
import { CardGrid, Callout, ToolCard } from '../../components/ui';
import { useScanActions, useScanState } from '../../scan/useScanState';
import { useToolPreferences } from '../../scan/useToolPreferences';
import { useNow } from '../../scan/useNow';
import { countOf, formatCount, formatElapsedClock, parseServerTime } from '../../utils/formatters';
import { VECTOR_INSERTION_POINTS, insertionPointLabel } from '../shared/threatHelpers';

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

/** Hosts that were found and that no tool requests until the user decides. Shown on both cards that find them. */
function WaitingHosts({ ws }) {
  return (
    <Callout tone="info" compact action={{ label: 'Review hosts', onClick: ws.handleReviewHosts }}>
      {countOf(ws.waitingHostCount, 'hosts')} found that no tool requests yet
    </Callout>
  );
}

export function URLStartingPointBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const wafScan = useScanState('waf-probe');
  const liveSession = ws.manualCrawlLiveSession || null;
  const isRecording = Boolean(ws.manualCrawlConnected);
  const startedAtMs = parseServerTime(liveSession?.started_at);
  const nowMs = useNow('second', isRecording && Boolean(startedAtMs));
  const recClock = isRecording && startedAtMs ? formatElapsedClock(Math.max(0, nowMs - startedAtMs)) : undefined;
  const reqCaptured = liveSession?.request_count ?? 0;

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
    <CardGrid
      sectionKey="url/starting-point"
      cards={[
        {
          cardKey: 'url/starting-point/manual-crawl',
          toolKey: 'manual-crawl',
          turnedOff: isTurnedOff('manual-crawl'),
          element: (
            <ToolCard
              cardKey="url/starting-point/manual-crawl"
              toolKey="manual-crawl"
              kind="manual"
              setup={{ unmet: isRecording ? [] : [{ extension: true }] }}
              pill={isRecording ? { status: 'running', suffix: recClock } : false}
              runStrip={
                isRecording
                  ? {
                      scan: { status: 'not_run' },
                      idleText: `Recording \u00b7 ${formatCount(reqCaptured)} ${reqCaptured === 1 ? 'request' : 'requests'} captured`,
                      hideCancel: true,
                    }
                  : false
              }
              metrics={[
                { label: 'Direct endpoints', value: ws.manualCrawlDirectCount || 0 },
                { label: 'Adjacent endpoints', value: ws.manualCrawlAdjacentCount || 0 },
                { label: 'Adjacent hosts', value: ws.manualCrawlAdjacentHostCount || 0 },
                { label: 'Auth hosts', value: ws.manualCrawlAuthHostCount || 0 },
              ]}
              actions={{
                primary: {
                  label: 'Open target',
                  onClick: ws.handleOpenTargetUrl,
                  disabled: !ws.activeTarget?.scope_target,
                },
                views: [
                  { label: 'Results', onClick: ws.handleOpenManualCrawlResultsModal },
                  { label: 'Set up extension', onClick: ws.handleOpenExtensionInstallModal },
                ],
              }}
            >
              {ws.waitingHostCount > 0 && <WaitingHosts ws={ws} />}
            </ToolCard>
          ),
        },
        {
          cardKey: 'url/starting-point/waf-probe',
          toolKey: 'waf-probe',
          turnedOff: isTurnedOff('waf-probe'),
          element: (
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
          ),
        },
      ]}
    />
  );
}

function flowMetricCell(label, metric, { sub = undefined, title = undefined } = {}) {
  const available = Boolean(metric && metric.available !== false && metric.value !== null && metric.value !== undefined);
  return {
    label,
    value: available ? metric.value : null,
    sub: available ? sub : undefined,
    emptyReason: !available ? (metric?.error || 'Not recorded') : undefined,
    title,
  };
}

export function URLRequestFlowsBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const scan = useScanState('flow-detection');
  const { start } = useScanActions('flow-detection', { sectionKey: 'url/request-flows', isTurnedOff });

  const fm = ws.flowCardMetrics || {};
  const epParts = fm.endpoints?.parts;
  const flParts = fm.flows?.parts;
  const bfParts = fm.built_flows?.parts;
  const verParts = fm.versions?.parts;

  const epSub = epParts ? `of ${formatCount(epParts.total || 0)} discovered` : undefined;
  const flSub =
    flParts && (flParts.active || flParts.both)
      ? [
          flParts.active ? `${formatCount(flParts.active)} active` : '',
          flParts.both ? `${formatCount(flParts.both)} both` : '',
        ]
          .filter(Boolean)
          .join(', ')
      : undefined;
  const bfSub = bfParts ? countOf(bfParts.steps || 0, 'steps') : undefined;
  const verSub = verParts ? `of ${formatCount(verParts.total || 0)} saved` : undefined;

  return (
    <CardGrid
      sectionKey="url/request-flows"
      cards={[
        {
          cardKey: 'url/request-flows/flow-detection',
          toolKey: 'flow-detection',
          turnedOff: isTurnedOff('flow-detection'),
          element: (
            <ToolCard
              cardKey="url/request-flows/flow-detection"
              toolKey="flow-detection"
              kind="workspace"
              span="full"
              scan={scan}
              metrics={[
                flowMetricCell('Endpoints', fm.endpoints, {
                  sub: epSub,
                  title: 'What Detect flows sends to. Scope and exclusions filter this list.',
                }),
                flowMetricCell('Flows', fm.flows, {
                  sub: flSub,
                  title: 'Reconstructed from recorded captures.',
                }),
                flowMetricCell('Built flows', fm.built_flows, {
                  sub: bfSub,
                  title: 'Assembled in the Flow builder.',
                }),
                flowMetricCell('Edits', fm.versions, {
                  sub: verSub,
                  title: 'Saved edits of recorded requests.',
                }),
              ]}
              actions={{
                primary: {
                  label: 'Detect flows',
                  onClick: () => start(ws.handleRunDetectFlows),
                  disabled: !ws.activeTarget,
                },
                views: [
                  {
                    label: 'Request flows',
                    onClick: ws.handleOpenRequestFlowsModal,
                    disabled: !ws.activeTarget,
                  },
                  {
                    label: 'Replay requests',
                    onClick: ws.handleOpenReplayRequestsModal,
                    disabled: !ws.activeTarget,
                  },
                ],
                configure: {
                  onClick: ws.handleOpenFlowConfigureModal,
                  disabled: !ws.activeTarget,
                },
                more: [
                  {
                    group: 'views',
                    label: 'Flow builder',
                    onClick: ws.handleOpenRequestFlowBuilderModal,
                    disabled: !ws.activeTarget,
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

export function URLAuthenticationBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const af = ws.authFlowCounts || {};
  const st = ws.sessionTokenCounts || {};
  const ttl = ws.sessionTtl || {};
  const expired = st.expired ?? 0;
  const active = st.active ?? 0;

  return (
    <CardGrid
      sectionKey="url/authentication"
      cards={[
        {
          cardKey: 'url/authentication/authentication',
          toolKey: 'authentication',
          turnedOff: isTurnedOff('authentication'),
          element: (
            <ToolCard
              cardKey="url/authentication/authentication"
              toolKey="authentication"
              kind="manual"
              span="full"
              metrics={[
                { label: 'Auth flows', value: af.total ?? 0 },
                { label: 'Recorded', value: af.recorded ?? 0 },
                { label: 'Session tokens', value: st.total ?? 0 },
                {
                  label: 'Active',
                  value: active,
                  tone: expired > 0 ? 'warning' : undefined,
                  sub:
                    expired > 0
                      ? expired >= active && active > 0
                        ? 'all expired'
                        : `${formatCount(expired)} expired`
                      : undefined,
                },
                {
                  label: 'Session TTL',
                  value: ttl.known ? ttl.value : null,
                  sub: ttl.detail || undefined,
                  title: ttl.explain || undefined,
                  emptyReason: ttl.known ? undefined : (ttl.value || 'Not recorded'),
                },
              ]}
              actions={{
                // With no tokens there is nothing to refresh, so the button goes where they are added.
                primary: {
                  label: st.total > 0 ? 'Refresh sessions' : 'Capture session',
                  onClick: st.total > 0 ? ws.handleOpenRefreshSessionModal : ws.handleOpenManageSessionsModal,
                  disabled: !ws.activeTarget,
                },
                views: [
                  {
                    label: 'Manage sessions',
                    onClick: ws.handleOpenManageSessionsModal,
                    disabled: !ws.activeTarget,
                  },
                  {
                    label: 'Record auth flows',
                    onClick: ws.handleOpenRecordAuthFlowsModal,
                    disabled: !ws.activeTarget,
                  },
                ],
                more: [
                  {
                    group: 'views',
                    label: 'Manual auth flows',
                    onClick: ws.handleOpenManualAuthFlowModal,
                    disabled: !ws.activeTarget,
                  },
                  {
                    group: 'views',
                    label: 'Session lifetime',
                    onClick: ws.handleOpenSessionInvestigateModal,
                    disabled: !ws.activeTarget,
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

export function URLAuthorizationBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const c = ws.authzCounts || {};
  const disabled = !ws.activeTarget;

  const steps = [
    {
      key: 'client-identity-patterns',
      name: 'Client identity patterns',
      meta: countOf(c.patterns ?? 0, 'patterns'),
      action: { label: 'Open', onClick: ws.handleOpenClientIdentityModal, disabled },
    },
    {
      key: 'policy-access',
      name: 'Policy-based access controls',
      meta: 'Attribute and policy rules.',
      action: { label: 'Open', onClick: ws.handleOpenPolicyAccessModal, disabled },
    },
    {
      key: 'role-access',
      name: 'Role-based access controls',
      meta: 'Role permission matrix.',
      action: { label: 'Open', onClick: ws.handleOpenRoleAccessModal, disabled },
    },
    {
      key: 'discretionary-access',
      name: 'Discretionary access controls',
      meta: 'Object ownership and sharing rules.',
      action: { label: 'Open', onClick: ws.handleOpenDiscretionaryAccessModal, disabled },
    },
  ];

  return (
    <CardGrid
      sectionKey="url/authorization"
      cards={[
        {
          cardKey: 'url/authorization/authorization',
          toolKey: 'authorization',
          turnedOff: isTurnedOff('authorization'),
          element: (
            <ToolCard
              cardKey="url/authorization/authorization"
              toolKey="authorization"
              kind="list"
              span="full"
              metrics={[
                { label: 'Attacker-controlled IDs', value: c.parameter ?? 0 },
                { label: 'Identity patterns', value: c.patterns ?? 0 },
                { label: 'Access rules modelled', value: c.rules ?? 0 },
                {
                  label: 'Forbidden actions',
                  value: c.forbidden ?? 0,
                  tone: (c.forbidden ?? 0) > 0 ? 'critical' : undefined,
                  sub: (c.forbidden ?? 0) > 0 ? 'Forbidden' : undefined,
                },
              ]}
              steps={steps}
              stepsVariant="branching"
            />
          ),
        },
      ]}
    />
  );
}

export function URLArchiveJsMiningBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const ahc = ws.archiveHostCounts || {};
  const counts = ws.toolEndpointCounts || {};

  const items = [
    {
      cardKey: 'url/archive-js-mining/waybackurls',
      toolKey: 'waybackurls',
      metrics: [
        {
          label: 'Scan targets',
          value: ahc.waybackurls ? ahc.waybackurls.selected : null,
          of: ahc.waybackurls ? ahc.waybackurls.total : null,
        },
        { label: 'Endpoints', value: counts.waybackurls?.total ?? 0 },
      ],
      onStart: ws.startWaybackURLsScan,
      onResults: ws.handleOpenWaybackURLsResultsModal,
      onConfigure: () => ws.setCrawlerConfigTool('waybackurls'),
    },
    {
      cardKey: 'url/archive-js-mining/linkfinder-url',
      toolKey: 'linkfinder-url',
      metrics: [
        {
          label: 'JS files',
          value: ws.linkFinderJS ? ws.linkFinderJS.scanned : null,
          of: ws.linkFinderJS ? ws.linkFinderJS.available : null,
        },
        { label: 'Endpoints', value: counts.linkfinder?.total ?? 0 },
      ],
      onStart: ws.startLinkFinderURLScan,
      onResults: ws.handleOpenLinkFinderURLResultsModal,
      onConfigure: () => ws.setCrawlerConfigTool('linkfinder'),
    },
    {
      cardKey: 'url/archive-js-mining/gau-url',
      toolKey: 'gau-url',
      metrics: [
        {
          label: 'Scan targets',
          value: ahc.gau ? ahc.gau.selected : null,
          of: ahc.gau ? ahc.gau.total : null,
        },
        { label: 'Endpoints', value: counts.gau?.total ?? 0 },
      ],
      onStart: ws.startGAUURLScan,
      onResults: ws.handleOpenGAUURLResultsModal,
      onConfigure: () => ws.setCrawlerConfigTool('gau'),
    },
  ];

  return (
    <CardGrid
      sectionKey="url/archive-js-mining"
      cards={items.map((item) => ({
        cardKey: item.cardKey,
        toolKey: item.toolKey,
        turnedOff: isTurnedOff(item.toolKey),
        element: (
          <UrlScanCard
            cardKey={item.cardKey}
            toolKey={item.toolKey}
            sectionKey="url/archive-js-mining"
            metrics={item.metrics}
            onStart={item.onStart}
            onResults={item.onResults}
            onHistory={ws.openRunHistory ? () => ws.openRunHistory(item.toolKey) : null}
            onConfigure={item.onConfigure}
          />
        ),
      }))}
    />
  );
}

export function URLLiveCrawlingBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const ahc = ws.archiveHostCounts || {};
  const counts = ws.toolEndpointCounts || {};

  const items = [
    {
      cardKey: 'url/live-crawling/katana-url',
      toolKey: 'katana-url',
      metrics: [
        {
          label: 'Scan targets',
          value: ahc.katana ? ahc.katana.selected : null,
          of: ahc.katana ? ahc.katana.total : null,
        },
        { label: 'Endpoints', value: counts.katana?.total ?? 0 },
      ],
      onStart: ws.startKatanaURLScan,
      onResults: ws.handleOpenKatanaURLResultsModal,
      onConfigure: () => ws.setCrawlerConfigTool('katana'),
    },
    {
      cardKey: 'url/live-crawling/gospider-url',
      toolKey: 'gospider-url',
      metrics: [
        {
          label: 'Scan targets',
          value: ahc.gospider ? ahc.gospider.selected : null,
          of: ahc.gospider ? ahc.gospider.total : null,
        },
        { label: 'Endpoints', value: counts.gospider?.total ?? 0 },
      ],
      onStart: ws.startGoSpiderURLScan,
      onResults: ws.handleOpenGoSpiderURLResultsModal,
      onConfigure: () => ws.setCrawlerConfigTool('gospider'),
    },
  ];

  return (
    <CardGrid
      sectionKey="url/live-crawling"
      cards={items.map((item) => ({
        cardKey: item.cardKey,
        toolKey: item.toolKey,
        turnedOff: isTurnedOff(item.toolKey),
        element: (
          <UrlScanCard
            cardKey={item.cardKey}
            toolKey={item.toolKey}
            sectionKey="url/live-crawling"
            metrics={item.metrics}
            onStart={item.onStart}
            onResults={item.onResults}
            onHistory={ws.openRunHistory ? () => ws.openRunHistory(item.toolKey) : null}
            onConfigure={item.onConfigure}
          />
        ),
      }))}
    />
  );
}

export function URLEndpointsBody({ ws }) {
  const epScan = useScanState('endpoint-scan');
  const epActions = useScanActions('endpoint-scan', { sectionKey: 'url/endpoints' });

  const totalEndpoints = ws.consolidatedEndpointCount || 0;
  const validN = ws.verdictCount?.('valid') ?? 0;
  const unverifiedN = ws.verdictCount?.('unverified') ?? 0;
  const ruledOutN = ws.verdictCount?.('ruled_out') ?? 0;

  const steps = [
    {
      key: 'consolidate-endpoints',
      name: 'Consolidate',
      state: ws.isConsolidatingEndpoints ? 'current' : totalEndpoints > 0 ? 'done' : 'idle',
      meta: countOf(totalEndpoints, 'endpoints'),
      action: {
        label: 'Consolidate',
        busy: Boolean(ws.isConsolidatingEndpoints),
        disabled: !ws.activeTarget || epScan.isBusy,
        onClick: ws.handleConsolidateEndpoints,
      },
    },
    {
      key: 'endpoint-scan',
      name: 'Investigate',
      toolKey: 'endpoint-scan',
      scan: epScan,
      meta: epScan.hasEverRun ? `${formatCount(validN)} valid` : 'Not run yet',
      disabledReason:
        totalEndpoints === 0
          ? 'Run Consolidate first: there are no endpoints yet.'
          : undefined,
      action: {
        label: 'Probe',
        tier: 'primary',
        disabled: !ws.activeTarget || totalEndpoints === 0 || Boolean(ws.isConsolidatingEndpoints),
        onClick: () => epActions.start(ws.handleInvestigateEndpoints),
      },
      cancelActions: epActions,
    },
  ];

  return (
    <CardGrid
      sectionKey="url/endpoints"
      cards={[
        {
          cardKey: 'url/endpoints/pipeline',
          element: (
            <ToolCard
              cardKey="url/endpoints/pipeline"
              kind="pipeline"
              title="Consolidate endpoints"
              description="Merge discovered endpoints into one list, validate them against catch-all controls and gather detail."
              metrics={[
                { label: 'Endpoints', value: totalEndpoints },
                { label: 'Valid', value: validN, tone: 'success' },
                { label: 'Unverified', value: unverifiedN },
                { label: 'Ruled out', value: ruledOutN },
              ]}
              steps={steps}
              actions={{
                views: [
                  {
                    label: 'Results',
                    onClick: ws.handleOpenEndpointScanResultsModal,
                    disabled: !ws.activeTarget || (!epScan.hasEverRun && !ws.endpointScanRun),
                  },
                  {
                    label: 'Manage endpoints',
                    onClick: ws.handleOpenManageEndpointsModal,
                    disabled: !ws.activeTarget,
                  },
                ],
              }}
            >
              {(ws.endpointWorkflowError || ws.waitingHostCount > 0) && (
                <>
                  {ws.endpointWorkflowError && (
                    <Callout tone="warning" compact onDismiss={() => ws.setEndpointWorkflowError('')}>
                      {ws.endpointWorkflowError}
                    </Callout>
                  )}
                  {ws.waitingHostCount > 0 && <WaitingHosts ws={ws} />}
                </>
              )}
            </ToolCard>
          ),
        },
      ]}
    />
  );
}

export function URLHiddenVectorsChunkingBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const ptc = ws.paramTargetCounts || {};

  return (
    <CardGrid
      sectionKey="url/hidden-vectors-chunking"
      cards={[
        {
          cardKey: 'url/hidden-vectors-chunking/arjun',
          toolKey: 'arjun',
          turnedOff: isTurnedOff('arjun'),
          element: (
            <UrlScanCard
              cardKey="url/hidden-vectors-chunking/arjun"
              toolKey="arjun"
              sectionKey="url/hidden-vectors-chunking"
              metrics={[
                {
                  label: 'Targets enabled',
                  value: ptc.arjun ? ptc.arjun.enabled : null,
                  of: ptc.arjun ? ptc.arjun.total : null,
                },
                {
                  label: 'Parameters found',
                  value: ws.mostRecentArjunScan?.parameters_found ?? 0,
                },
              ]}
              onStart={ws.startArjunScan}
              onResults={ws.handleOpenArjunResultsModal}
              onHistory={ws.openRunHistory ? () => ws.openRunHistory('arjun') : null}
              onConfigure={ws.handleOpenArjunConfigModal}
            />
          ),
        },
        {
          cardKey: 'url/hidden-vectors-chunking/x8',
          toolKey: 'x8',
          turnedOff: isTurnedOff('x8'),
          element: (
            <UrlScanCard
              cardKey="url/hidden-vectors-chunking/x8"
              toolKey="x8"
              sectionKey="url/hidden-vectors-chunking"
              metrics={[
                {
                  label: 'Targets enabled',
                  value: ptc.x8 ? ptc.x8.enabled : null,
                  of: ptc.x8 ? ptc.x8.total : null,
                },
                {
                  label: 'Parameters found',
                  value: ws.mostRecentX8Scan?.parameters_found ?? 0,
                },
              ]}
              onStart={ws.startX8Scan}
              onResults={ws.handleOpenX8ResultsModal}
              onHistory={ws.openRunHistory ? () => ws.openRunHistory('x8') : null}
              onConfigure={ws.handleOpenX8ConfigModal}
            />
          ),
        },
      ]}
    />
  );
}

export function URLHiddenVectorsBruteForceBody({ ws }) {
  const { isTurnedOff } = useToolPreferences();
  const scan = useScanState('ffuf');
  const steps = ws.ffufFlowSteps || { enabled: 0, total: 0 };
  const ffufDisplay = ws.ffufNotableCount === null ? (ws.ffufFindingCount ?? 0) : ws.ffufNotableCount;
  const storedSub =
    ws.ffufNotableCount !== null && ws.ffufNotableCount !== ws.ffufFindingCount
      ? `${formatCount(ws.ffufFindingCount ?? 0)} stored`
      : undefined;

  return (
    <CardGrid
      sectionKey="url/hidden-vectors-brute-force"
      cards={[
        {
          cardKey: 'url/hidden-vectors-brute-force/ffuf',
          toolKey: 'ffuf',
          turnedOff: isTurnedOff('ffuf'),
          element: (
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
          ),
        },
      ]}
    />
  );
}

export function URLAttackVectorsBody({ ws }) {
  const refScan = useScanState('reflection-probe');
  const triageScan = useScanState('triage');
  const refActions = useScanActions('reflection-probe', { sectionKey: 'url/attack-vectors' });
  const triageActions = useScanActions('triage', { sectionKey: 'url/attack-vectors' });

  const points = Array.from(
    new Set([
      ...((ws.attackVectorCoverage && ws.attackVectorCoverage.points) || []),
      ...VECTOR_INSERTION_POINTS,
    ])
  ).slice(0, 6);

  const metrics = [
    { label: 'Attack vectors', value: ws.attackVectorCounts?.total ?? 0 },
    ...points.map((point) => {
      const n = (ws.attackVectorCoverage?.by_insertion_point || {})[point] ?? 0;
      const grades = (ws.attackVectorReflection?.grades_by_point || {})[point] || {};
      const reflecting =
        (grades.xss_candidate_high ?? 0) +
        (grades.xss_candidate_chain ?? 0) +
        (grades.xss_candidate_low ?? 0);
      return {
        label: insertionPointLabel(point),
        value: n,
        sub: reflecting > 0 ? `${formatCount(reflecting)} reflect` : undefined,
      };
    }),
  ];

  const steps = [
    {
      key: 'consolidate-attack-vectors',
      name: 'Consolidate',
      state: ws.isConsolidatingAttackVectors
        ? 'current'
        : (ws.attackVectorCounts?.total ?? 0) > 0
          ? 'done'
          : 'idle',
      meta: countOf(ws.attackVectorCounts?.total ?? 0, 'attack vectors'),
      action: {
        label: 'Consolidate',
        busy: Boolean(ws.isConsolidatingAttackVectors),
        disabled: !ws.activeTarget,
        onClick: ws.handleConsolidateAttackVectors,
      },
    },
    {
      key: 'reflection-probe',
      name: 'Investigate',
      toolKey: 'reflection-probe',
      scan: refScan,
      meta: refScan.hasEverRun ? 'Completed' : 'Not run yet',
      action: {
        label: 'Probe',
        tier: 'primary',
        disabled: !ws.activeTarget || Boolean(ws.isConsolidatingAttackVectors),
        onClick: () => refActions.start(ws.handleProbeReflection),
      },
      cancelActions: refActions,
    },
    {
      key: 'triage',
      name: 'Triage',
      toolKey: 'triage',
      scan: triageScan,
      meta: ws.triageLine?.text || 'Runs automatically after Investigate.',
      action: {
        label: 'Triage',
        disabled: !ws.activeTarget,
        onClick: () => triageActions.start(ws.handleStartTriageRun),
      },
      cancelActions: triageActions,
      view: {
        label: 'Triage coverage',
        disabled: !ws.activeTarget,
        onClick: () => ws.setShowTriageRunModal(true),
        props: { 'data-triage-open': '1' },
      },
    },
  ];

  return (
    <CardGrid
      sectionKey="url/attack-vectors"
      cards={[
        {
          cardKey: 'url/attack-vectors/pipeline',
          element: (
            <ToolCard
              cardKey="url/attack-vectors/pipeline"
              kind="pipeline"
              title="Consolidate attack vectors"
              description="Merge the inputs that were found into attack vectors, then check which ones are worth a scan."
              metrics={metrics}
              steps={steps}
              actions={{
                views: [
                  {
                    label: 'Attack vectors',
                    onClick: ws.handleOpenUniqueAttackVectorsModal,
                    disabled: !ws.activeTarget,
                  },
                  {
                    label: 'Pointers',
                    onClick: ws.handleOpenPointersModal,
                    disabled: !ws.activeTarget,
                  },
                ],
                configure: {
                  onClick: ws.handleOpenAttackVectorConfigureModal,
                  disabled: !ws.activeTarget,
                },
                more: [
                  {
                    group: 'manage',
                    label: 'Add manually',
                    onClick: ws.handleAddAttackVectorManually,
                    disabled: !ws.activeTarget,
                  },
                ],
              }}
            >
              {ws.attackVectorReflectionError && (
                <Callout tone="warning" compact>
                  {ws.attackVectorReflectionError}
                </Callout>
              )}
              {ws.triageRunError && (
                <Callout tone="warning" compact>
                  {ws.triageRunError}
                </Callout>
              )}
            </ToolCard>
          ),
        },
      ]}
    />
  );
}
