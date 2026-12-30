import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Row, Col } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  HttpStatusCode,
  MetricGrid,
  RunHistoryTable,
  Spin,
  StatusPill,
  Tabs,
  showToast,
} from '../components/ui';
import { formatCount, formatTimestamp } from '../utils/formatters';

const POSTURE = {
  DEFENDED: { tone: 'danger', text: 'Defended' },
  PARTIALLY_DEFENDED: { tone: 'warning', text: 'Partially defended' },
  OPEN: { tone: 'success', text: 'Open' },
  CHALLENGE_WALL: { tone: 'danger', text: 'Challenge wall' },
  INCONCLUSIVE: { tone: 'muted', text: 'Inconclusive' },
  UNREACHABLE: { tone: 'danger', text: 'Not reachable' },
  UNKNOWN: { tone: 'muted', text: 'Unknown' },
  REFUSED: { tone: 'muted', text: 'Refused' },
};

const TIER_TONE = { P0: 'danger', P1: 'warning', P2: 'info', P3: 'muted' };

const CONFIDENCE_HELP = {
  measured: 'The probe observed this directly.',
  inferred: 'Derived from something the probe observed, but not re-verified against the target.',
  assumed: 'A conservative default. Not a measurement.',
};

function parseResult(scan) {
  if (!scan || !scan.result) return null;
  try {
    return typeof scan.result === 'string' ? JSON.parse(scan.result) : scan.result;
  } catch {
    return null;
  }
}

function formatValue(v) {
  if (v === null || v === undefined || v === '') return 'unset';
  if (typeof v === 'boolean') return v ? 'on' : 'off';
  if (Array.isArray(v)) {
    return v.map((x) => (x && x.name ? `${x.name}: ${x.value}` : String(x))).join('; ');
  }
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

function rowRate(row) {
  if (!row?.result) return '';
  let parsed;
  try {
    parsed = typeof row.result === 'string' ? JSON.parse(row.result) : row.result;
  } catch {
    return '';
  }
  const v = parsed?.verdict || {};
  if (!v.safe_rps) return '';
  const confidence = v.safe_rps_confidence;
  return `${v.safe_rps} req/s${confidence && confidence !== 'measured' ? ` (${confidence})` : ''}`;
}

function formatAbortReason(reason) {
  if (!reason) return '';
  if (typeof reason === 'string') return reason.endsWith('.') ? reason : `${reason}.`;
  const detail = reason.detail || reason.rule_id || '';
  if (!detail) return '';
  const where = [
    reason.phase ? `in ${reason.phase}` : '',
    reason.request_n ? `at request #${reason.request_n}` : '',
  ].filter(Boolean).join(' ');
  return where ? `${detail} (${where}).` : `${detail}.`;
}

function formatStoppedPhases(phases) {
  return [...new Set(phases.map((p) => {
    if (typeof p === 'string') return p;
    const name = p.phase || p.rule_id || 'unknown';
    return p.detail ? `${name} (${p.detail})` : name;
  }))].join(', ');
}

function headerLines(headers) {
  if (!headers || typeof headers !== 'object') return '(none recorded)';
  const keys = Object.keys(headers);
  if (keys.length === 0) return '(none recorded)';
  return keys
    .map((k) => {
      const v = headers[k];
      return Array.isArray(v) ? v.map((one) => `${k}: ${one}`).join('\n') : `${k}: ${v}`;
    })
    .join('\n');
}

export const WAFProbeResultsModal = ({
  show,
  handleClose,
  activeTarget,
  mostRecentWAFProbeScan,
  wafProbeScans = [],
}) => {
  const [viewScan, setViewScan] = useState(null);
  const [tab, setTab] = useState('verdict');
  const [recs, setRecs] = useState(null);
  const [recsLoading, setRecsLoading] = useState(false);
  const [copied, setCopied] = useState('');
  const [runData, setRunData] = useState(null);
  const [tierFilter, setTierFilter] = useState('');
  const [footerMeta, setFooterMeta] = useState('');

  const scan = viewScan || mostRecentWAFProbeScan;
  const probe = useMemo(() => parseResult(scan), [scan]);

  const verdict = probe?.verdict || {};
  const findings = useMemo(
    () => (probe?.findings || []).map((f, i) => ({ ...f, __key: `${f.id || 'f'}-${i}` })),
    [probe]
  );
  const run = probe?.run || {};
  const recommendations = useMemo(() => probe?.recommendations || {}, [probe]);

  const { rows, notes } = useMemo(() => {
    const byTool = recommendations.by_tool || {};
    const outRows = [];
    const outNotes = [];
    Object.keys(byTool).forEach((tool) => {
      (byTool[tool] || []).forEach((rec, i) => {
        const entry = { key: `${tool}:${rec.field}:${i}`, tool, ...rec };
        if (String(rec.field).startsWith('_')) outNotes.push(entry);
        else outRows.push(entry);
      });
    });
    return { rows: outRows, notes: outNotes };
  }, [recommendations]);

  const suppressed = recommendations.suppressed || [];
  const rateChain = recommendations.rate_chain || probe?.verdict?.rate_chain || [];

  const loadRecommendations = useCallback(async (scanID) => {
    if (!activeTarget) return;
    setRecsLoading(true);
    try {
      const url = scanID
        ? `/api/waf-probe/recommendations/${activeTarget.id}/${scanID}`
        : `/api/waf-probe/recommendations/${activeTarget.id}`;
      const res = await fetch(url);
      setRecs(res.ok ? await res.json() : null);
    } catch {
      setRecs(null);
    } finally {
      setRecsLoading(false);
    }
  }, [activeTarget]);

  useEffect(() => {
    if (!show) return;
    setViewScan(null);
    setTab('verdict');
    setTierFilter('');
  }, [show]);

  useEffect(() => {
    if (!show) return;
    loadRecommendations(scan?.scan_id);
  }, [show, scan?.scan_id, loadRecommendations]);

  const runID = scan?.run_id || '';
  useEffect(() => {
    if (!show || !runID) {
      setRunData(null);
      return undefined;
    }
    let cancelled = false;
    let timer = null;
    const poll = async () => {
      try {
        const res = await fetch(`/api/waf-probe/run/${runID}/results`);
        if (cancelled) return;
        if (res.ok) {
          const data = await res.json();
          setRunData(data);
          if (data.in_progress) timer = setTimeout(poll, 5000);
        }
      } catch {
        // Keep last valid state on poll error
      }
    };
    poll();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [show, runID]);

  const viewRunEndpoint = useCallback((row) => {
    setViewScan({ ...row, run_id: runID });
    setTab('verdict');
  }, [runID]);

  useEffect(() => {
    if (!show || viewScan || probe || !runData) return;
    const finished = (runData.endpoints || []).filter((e) => e.result);
    if (finished.length > 0) viewRunEndpoint(finished[finished.length - 1]);
  }, [show, viewScan, probe, runData, viewRunEndpoint]);

  const copyTool = (tool, settings) => {
    const text = settings
      .map((s) => `${s.setting} = ${formatValue(s.value)}${s.unit ? `   (${s.unit})` : ''}`)
      .join('\n');
    navigator.clipboard?.writeText(text)
      .then(() => {
        setCopied(tool);
        setTimeout(() => setCopied(''), 1500);
        showToast(`Copied ${tool} recommendations`, 'success');
      })
      .catch(() => {});
  };

  const posture = POSTURE[verdict.posture] || POSTURE.UNKNOWN;
  const recsCount = recs?.tools?.reduce((n, t) => n + t.settings.length, 0) ?? rows.length;
  const probeLogRows = useMemo(
    () => (probe?.probe_log || []).map((e, i) => ({ ...e, __key: `${e.n ?? i}-${i}` })),
    [probe]
  );
  const transcriptRows = useMemo(
    () => (probe?.transcript || []).map((t, i) => ({ ...t, __key: `${t.n ?? i}-${i}` })),
    [probe]
  );
  const testDetailRows = useMemo(
    () =>
      Object.keys(probe?.results || {})
        .sort()
        .map((id) => ({ id, ...(probe.results[id] || {}) })),
    [probe]
  );

  const tierCounts = useMemo(() => {
    const counts = { P0: 0, P1: 0, P2: 0, P3: 0 };
    for (const f of findings) {
      if (counts[f.tier] !== undefined) counts[f.tier] += 1;
    }
    return counts;
  }, [findings]);

  const filteredFindings = useMemo(
    () => (tierFilter ? findings.filter((f) => f.tier === tierFilter) : findings),
    [findings, tierFilter]
  );

  const tabs = [
    { key: 'verdict', label: 'Verdict' },
    { key: 'findings', label: 'Findings', count: findings.length },
    { key: 'apply', label: 'Recommendations', count: recsCount },
    { key: 'tests', label: 'Test detail', count: testDetailRows.length },
    { key: 'history', label: 'History', count: wafProbeScans.length },
    { key: 'log', label: 'Request log', count: probeLogRows.length },
    { key: 'transcript', label: 'Transcript', count: transcriptRows.length },
  ];

  const leadParts = [];
  if (scan?.endpoint_label) leadParts.push(scan.endpoint_label);
  if (probe?.probe_version) leadParts.push(`v${probe.probe_version}`);
  if (viewScan) {
    const inRun = runData && (runData.endpoints || []).some((e) => e.scan_id === viewScan.scan_id);
    leadParts.push(inRun ? 'Viewing one endpoint of this run' : `Historical run (${formatTimestamp(viewScan.created_at)})`);
  }

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="xl"
      title="Routing and WAF probe results"
      lead={leadParts.join(' \u00b7 ') || 'Target behaviour, safe pacing, and per-tool recommendations'}
      status={scan?.status ? <StatusPill status={scan.status} /> : null}
      tabs={probe ? <Tabs tabs={tabs} active={tab} onChange={setTab} /> : null}
      closeInFooter
      footerMeta={footerMeta}
    >
      <div className="d-flex flex-column gap-3">
        {runData && runData.endpoint_count > 1 && (
          <div className="af-a2-card">
            <div className="d-flex align-items-center gap-2 flex-wrap">
              <strong style={{ fontSize: 'var(--font-size-13)' }}>Multi-endpoint run</strong>
              <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                {`${runData.completed_count} of ${runData.endpoint_count} finished \u00b7 ${runData.total_requests_sent || 0} requests \u00b7 ${runData.total_trips_used || 0} deliberate blocks`}
              </span>
              {runData.in_progress && (
                <span className="d-inline-flex align-items-center gap-2" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                  <Spin size={12} />
                  probing one at a time
                </span>
              )}
            </div>
            <div className="d-flex flex-column gap-1">
              {(runData.endpoints || []).map((row, i) => {
                const rowPosture = POSTURE[row.posture] || POSTURE.UNKNOWN;
                const isCurrent = row.scan_id === scan?.scan_id;
                const done = row.status !== 'pending' && row.status !== 'running';
                return (
                  <button
                    key={row.scan_id}
                    type="button"
                    disabled={!done}
                    onClick={done ? () => viewRunEndpoint(row) : undefined}
                    className={`af-a2-list-item ${isCurrent ? 'is-active' : ''}`.trim()}
                    style={{ padding: 'var(--space-2) var(--space-3)', opacity: done ? 1 : 0.65 }}
                  >
                    <div className="d-flex align-items-center gap-2 flex-wrap">
                      <span className="af-a2-badge is-muted">{i + 1}</span>
                      <strong style={{ fontSize: 'var(--font-size-13)' }}>{row.endpoint_label || row.url}</strong>
                      {row.status === 'running' && <span className="af-a2-badge is-info">running</span>}
                      {row.status === 'pending' && <span className="af-a2-badge is-muted">queued</span>}
                      {row.status === 'error' && <span className="af-a2-badge is-danger">failed</span>}
                      {row.status === 'aborted' && <span className="af-a2-badge is-warning">stopped early</span>}
                      {done && row.posture && (
                        <span className={`af-a2-badge is-${rowPosture.tone}`}>{rowPosture.text}</span>
                      )}
                      <span className="af-mono" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)', flex: 1 }}>
                        {row.url}
                      </span>
                      {rowRate(row) && <span className="af-a2-badge is-muted">{rowRate(row)}</span>}
                      {row.requests_sent > 0 && (
                        <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-tertiary)' }}>
                          {row.requests_sent} req
                        </span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {!probe && (
          <Callout tone={scan?.status === 'error' ? 'danger' : 'info'} compact>
            {scan?.status === 'error'
              ? `The probe failed: ${scan.error || 'no detail was recorded'}`
              : scan?.status === 'running' || scan?.status === 'pending'
                ? 'This endpoint has not been probed yet. Its result appears here when it finishes.'
                : 'No probe result is available for this target yet. Run a scan from the card.'}
          </Callout>
        )}

        {probe && (
          <>
            <div className="af-a2-card">
              <div className="d-flex align-items-center gap-2 flex-wrap">
                <span className={`af-a2-badge is-${posture.tone}`}>{posture.text}</span>
                {run.status === 'partial' && <span className="af-a2-badge is-warning">Partial result</span>}
                {run.status === 'aborted' && <span className="af-a2-badge is-warning">Aborted</span>}
                <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                  {`${run.tests_run?.length || 0} tests ran, ${run.tests_skipped || 0} skipped, ${probe.budget?.requests_sent ?? scan?.requests_sent ?? 0} requests, ${run.duration_seconds}s`}
                </span>
              </div>
              <div style={{ fontSize: 'var(--font-size-16)', fontWeight: 'var(--font-weight-semibold)' }}>
                {verdict.headline}
              </div>
              <MetricGrid
                metrics={[
                  {
                    label: 'Safe rate',
                    value: rowRate(scan) || 'Not established',
                  },
                  {
                    label: 'Safe concurrency',
                    value: verdict.safe_concurrency ? String(verdict.safe_concurrency) : 'Not measured',
                  },
                  {
                    label: 'First block',
                    value: verdict.time_to_first_block ? `Request #${verdict.time_to_first_block.request_n}` : 'None observed',
                  },
                  {
                    label: 'Findings',
                    value: `${verdict.counts?.p0 || 0} critical / ${verdict.counts?.total || 0} total`,
                  },
                  ...(verdict.edge
                    ? [{
                        label: 'Edge',
                        value: `${verdict.edge.bot_manager || (verdict.edge.vendors || []).join(', ') || 'Identified'}${verdict.edge.is_challenge_wall ? ' (challenge page)' : ''}`,
                      }]
                    : []),
                ]}
              />
            </div>

            {(run.status === 'partial' || run.status === 'aborted') && (
              <Callout tone="warning" compact>
                This run did not finish. Everything below was measured before it stopped and is valid.
                {formatAbortReason(run.abort_reason || run.limit_reached) && <> Reason: {formatAbortReason(run.abort_reason || run.limit_reached)}</>}
                {run.stopped_phases?.length > 0 && <> Stopped phases: {formatStoppedPhases(run.stopped_phases)}.</>}
              </Callout>
            )}

            {run.status === 'refused' && (
              <Callout tone="danger" compact>
                The probe refused to start: {(run.problems || []).join('; ')}
              </Callout>
            )}

            {tab === 'verdict' && (
              <div className="d-flex flex-column gap-3">
                <div>
                  <h4 style={{ fontSize: 'var(--font-size-14)', fontWeight: 'var(--font-weight-semibold)' }}>
                    What will break your automated scanning
                  </h4>
                  {(verdict.will_break || []).length === 0 ? (
                    <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                      Nothing the probe measured will corrupt a scan of this target.
                    </div>
                  ) : (
                    <div className="d-flex flex-column gap-2">
                      {verdict.will_break.map((w, i) => (
                        <div key={i} className="af-a2-card">
                          <div className="d-flex align-items-center gap-2">
                            <span className={`af-a2-badge is-${TIER_TONE[w.tier] || 'muted'}`}>{w.tier}</span>
                            <span style={{ fontSize: 'var(--font-size-13)' }}>{w.title}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {rateChain.length > 0 && (
                  <div className="d-flex flex-column gap-2">
                    <h4 style={{ fontSize: 'var(--font-size-14)', fontWeight: 'var(--font-weight-semibold)' }}>
                      How the safe rate was derived
                    </h4>
                    <DataTable
                      tableId="waf-probe-rate-chain"
                      noun={{ one: 'step', many: 'steps' }}
                      rows={rateChain.map((c, i) => ({ ...c, __key: `${c.step}-${i}` }))}
                      columns={[
                        { key: 'step', label: 'Step', type: 'text', accessor: (r) => r.step },
                        { key: 'value', label: 'Value', type: 'text', mono: true, accessor: (r) => r.value ?? '-' },
                        { key: 'source', label: 'Source', type: 'text', accessor: (r) => r.source || '-' },
                      ]}
                      filter={false}
                      rowKey={(r) => r.__key}
                    />
                  </div>
                )}

                {(probe.skipped || []).length > 0 && (
                  <div className="d-flex flex-column gap-2">
                    <h4 style={{ fontSize: 'var(--font-size-14)', fontWeight: 'var(--font-weight-semibold)' }}>
                      Skipped ({probe.skipped.length})
                    </h4>
                    <DataTable
                      tableId="waf-probe-skipped"
                      noun={{ one: 'skipped test', many: 'skipped tests' }}
                      rows={probe.skipped.map((s, i) => ({ ...s, __key: `${s.id || s.name || 's'}-${i}` }))}
                      columns={[
                        { key: 'test', label: 'Test', type: 'text', accessor: (r) => r.name || r.test || r.id || '-' },
                        { key: 'reason', label: 'Reason', type: 'text', wrap: true, accessor: (r) => r.reason || '-' },
                      ]}
                      filter={false}
                      rowKey={(r) => r.__key}
                    />
                  </div>
                )}
              </div>
            )}

            {tab === 'findings' && (
              <DataTable
                tableId="waf-probe-findings"
                noun={{ one: 'finding', many: 'findings' }}
                rows={filteredFindings}
                columns={[
                  {
                    key: 'tier',
                    label: 'Tier',
                    type: 'text',
                    accessor: (r) => r.tier || 'P3',
                    render: (r) => <span className={`af-a2-badge is-${TIER_TONE[r.tier] || 'muted'}`}>{r.tier}</span>,
                  },
                  { key: 'title', label: 'Finding', type: 'text', accessor: (r) => r.title || '' },
                  {
                    key: 'confidence',
                    label: 'Confidence',
                    type: 'text',
                    accessor: (r) => r.confidence || '',
                    render: (r) => (
                      <span className="af-a2-badge is-muted" title={CONFIDENCE_HELP[r.confidence]}>
                        {r.confidence}
                      </span>
                    ),
                  },
                  {
                    key: 'affected_tools',
                    label: 'Affected tools',
                    type: 'tags',
                    accessor: (r) => r.affected_tools || [],
                  },
                ]}
                columnCap={4}
                density="user"
                rowKey={(r) => r.__key}
                filter={{
                  preset: 'faceted',
                  placeholder: 'Filter findings\u2026',
                  chips: ['P0', 'P1', 'P2', 'P3']
                    .filter((t) => tierCounts[t] > 0)
                    .map((t) => ({
                      key: t,
                      label: t,
                      count: tierCounts[t],
                      pressed: tierFilter === t,
                      onToggle: () => setTierFilter((prev) => (prev === t ? '' : t)),
                    })),
                  hasActiveFilters: Boolean(tierFilter),
                }}
                hasExternalFilters={Boolean(tierFilter)}
                onClearExternalFilters={() => setTierFilter('')}
                expandable={{
                  render: (f) => (
                    <div className="d-flex flex-column gap-2" style={{ fontSize: 'var(--font-size-13)' }}>
                      <div>{f.detail}</div>
                      <dl className="af-facts">
                        <dt>Evidence</dt>
                        <dd className="af-mono">{f.evidence_test || '-'}</dd>
                        <dt>Affects</dt>
                        <dd>{(f.affected_tools || []).join(', ') || '-'}</dd>
                        <dt>Would disprove this</dt>
                        <dd>{f.falsifier || '-'}</dd>
                      </dl>
                    </div>
                  ),
                }}
                onFooterMetaChange={setFooterMeta}
                empty={{ title: 'No findings were raised', description: 'No blocking or rate-limiting issues were reported.' }}
              />
            )}

            {tab === 'apply' && (
              <div className="d-flex flex-column gap-3">
                <Callout tone="info" compact>
                  Nothing here has been written to any tool configuration. Each row names the tool setting and its units.
                </Callout>

                {recsLoading && (
                  <div className="d-flex justify-content-center py-4">
                    <Spin size={20} />
                  </div>
                )}

                {!recsLoading && !recs && (
                  <Callout tone="warning" compact>
                    The recommendations could not be loaded. The raw values remain in the Findings and Test detail tabs.
                  </Callout>
                )}

                {!recsLoading && recs?.status === 'ok' && recs.tools?.length === 0 && (
                  <Callout tone="info" compact>This run produced no applicable settings.</Callout>
                )}

                {!recsLoading && recs?.tools?.map((t) => (
                  <div key={t.tool} className="d-flex flex-column gap-2">
                    <div className="d-flex align-items-center justify-content-between gap-2 flex-wrap">
                      <div>
                        <strong className="text-capitalize" style={{ fontSize: 'var(--font-size-14)' }}>{t.tool}</strong>
                        {t.where && (
                          <span className="ms-2" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                            {t.where}
                          </span>
                        )}
                      </div>
                      {t.settings.length > 0 && (
                        <Button tier="secondary" size="sm" onClick={() => copyTool(t.tool, t.settings)}>
                          {copied === t.tool ? 'Copied' : 'Copy'}
                        </Button>
                      )}
                    </div>
                    {t.settings.length > 0 && (
                      <DataTable
                        tableId={`waf-recs-${t.tool}`}
                        noun={{ one: 'setting', many: 'settings' }}
                        rows={t.settings.map((s, i) => ({ ...s, __key: `${s.setting}-${i}` }))}
                        columns={[
                          { key: 'setting', label: 'Setting', type: 'text', mono: true, accessor: (s) => s.setting },
                          {
                            key: 'value',
                            label: 'Set it to',
                            type: 'text',
                            mono: true,
                            accessor: (s) => formatValue(s.value),
                            render: (s) => (
                              <div>
                                <strong>{formatValue(s.value)}</strong>
                                {s.unit && (
                                  <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                                    {s.unit}
                                  </div>
                                )}
                              </div>
                            ),
                          },
                          {
                            key: 'why',
                            label: 'Why',
                            type: 'text', wrap: true,
                            accessor: (s) => s.why || '',
                            render: (s) => (
                              <span>
                                {s.why}
                                {!s.restrictive && <span className="af-a2-badge is-warning ms-2">loosening</span>}
                              </span>
                            ),
                          },
                          {
                            key: 'confidence',
                            label: 'Confidence',
                            type: 'text',
                            accessor: (s) => s.confidence || '',
                          },
                        ]}
                        filter={false}
                        rowKey={(s) => s.__key}
                      />
                    )}
                    {t.notes?.map((n, i) => (
                      <div key={i} style={{ fontSize: 'var(--font-size-12)', color: 'var(--warning-text)' }}>
                        {n}
                      </div>
                    ))}
                  </div>
                ))}

                {notes.length > 0 && (
                  <div className="d-flex flex-column gap-2">
                    <h4 style={{ fontSize: 'var(--font-size-14)', fontWeight: 'var(--font-weight-semibold)' }}>
                      Exempt from these limits
                    </h4>
                    <DataTable
                      tableId="waf-recs-exempt"
                      noun={{ one: 'tool', many: 'tools' }}
                      rows={notes}
                      columns={[
                        { key: 'tool', label: 'Tool', type: 'text', accessor: (n) => n.tool },
                        { key: 'why', label: 'Why', type: 'text', wrap: true, wrap: true, accessor: (n) => n.why || '' },
                      ]}
                      filter={false}
                      rowKey={(n) => n.key}
                    />
                  </div>
                )}

                {suppressed.length > 0 && (
                  <div className="d-flex flex-column gap-2">
                    <h4 style={{ fontSize: 'var(--font-size-14)', fontWeight: 'var(--font-weight-semibold)' }}>
                      Deliberately not recommended
                    </h4>
                    <DataTable
                      tableId="waf-recs-suppressed"
                      noun={{ one: 'setting', many: 'settings' }}
                      rows={suppressed.map((s, i) => ({ ...s, __key: `${s.field}-${i}` }))}
                      columns={[
                        { key: 'field', label: 'Field', type: 'text', mono: true, accessor: (s) => s.field },
                        { key: 'reason', label: 'Reason', type: 'text', wrap: true, accessor: (s) => s.reason || '' },
                      ]}
                      filter={false}
                      rowKey={(s) => s.__key}
                    />
                  </div>
                )}
              </div>
            )}

            {tab === 'tests' && (
              <DataTable
                tableId="waf-probe-test-detail"
                noun={{ one: 'test', many: 'tests' }}
                rows={testDetailRows}
                columns={[
                  { key: 'id', label: 'Test', type: 'text', mono: true, accessor: (r) => r.id },
                  { key: 'verdict', label: 'Verdict', type: 'text', accessor: (r) => r.verdict || '-' },
                  { key: 'note', label: 'Note', type: 'text', wrap: true, accessor: (r) => r.note || '-' },
                ]}
                columnCap={3}
                rowKey={(r) => r.id}
                expandable={{
                  render: (r) => <pre className="af-a2-pre">{JSON.stringify(r, null, 2)}</pre>,
                }}
                onFooterMetaChange={setFooterMeta}
              />
            )}

            {tab === 'history' && (
              <div className="d-flex flex-column gap-2">
                <RunHistoryTable
                  runs={wafProbeScans}
                  tableId="waf-probe-history"
                  foundLabel="Requests"
                  foundValue={(s) => s.requests_sent ?? 0}
                  extraColumns={[
                    { key: 'endpoint', label: 'Endpoint', type: 'text', accessor: (r) => r.raw?.endpoint_label || '-' },
                    { key: 'posture', label: 'Posture', type: 'text', accessor: (r) => r.raw?.posture || '-' },
                    { key: 'trips', label: 'Trips', type: 'count', accessor: (r) => r.raw?.trips_used ?? 0 },
                  ]}
                  onOpenRun={(s) => {
                    setViewScan(s);
                    setTab('verdict');
                  }}
                />
                <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                  Comparing two runs of the same target tells a change in the application from a change in egress reputation.
                </div>
              </div>
            )}

            {tab === 'log' && (
              <DataTable
                tableId="waf-probe-request-log"
                noun={{ one: 'request', many: 'requests' }}
                rows={probeLogRows}
                columns={[
                  { key: 'n', label: 'Req', type: 'count', accessor: (e) => e.n ?? null },
                  { key: 'phase', label: 'Phase', type: 'text', accessor: (e) => e.phase || '-' },
                  { key: 'method', label: 'Method', type: 'text', mono: true, accessor: (e) => e.method || '' },
                  { key: 'url', label: 'URL', type: 'url', accessor: (e) => e.url || e.path || '' },
                  { key: 'status', label: 'Status', type: 'status-code', accessor: (e) => (e.status ? Number(e.status) : null) },
                  { key: 'class', label: 'Class', type: 'text', accessor: (e) => e.class || '-' },
                  { key: 'ms', label: 'Time', type: 'duration', defaultHidden: true, accessor: (e) => e.ms ?? null },
                ]}
                columnCap={6}
                density="user"
                rowKey={(e) => e.__key}
                onFooterMetaChange={setFooterMeta}
                empty={{ title: 'No requests logged', description: 'This run recorded no probe requests.' }}
              />
            )}

            {tab === 'transcript' && (
              <DataTable
                tableId="waf-probe-transcript"
                noun={{ one: 'exchange', many: 'exchanges' }}
                rows={transcriptRows}
                columns={[
                  { key: 'n', label: 'Req', type: 'count', accessor: (t) => t.n ?? null },
                  { key: 'method', label: 'Method', type: 'text', mono: true, accessor: (t) => t.method || '' },
                  { key: 'url', label: 'URL', type: 'url', accessor: (t) => t.url || '' },
                  { key: 'status', label: 'Status', type: 'status-code', accessor: (t) => (t.status ? Number(t.status) : null) },
                  { key: 'class', label: 'Class', type: 'text', accessor: (t) => t.class || t.error || '-' },
                ]}
                columnCap={5}
                density="user"
                rowKey={(t) => t.__key}
                expandable={{
                  render: (t) => (
                    <Row className="g-3">
                      <Col md={6}>
                        <div className="af-a2-strip-label mb-1">Request headers</div>
                        <pre className="af-a2-pre">{headerLines(t.request_headers)}</pre>
                      </Col>
                      <Col md={6}>
                        <div className="af-a2-strip-label mb-1">Response headers</div>
                        <pre className="af-a2-pre">{headerLines(t.response_headers)}</pre>
                      </Col>
                    </Row>
                  ),
                }}
                onFooterMetaChange={setFooterMeta}
                empty={{
                  title: 'No transcript stored for this run',
                  description: 'Turn on the transcript in Configure to keep request and response headers.',
                }}
              />
            )}
          </>
        )}
      </div>
    </AppModal>
  );
};

export default WAFProbeResultsModal;
