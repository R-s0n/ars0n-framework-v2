import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  HttpStatusCode,
  MetricGrid,
  StatusPill,
  Tabs,
  standardRowActions,
} from '../components/ui';
import { NotInScopeTag, useNotInScope } from '../components/NotInScope';
import { countOf, formatBytes, formatCount, formatTimestamp } from '../utils/formatters';

const STATUS_META = {
  valid: {
    tone: 'success',
    label: 'Valid',
    blurb: 'A distinct resource that exists. Worth testing.',
  },
  unverified: {
    tone: 'warning',
    label: 'Unverified',
    blurb: 'Could not be told apart either way. Kept, and still tested downstream.',
  },
  ruled_out: {
    tone: 'muted',
    label: 'Ruled out',
    blurb: 'Measured against a control and found to be this target catch-all, or gone.',
  },
  skipped: {
    tone: 'muted',
    label: 'Skipped',
    blurb: 'Never requested. Static assets, and paths a GET would change state on.',
  },
};

const REASON_LABEL = {
  'valid.distinct': 'Content differs from the not-found control',
  'valid.auth_required': 'Behind authentication, which proves it exists',
  'valid.method_confirmed': 'The verb was confirmed without being sent',
  'ruled_out.hard_404': 'Real 404 from a target that uses real 404s',
  'ruled_out.gone': 'Answered 410 Gone',
  'ruled_out.catch_all': 'Identical to the not-found control for its own directory',
  'ruled_out.soft_404_echo': 'Answered 200 with the not-found body',
  'ruled_out.canonical_redirect': 'Redirects to the same path on the canonical host',
  'unverified.unreachable': 'The request did not complete',
  'unverified.rate_limited': 'The target throttled this run, so nothing was learned',
  'unverified.blocked': 'A WAF answered, so the application was never reached',
  'unverified.login_wall': 'The login page came back, which is about the session not the endpoint',
  'unverified.pending_auth': 'Behind a login and this run had no credentials',
  'unverified.spa_shell_ambiguous': 'Client-routed app: the server hands every path the same shell',
  'unverified.indistinguishable': 'The probe could not tell this target 404 from real content',
  'unverified.local_oracle_unstable': 'The directory control disagreed with itself',
  'unverified.opaque_body': 'Binary response, never fingerprinted from its contents',
  'unverified.unsafe_method': 'Records a write verb, which is never sent',
  'unverified.budget_exhausted': 'The run stopped before reaching it',
  'skipped.static_asset': 'Static asset, not measured',
  'skipped.destructive_heuristic': 'Requesting it would change state on the target',
  'skipped.out_of_scope': 'On another host, outside this scope target, so never requested',
};

const CONFIDENCE_META = {
  measured: { tone: 'success', help: 'This run observed it directly.' },
  inferred: { tone: 'info', help: 'Derived from something measured, but not re-verified.' },
  assumed: { tone: 'muted', help: 'A conservative default. Not a measurement.' },
};

function describeCalibration(cal) {
  if (!cal || Object.keys(cal).length === 0) return [];
  const out = [];

  if (cal.baseline_ms) {
    out.push({ ok: true, text: `The base URL answered in ${cal.baseline_ms}ms, measured over three requests.` });
  }
  if (cal.working_baseline_ms) {
    out.push({
      ok: true,
      text: `Under its own traffic this run measured a median of ${cal.working_baseline_ms}ms across ` +
        'the endpoints themselves. That is what slow-down detection was judged against, ' +
        'not the base URL.',
    });
  } else if (cal.baseline_ms) {
    out.push({
      ok: true,
      text: 'The run was too short to establish a working latency baseline, so no slow-down rule ' +
        'could fire. Rate limiting and transport failures were still watched for.',
    });
  }
  out.push(
    cal.not_found_measured
      ? { ok: true, text: `A not-found reference was measured under this run recipe (${cal.not_found_status || '?'}, ${cal.not_found_size || 0} bytes). Rule-outs are compared against it.` }
      : { ok: false, text: 'No not-found reference could be measured, so every rule-out in this run is inferred rather than measured.' }
  );

  if (cal.spa_shell) {
    out.push({ ok: false, text: 'Paths that cannot exist return the same HTML shell as the home page. HTML responses are reported as indistinguishable and kept; the real surface is the JSON and script traffic.' });
  }
  if (cal.login_fingerprinted) {
    out.push({ ok: true, text: 'The login page was fingerprinted, so responses that are really a login wall are reported as such instead of as content.' });
  }
  if (cal.credentials_accounts?.length > 0) {
    out.push({ ok: true, text: `Signed in with the saved session ${cal.credentials_accounts.map((n) => `"${n}"`).join(', ')}.` });
  }
  const probe = cal.credentials_probe_url ? ` (${cal.credentials_probe_url})` : '';
  if (cal.credentials_honoured === true) {
    out.push({ ok: true, text: `Credentialed and anonymous requests differed${probe}, so the saved session is being honoured.` });
  } else if (cal.credentials_honoured === false) {
    out.push({ ok: false, text: `Credentialed and anonymous requests returned the same page${probe}, so the saved session is probably not being honoured. Anything behind authentication is unverified rather than ruled out.` });
  } else if (cal.credentials_probe_url) {
    out.push({ ok: true, text: 'Whether the saved session is honoured could not be established from the base URL shell. Credentials were still attached to every request.' });
  }
  if (cal.scope) {
    out.push({
      ok: true,
      text: `Requests were confined to ${cal.scope}` +
        (cal.out_of_scope_hosts
          ? `. ${countOf(cal.out_of_scope_hosts, 'other hosts')} found in the results, but no request was sent there. To test one, allow it in the results of Manual crawling, under Hosts.`
          : '.'),
    });
  }
  if (cal.control_cap_hit) {
    out.push({
      ok: false,
      text: `${countOf(cal.control_cap_hit, 'endpoints')} compared with the general "not found" page of the site, because the limit for checks per directory was reached.`,
    });
  }
  if (typeof cal.control_families === 'number') {
    out.push({
      ok: (cal.unstable_families || 0) === 0,
      text: `${cal.control_families} directory-level not-found control${cal.control_families === 1 ? '' : 's'} measured` +
        ((cal.unstable_families || 0) > 0
          ? `, and ${cal.unstable_families} director${cal.unstable_families === 1 ? 'y' : 'ies'} whose control disagreed with itself.`
          : '. Each endpoint was compared against a control from its own directory.'),
    });
  }
  return out;
}

function extractHostFromUrl(url) {
  try {
    return new URL(String(url)).host || 'Unknown host';
  } catch {
    return 'Unknown host';
  }
}

const SEVERITY_TONE = { p0: 'danger', p1: 'warning' };

const SignalCard = ({ signal }) => (
  <div className="af-a2-card">
    <div className="d-flex align-items-center gap-2 flex-wrap">
      {signal.severity && (
        <span className={`af-a2-badge is-${SEVERITY_TONE[signal.severity] || 'info'}`}>
          {signal.severity}
        </span>
      )}
      <strong style={{ fontSize: 'var(--font-size-13)' }}>{signal.title || signal.kind || 'Signal'}</strong>
    </div>
    {signal.detail && (
      <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
        {signal.detail}
      </div>
    )}
    {signal.evidence && (
      <div
        className="af-mono"
        style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-tertiary)', overflowWrap: 'anywhere' }}
      >
        {signal.evidence}
      </div>
    )}
  </div>
);

const EndpointScanResultsModal = ({ show, handleClose, scopeTargetId }) => {
  const [data, setData] = useState(null);
  const notInScope = useNotInScope(scopeTargetId, show);
  const byHost = {
    key: (r) => r.__host,
    label: (host, rows) => <>{`${host} (${formatCount(rows.length)})`}{notInScope(host) && <NotInScopeTag />}</>,
  };
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState('validate');
  const [statusFilter, setStatusFilter] = useState('all');
  const [reasonFilter, setReasonFilter] = useState('');
  const [footerMeta, setFooterMeta] = useState('');

  const load = useCallback(async () => {
    if (!scopeTargetId) return;
    setLoading(true);
    setError('');
    try {
      const resp = await fetch(`/api/endpoint-scan/${scopeTargetId}/results`);
      if (!resp.ok) throw new Error((await resp.text()) || 'Failed to load results');
      setData(await resp.json());
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [scopeTargetId]);

  useEffect(() => {
    if (show) load();
  }, [show, load]);

  const validation = data?.validation || null;
  const rows = useMemo(() => (data?.validation_results || []).map((r, i) => ({
    ...r,
    __key: `${r.method || 'GET'}|${r.url || ''}|${i}`,
    __host: extractHostFromUrl(r.url),
  })), [data]);
  const investigation = data?.investigation || null;
  const targetFindings = investigation?.target_findings || [];
  const probeNotes = investigation?.tier1_notes || [];
  const counts = useMemo(() => validation?.counts || {}, [validation]);

  const investigatedRows = useMemo(() => (investigation?.endpoints || []).map((e, i) => ({
    ...e,
    __key: e.id || `${e.method || 'GET'}|${e.url || ''}|${i}`,
    __host: extractHostFromUrl(e.url),
    __signals: Array.isArray(e.signals) ? e.signals : [],
    __technologies: Array.isArray(e.technologies) ? e.technologies : [],
    __missingHeaders: e.security_headers?.missing || [],
  })), [investigation]);

  const reasonOptions = useMemo(() => {
    const map = new Map();
    for (const r of rows) {
      const code = r.reason_code || 'unknown';
      map.set(code, (map.get(code) || 0) + 1);
    }
    return [
      { value: '', label: 'All reasons' },
      ...[...map.entries()]
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([code, count]) => ({ value: code, label: REASON_LABEL[code] || code, count })),
    ];
  }, [rows]);

  const filteredValidationRows = useMemo(() => {
    return rows.filter((r) => {
      if (statusFilter !== 'all' && r.status !== statusFilter) return false;
      if (reasonFilter && (r.reason_code || 'unknown') !== reasonFilter) return false;
      return true;
    });
  }, [rows, statusFilter, reasonFilter]);

  const assumptions = validation?.assumptions || [];
  const calibrationClaims = useMemo(
    () => describeCalibration(validation?.calibration),
    [validation]
  );

  const verdictOptions = [
    { value: 'all', label: 'All verdicts', count: rows.length },
    { value: 'valid', label: 'Valid', count: counts.valid || 0 },
    { value: 'unverified', label: 'Unverified', count: counts.unverified || 0 },
    { value: 'ruled_out', label: 'Ruled out', count: counts.ruled_out || 0 },
    { value: 'skipped', label: 'Skipped', count: counts.skipped || 0 },
  ];

  const validationColumns = useMemo(
    () => [
      {
        key: 'method',
        label: 'Method',
        type: 'method',
        accessor: (r) => r.method || '',
      },
      {
        key: 'status',
        label: 'Verdict',
        type: 'text',
        accessor: (r) => STATUS_META[r.status]?.label || r.status || '-',
        render: (r) => {
          const meta = STATUS_META[r.status] || { tone: 'muted', label: r.status || '-' };
          return <span className={`af-a2-badge is-${meta.tone}`}>{meta.label}</span>;
        },
      },
      {
        key: 'url',
        label: 'URL',
        type: 'url',
        accessor: (r) => r.url || '',
        searchValue: (r) => `${r.method || ''} ${r.url || ''} ${r.reason_code || ''} ${r.title || ''}`,
      },
      {
        key: 'http_status',
        label: 'Status',
        type: 'status-code',
        accessor: (r) => (r.http_status > 0 ? Number(r.http_status) : null),
      },
      {
        key: 'reason_code',
        label: 'Reason',
        type: 'text',
        accessor: (r) => REASON_LABEL[r.reason_code] || r.reason_code || '-',
      },
      {
        key: 'confidence',
        label: 'Confidence',
        type: 'text',
        accessor: (r) => r.confidence || 'assumed',
        render: (r) => {
          const conf = CONFIDENCE_META[r.confidence] || CONFIDENCE_META.assumed;
          return <span className={`af-a2-badge is-${conf.tone}`} title={conf.help}>{r.confidence || 'assumed'}</span>;
        },
      },
      {
        key: 'response_size',
        label: 'Size',
        type: 'bytes',
        defaultHidden: true,
        accessor: (r) => (r.response_size > 0 ? Number(r.response_size) : null),
      },
    ],
    []
  );

  const investigatedColumns = useMemo(
    () => [
      { key: 'method', label: 'Method', type: 'method', accessor: (r) => r.method || 'GET' },
      {
        key: 'url',
        label: 'URL',
        type: 'url',
        accessor: (r) => r.url || '',
        searchValue: (r) => `${r.url || ''} ${r.title || ''} ${r.__signals.map((s) => s.title || '').join(' ')}`,
      },
      {
        key: 'status_code',
        label: 'Status',
        type: 'status-code',
        accessor: (r) => (r.status_code > 0 ? Number(r.status_code) : null),
      },
      { key: 'title', label: 'Title', type: 'text', accessor: (r) => r.title || '' },
      {
        key: 'signals',
        label: 'Signals',
        type: 'count',
        accessor: (r) => r.__signals.length,
      },
      {
        key: 'response_size',
        label: 'Size',
        type: 'bytes',
        accessor: (r) => (r.response_size > 0 ? Number(r.response_size) : null),
      },
    ],
    []
  );

  const runSummaryRows = useMemo(() => {
    if (!data) return [];
    return [
      { key: 'started', field: 'Started', value: data.created_at ? formatTimestamp(data.created_at) : '-' },
      { key: 'time', field: 'Total time', value: data.execution_time || '-' },
      { key: 'total', field: 'Consolidated endpoints', value: formatCount(data.total_endpoints || 0) },
      {
        key: 'phase1',
        field: 'Phase 1: Validate',
        value: validation
          ? `${validation.status} (${formatCount(validation.processed_endpoints || 0)}/${formatCount(validation.total_endpoints || 0)} judged, ${formatCount(validation.requests_sent || 0)} requests)`
          : 'Did not run',
      },
      {
        key: 'phase2',
        field: 'Phase 2: Investigate',
        value: investigation && investigation.status !== 'not_run'
          ? `${investigation.status} (${formatCount(investigation.processed_endpoints || 0)}/${formatCount(investigation.total_endpoints || 0)} enriched)`
          : 'Did not run',
      },
    ];
  }, [data, validation, investigation]);

  const tabs = [
    { key: 'validate', label: 'Validate', count: rows.length },
    { key: 'investigate', label: 'Investigate', count: investigatedRows.length },
    { key: 'run', label: 'Run' },
  ];

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="xl"
      title="Endpoint scan results"
      lead="Validation verdicts, calibration checks, and endpoint enrichment"
      status={data?.status ? <StatusPill status={data.status} /> : null}
      headerActions={
        <Button
          tier="ghost"
          size="sm"
          icon="bi-arrow-clockwise"
          aria-label="Refresh results"
          title="Refresh results"
          disabled={loading}
          onClick={load}
        />
      }
      tabs={<Tabs tabs={tabs} active={activeTab} onChange={setActiveTab} />}
      tools={
        <MetricGrid
          metrics={[
            { label: 'Valid', value: formatCount(counts.valid || 0) },
            { label: 'Unverified', value: formatCount(counts.unverified || 0) },
            { label: 'Ruled out', value: formatCount(counts.ruled_out || 0) },
            { label: 'Skipped', value: formatCount(counts.skipped || 0) },
          ]}
        />
      }
      closeInFooter
      footerMeta={footerMeta}
    >
      {data?.error && <Callout tone="danger" compact className="mb-3">{data.error}</Callout>}
      {data?.note && <Callout tone="warning" compact className="mb-3">{data.note}</Callout>}

      {activeTab === 'validate' && (
        <div className="d-flex flex-column gap-3">
          {calibrationClaims.length > 0 && (
            <div className="af-a2-card">
              <div className="af-a2-strip-label">Calibration findings</div>
              <div className="d-flex flex-column gap-1">
                {calibrationClaims.map((claim, idx) => (
                  <div
                    key={idx}
                    style={{
                      fontSize: 'var(--font-size-13)',
                      color: claim.ok ? 'var(--text-secondary)' : 'var(--warning-text)',
                    }}
                  >
                    {claim.text}
                  </div>
                ))}
              </div>
            </div>
          )}

          {assumptions.length > 0 && (
            <Callout tone="warning" compact title="Assumptions this run had to make">
              {assumptions.map((text, idx) => (
                <div key={idx}>{text}</div>
              ))}
            </Callout>
          )}

          <DataTable
            tableId="endpoint-scan-validate"
            noun={{ one: 'endpoint', many: 'endpoints' }}
            rows={filteredValidationRows}
            columns={validationColumns}
            columnCap={6}
            density="user"
            status={loading ? 'loading' : (error ? 'error' : 'ready')}
            error={error}
            onRetry={load}
            rowKey={(r) => r.__key}
            groupBy={byHost}
            filter={{
              preset: 'triage',
              placeholder: 'Filter URLs, methods, reasons or titles\u2026 (-term to exclude)',
              verdict: {
                label: 'Verdict',
                value: statusFilter,
                onChange: setStatusFilter,
                options: verdictOptions,
              },
              facets: [
                {
                  key: 'reason',
                  label: 'Reason',
                  kind: 'select',
                  value: reasonFilter,
                  onChange: setReasonFilter,
                  options: reasonOptions,
                },
              ],
              hasActiveFilters: statusFilter !== 'all' || Boolean(reasonFilter),
            }}
            hasExternalFilters={statusFilter !== 'all' || Boolean(reasonFilter)}
            onClearExternalFilters={() => {
              setStatusFilter('all');
              setReasonFilter('');
            }}
            expandable={{
              render: (row) => {
                const conf = CONFIDENCE_META[row.confidence] || CONFIDENCE_META.assumed;
                return (
                  <div className="d-flex flex-column gap-2">
                    {row.reason && (
                      <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)' }}>
                        {row.reason}
                      </div>
                    )}
                    <dl className="af-facts">
                      <dt>Rule fired</dt>
                      <dd className="af-mono">{row.rule_fired || '-'}</dd>
                      <dt>Reason code</dt>
                      <dd className="af-mono">{row.reason_code || '-'}</dd>
                      <dt>Confidence</dt>
                      <dd>{`${row.confidence || 'assumed'} - ${conf.help}`}</dd>
                      <dt>Would disprove it</dt>
                      <dd>{row.falsifier || '-'}</dd>
                      {row.control_url && (
                        <>
                          <dt>Compared against</dt>
                          <dd className="af-mono">{row.control_url}</dd>
                        </>
                      )}
                      {row.location && (
                        <>
                          <dt>Redirects to</dt>
                          <dd className="af-mono">{row.location}</dd>
                        </>
                      )}
                      {row.response_size > 0 && (
                        <>
                          <dt>Response</dt>
                          <dd className="af-mono">
                            {`${formatBytes(row.response_size)}${row.response_ms ? ` (${row.response_ms}ms)` : ''}`}
                          </dd>
                        </>
                      )}
                      {Array.isArray(row.flags) && row.flags.length > 0 && (
                        <>
                          <dt>Flags</dt>
                          <dd className="af-mono">{row.flags.join(', ')}</dd>
                        </>
                      )}
                    </dl>
                  </div>
                );
              },
            }}
            rowActions={standardRowActions({ copy: (r) => r.url, url: (r) => r.url })}
            copyAccessor={(r) => r.url}
            exportFilename="endpoint-validation"
            onFooterMetaChange={setFooterMeta}
            empty={{
              title: 'No endpoint validation results yet',
              description: 'Run an endpoint scan to validate consolidated endpoints.',
            }}
          />
        </div>
      )}

      {activeTab === 'investigate' && (
        <div className="d-flex flex-column gap-3">
          {targetFindings.length > 0 && (
            <div className="d-flex flex-column gap-2">
              <div className="af-a2-strip-label">
                Target-level findings ({targetFindings.length}). Reported once here, not on each endpoint.
              </div>
              {targetFindings.map((finding, idx) => (
                <SignalCard key={idx} signal={finding} />
              ))}
            </div>
          )}
          {probeNotes.length > 0 && (
            <div className="af-a2-card">
              <div className="af-a2-strip-label">Probe notes</div>
              {probeNotes.map((note, idx) => (
                <div key={idx} style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                  {note}
                </div>
              ))}
            </div>
          )}
          <DataTable
            tableId="endpoint-scan-investigate"
            noun={{ one: 'enriched endpoint', many: 'enriched endpoints' }}
            rows={investigatedRows}
            columns={investigatedColumns}
            columnCap={6}
            density="user"
            status={loading ? 'loading' : (error ? 'error' : 'ready')}
            error={error}
            onRetry={load}
            rowKey={(r) => r.__key}
            groupBy={byHost}
            expandable={{
              isExpandable: (r) =>
                r.__signals.length > 0 || r.__technologies.length > 0 || r.__missingHeaders.length > 0
                || Boolean(r.content_type || r.title || r.verb_not_replayed),
              render: (row) => (
                <div className="d-flex flex-column gap-2">
                  <dl className="af-facts">
                    {row.verb_not_replayed && (
                      <>
                        <dt>Method</dt>
                        <dd>{`${row.verb_not_replayed} not sent, checked with GET`}</dd>
                      </>
                    )}
                    <dt>Status</dt>
                    <dd><HttpStatusCode code={row.status_code} /></dd>
                    <dt>Content type</dt>
                    <dd className="af-mono">{row.content_type || '-'}</dd>
                    <dt>Title</dt>
                    <dd>{row.title || '-'}</dd>
                    {row.__technologies.length > 0 && (
                      <>
                        <dt>Technologies</dt>
                        <dd>{row.__technologies.join(', ')}</dd>
                      </>
                    )}
                    {row.__missingHeaders.length > 0 && (
                      <>
                        <dt>Missing headers</dt>
                        <dd>{row.__missingHeaders.join(', ')}</dd>
                      </>
                    )}
                  </dl>
                  {row.__signals.length > 0 && (
                    <div className="d-flex flex-column gap-2">
                      <div className="af-a2-strip-label">Signals ({row.__signals.length})</div>
                      {row.__signals.map((sig, idx) => (
                        <SignalCard key={idx} signal={sig} />
                      ))}
                    </div>
                  )}
                </div>
              ),
            }}
            rowActions={standardRowActions({ copy: (r) => r.url, url: (r) => r.url })}
            copyAccessor={(r) => r.url}
            exportFilename="endpoint-investigation"
            onFooterMetaChange={setFooterMeta}
            empty={{
              title: 'No investigation results yet',
              description: 'Investigate enriches validated endpoints after Phase 1 completes.',
            }}
          />
        </div>
      )}

      {activeTab === 'run' && (
        <div className="d-flex flex-column gap-3">
          <DataTable
            tableId="endpoint-scan-run"
            noun={{ one: 'metric', many: 'metrics' }}
            rows={runSummaryRows}
            columns={[
              { key: 'field', label: 'Phase / Field', type: 'text', accessor: (r) => r.field },
              { key: 'value', label: 'Detail', type: 'text', accessor: (r) => r.value },
            ]}
            filter={false}
            rowKey={(r) => r.key}
            onFooterMetaChange={setFooterMeta}
          />
          <Callout tone="info" compact>
            Validate runs first and Investigate only sees what it did not rule out. When Validate aborts
            because the target throttled or slowed past its baseline, Investigate is skipped rather than deferred.
          </Callout>
        </div>
      )}
    </AppModal>
  );
};

export default EndpointScanResultsModal;
