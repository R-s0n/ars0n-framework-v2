import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  DetailDrawer,
  HttpStatusCode,
  SegmentedControl,
  Spin,
  showToast,
} from '../components/ui';
import { countOf, formatCount, formatTimestamp } from '../utils/formatters';

const PAGE_SIZE = 1000;

function highlightPayload(text, positions) {
  const carried = (positions || []).filter((p) => p.carried).map((p) => p.value).filter(Boolean);
  const value = carried.length
    ? carried.sort((a, b) => b.length - a.length)[0]
    : (positions || []).map((p) => p.value).filter(Boolean).sort((a, b) => b.length - a.length)[0];
  if (!value || !text.includes(value)) return text;
  const out = [];
  text.split(value).forEach((chunk, i) => {
    if (i > 0) {
      out.push(
        <mark key={`h${i}`} className="af-a2-mark">
          {value}
        </mark>
      );
    }
    out.push(<span key={`t${i}`}>{chunk}</span>);
  });
  return out;
}

function payloadWords(payload) {
  if (!payload) return '';
  const parts = String(payload).split(/(?:^|&)(?:FUZZP\d+|FUZZ)=/).filter((p) => p !== '');
  return parts.length ? parts.join('  \u00b7  ') : payload;
}

const TRIAGE_TONE = {
  new: { cls: 'is-muted', label: 'new' },
  interesting: { cls: 'is-danger', label: 'interesting' },
  dismissed: { cls: 'is-muted', label: 'dismissed' },
};

function TriageBadge({ state }) {
  const s = TRIAGE_TONE[state] || TRIAGE_TONE.new;
  return (
    <span className={`af-a2-badge ${s.cls}`} title={`This finding is marked ${s.label}`}>
      {s.label}
    </span>
  );
}

function tallyTriage(findings) {
  const counts = { new: 0, interesting: 0, dismissed: 0 };
  (findings || []).forEach((f) => {
    const k = f.triage || 'new';
    counts[k] = (counts[k] || 0) + 1;
  });
  return counts;
}

function tallyVerdicts(findings) {
  const counts = { same: 0, differs: 0, none: 0 };
  (findings || []).forEach((f) => {
    const k = f.baseline_verdict || 'none';
    counts[k] = (counts[k] || 0) + 1;
  });
  return counts;
}

function BaselineCompare({ detail }) {
  const b = detail.baseline;
  const r = detail.response || {};
  const ffufStatus = r.http_status ?? r.status ?? '-';

  if (!b) {
    return (
      <div className="af-a2-strip" data-ffuf-baseline-strip="true">
        <TriageBadge state={detail.triage} />
        <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
          {detail.baseline_note}
        </div>
      </div>
    );
  }

  const same = b.verdict === 'same';

  return (
    <div
      className="af-a2-strip"
      data-ffuf-baseline-strip="true"
      style={{
        borderColor: same ? 'var(--border-hairline)' : 'var(--danger-icon)',
        backgroundColor: same ? 'var(--surface-canvas)' : 'var(--danger-bg)',
      }}
    >
      <div className="af-a2-strip-cell">
        <span className="af-a2-strip-label">ffuf status</span>
        <span className="af-a2-strip-value">{ffufStatus}</span>
      </div>
      <div className="af-a2-strip-cell">
        <span className="af-a2-strip-label">Baseline status</span>
        <span
          className="af-a2-strip-value"
          style={{ color: same ? 'var(--text-secondary)' : 'var(--text)' }}
        >
          {b.http_status ?? '-'}
        </span>
      </div>
      <div className="af-a2-strip-cell">
        <span className="af-a2-strip-label">ffuf size</span>
        <span className="af-a2-strip-value">
          {r.size == null ? '-' : Number(r.size).toLocaleString()}
        </span>
      </div>
      <div className="af-a2-strip-cell">
        <span className="af-a2-strip-label">Baseline size</span>
        <span
          className="af-a2-strip-value"
          style={{ color: same ? 'var(--text-secondary)' : 'var(--text)' }}
        >
          {b.response_size == null ? '-' : Number(b.response_size).toLocaleString()}
        </span>
      </div>
      <div className="ms-auto d-flex align-items-center gap-2 flex-wrap">
        <TriageBadge state={detail.triage} />
        <span className={`af-a2-badge ${same ? 'is-muted' : 'is-danger'}`}>
          {same ? 'same as baseline' : 'differs from baseline'}
        </span>
      </div>
      {b.note && (
        <div style={{ width: '100%', fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
          {b.note}
        </div>
      )}
    </div>
  );
}

function FindingDetailBody({ detail, onTriage }) {
  const [pane, setPane] = useState('ffuf');

  useEffect(() => {
    setPane('ffuf');
  }, [detail?.id]);

  if (!detail) {
    return (
      <div className="d-flex align-items-center gap-2" style={{ color: 'var(--text-secondary)', fontSize: 'var(--font-size-13)' }}>
        <Spin size={16} />
        <span>Loading finding details{'\u2026'}</span>
      </div>
    );
  }
  if (detail.error) {
    return <Callout tone="danger" compact>{detail.error}</Callout>;
  }

  const r = detail.response || {};
  const baseline = detail.baseline;
  const showBaseline = pane === 'baseline' && baseline;
  const exchange = showBaseline
    ? {
        request: baseline.request,
        response: baseline.response,
        truncated: baseline.truncated,
        total_bytes: baseline.total_bytes,
      }
    : detail.evidence;

  return (
    <div className="d-flex flex-column gap-3">
      <BaselineCompare detail={detail} />

      {(detail.evidence || baseline) && (
        <div className="d-flex flex-column gap-2">
          {baseline && (
            <SegmentedControl
              ariaLabel="Exchange source"
              value={pane}
              onChange={setPane}
              options={[
                { value: 'ffuf', label: 'ffuf' },
                { value: 'baseline', label: `Baseline (${baseline.canary || 'canary'})` },
              ]}
            />
          )}

          {detail.evidence?.stale && !showBaseline && (
            <Callout tone="warning" compact>
              These bytes are from an earlier run than the numbers above.
            </Callout>
          )}

          <div className="d-flex justify-content-between align-items-baseline">
            <strong style={{ fontSize: 'var(--font-size-13)' }}>
              {showBaseline ? 'The request the baseline sent' : 'The request ffuf sent'}
            </strong>
            {!showBaseline && detail.evidence?.request_truncated && (
              <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                first {detail.evidence.request.length} of {detail.evidence.request_total_bytes} bytes
              </span>
            )}
          </div>
          <pre className="af-a2-pre">
            {showBaseline
              ? highlightPayload(exchange?.request || '', [{ carried: true, value: baseline.canary }])
              : highlightPayload(exchange?.request || '', detail.positions)}
          </pre>

          <div className="d-flex justify-content-between align-items-baseline">
            <strong style={{ fontSize: 'var(--font-size-13)' }}>
              {showBaseline ? 'What the baseline got back' : 'The response it got back'}
            </strong>
            {exchange?.truncated && (
              <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                first {(exchange.response || '').length} of {exchange.total_bytes} bytes
              </span>
            )}
          </div>
          <pre className="af-a2-pre">{exchange?.response || ''}</pre>

          {!showBaseline && detail.evidence?.note && (
            <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
              {detail.evidence.note}
            </div>
          )}
        </div>
      )}

      <div className="d-flex flex-column gap-2">
        <strong style={{ fontSize: 'var(--font-size-13)' }}>
          {detail.evidence ? 'The step template, with the position marked' : 'The request that produced this'}
        </strong>
        {detail.request_parts ? (
          <pre className="af-a2-pre">
            {detail.request_parts.map((p, i) => {
              if (!p.injected) return <span key={i}>{p.text}</span>;
              const title = p.carried
                ? `${p.token} (${p.role}) carried this payload`
                : `${p.token} (${p.role}) held its resting value for this request`;
              return (
                <span
                  key={i}
                  title={title}
                  className={p.carried ? 'af-a2-mark' : undefined}
                  style={p.carried ? undefined : { opacity: 0.75, textDecoration: 'underline dashed' }}
                >
                  {p.text}
                </span>
              );
            })}
          </pre>
        ) : (
          <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
            {detail.request_note}
          </div>
        )}
        {detail.position_note && (
          <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--warning-text)' }}>
            {detail.position_note}
          </div>
        )}
        {detail.response_note && (
          <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
            {detail.response_note}
          </div>
        )}
      </div>

      {detail.curl && (
        <div className="d-flex flex-column gap-1">
          <div className="d-flex justify-content-between align-items-center">
            <strong style={{ fontSize: 'var(--font-size-13)' }}>Replay it</strong>
            <Button
              tier="ghost"
              size="sm"
              onClick={async () => {
                try {
                  await navigator.clipboard?.writeText(detail.curl);
                  showToast('Copied curl command', 'success');
                } catch {
                  // Ignore clipboard restrictions
                }
              }}
            >
              Copy
            </Button>
          </div>
          <pre className="af-a2-pre">{detail.curl}</pre>
        </div>
      )}

      {Array.isArray(detail.positions) && detail.positions.length > 0 && (
        <div className="d-flex flex-column gap-1">
          <strong style={{ fontSize: 'var(--font-size-13)' }}>Where the payload landed</strong>
          {detail.positions.map((p) => (
            <div key={p.token} style={{ fontSize: 'var(--font-size-12)', opacity: p.carried ? 1 : 0.7 }}>
              <code className="af-mono">{p.token}</code>{' '}
              <span style={{ color: 'var(--text-secondary)' }}>is</span> {p.where}
              <div style={{ color: 'var(--text-secondary)' }}>
                value <code className="af-mono">{p.value === '' ? '(empty)' : p.value}</code>
                {p.wordlist && p.carried ? (
                  <> from wordlist <code className="af-mono">{p.wordlist}</code></>
                ) : null}
              </div>
            </div>
          ))}
        </div>
      )}

      <dl className="af-facts">
        <dt>Status</dt>
        <dd><HttpStatusCode code={r.http_status ?? r.status} /></dd>
        <dt>Size</dt>
        <dd className="af-mono">{r.size != null ? `${r.size} bytes (${r.words ?? 0} words, ${r.lines ?? 0} lines)` : '-'}</dd>
        {r.content_type && (
          <>
            <dt>Content type</dt>
            <dd className="af-mono">{r.content_type}</dd>
          </>
        )}
        {r.redirect_location && (
          <>
            <dt>Redirect</dt>
            <dd className="af-mono">{r.redirect_location}</dd>
          </>
        )}
      </dl>

      <div className="d-flex flex-column gap-2">
        <strong style={{ fontSize: 'var(--font-size-13)' }}>Verdict</strong>
        <SegmentedControl
          ariaLabel="Finding verdict"
          value={detail.triage || 'new'}
          onChange={(state) => onTriage(detail.id, state)}
          options={[
            { value: 'interesting', label: 'Interesting' },
            { value: 'dismissed', label: 'Dismissed' },
            { value: 'new', label: 'New' },
          ]}
        />
        <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
          Dismissed findings drop out of the default list and out of the notable count.
        </div>
      </div>

      {detail.run_detail && (
        <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
          <strong>Run note:</strong> {detail.run_detail}
        </div>
      )}

      {detail.command && (
        <details>
          <summary style={{ cursor: 'pointer', fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
            The ffuf command that ran
          </summary>
          <pre className="af-a2-pre mt-2">{detail.command}</pre>
        </details>
      )}
    </div>
  );
}

export const FFUFURLResultsModal = ({ show, handleClose, activeTarget, onFindingsChanged }) => {
  const [findings, setFindings] = useState([]);
  const [total, setTotal] = useState(0);
  const [truncated, setTruncated] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [methodFilter, setMethodFilter] = useState('');
  const [stepFilter, setStepFilter] = useState('');
  const [sizeRange, setSizeRange] = useState({ min: '', max: '' });
  const [baselineFilter, setBaselineFilter] = useState('');
  const [triageFilter, setTriageFilter] = useState('');
  const [activeId, setActiveId] = useState(null);
  const [details, setDetails] = useState({});
  const [footerMeta, setFooterMeta] = useState('');

  const load = useCallback(async () => {
    if (!activeTarget) return;
    setLoading(true);
    setError('');
    try {
      const res = await fetch(
        `/api/fuzz/${activeTarget.id}/findings?tool=ffuf&limit=${PAGE_SIZE}&triage=all`
      );
      if (!res.ok) {
        setError('Could not load findings');
        return;
      }
      const data = await res.json();
      setFindings(data.findings || []);
      setTotal(typeof data.total === 'number' ? data.total : (data.findings || []).length);
      setTruncated(Boolean(data.truncated));
    } catch (err) {
      setError(`Could not load findings: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [activeTarget]);

  const loadDetail = useCallback(async (id) => {
    if (!id) return;
    try {
      const res = await fetch(`/api/fuzz/findings/${id}`);
      const data = res.ok ? await res.json() : { error: 'Could not load this finding' };
      setDetails((prev) => ({ ...prev, [id]: data }));
    } catch (err) {
      setDetails((prev) => ({ ...prev, [id]: { error: err.message } }));
    }
  }, []);

  const handleSelectRow = useCallback((row) => {
    if (!row?.id) return;
    setActiveId(row.id);
    if (!details[row.id]) loadDetail(row.id);
  }, [details, loadDetail]);

  const setTriage = useCallback(async (id, state) => {
    try {
      await fetch('/api/fuzz/findings/triage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ finding_ids: [id], triage: state }),
      });
      await loadDetail(id);
      await load();
      if (onFindingsChanged) onFindingsChanged();
    } catch (err) {
      setError(`Could not save that verdict: ${err.message}`);
    }
  }, [load, loadDetail, onFindingsChanged]);

  useEffect(() => {
    if (show) load();
  }, [show, load]);

  const tally = (values) => {
    const counts = new Map();
    values.forEach((v) => counts.set(v, (counts.get(v) || 0) + 1));
    return [...counts.entries()].sort((x, y) => y[1] - x[1]);
  };

  const statusOptions = useMemo(() => [
    { value: '', label: 'Any status' },
    ...tally(findings.map((f) => String(f.http_status || '')).filter(Boolean))
      .map(([s, n]) => ({ value: s, label: s, count: n })),
  ], [findings]);

  const methodOptions = useMemo(() => [
    { value: '', label: 'Any method' },
    ...tally(findings.map((f) => f.method).filter(Boolean))
      .map(([m, n]) => ({ value: m, label: m, count: n })),
  ], [findings]);

  const stepOptions = useMemo(() => [
    { value: '', label: 'Any step' },
    ...tally(findings.filter((f) => f.step_ordinal >= 0).map((f) => String(f.step_ordinal)))
      .map(([s, n]) => ({ value: s, label: `Step ${s}`, count: n })),
  ], [findings]);

  const baselineCounts = useMemo(() => tallyVerdicts(findings), [findings]);
  const triageCounts = useMemo(() => tallyTriage(findings), [findings]);

  const filteredFindings = useMemo(() => {
    const lo = sizeRange.min === '' ? null : Number(sizeRange.min);
    const hi = sizeRange.max === '' ? null : Number(sizeRange.max);
    return findings.filter((f) => {
      if (statusFilter && String(f.http_status) !== statusFilter) return false;
      if (methodFilter && f.method !== methodFilter) return false;
      if (stepFilter && String(f.step_ordinal) !== stepFilter) return false;
      if (triageFilter === '' && f.triage === 'dismissed') return false;
      if (triageFilter && triageFilter !== 'all' && f.triage !== triageFilter) return false;
      if (baselineFilter && (f.baseline_verdict || 'none') !== baselineFilter) return false;
      if (lo !== null && Number.isFinite(lo) && (f.response_size || 0) < lo) return false;
      if (hi !== null && Number.isFinite(hi) && (f.response_size || 0) > hi) return false;
      return true;
    });
  }, [findings, statusFilter, methodFilter, stepFilter, sizeRange, baselineFilter, triageFilter]);

  const clearFilters = () => {
    setStatusFilter('');
    setMethodFilter('');
    setStepFilter('');
    setSizeRange({ min: '', max: '' });
    setBaselineFilter('');
    setTriageFilter('');
  };

  const hasCustomFilters = Boolean(
    statusFilter || methodFilter || stepFilter || sizeRange.min !== '' || sizeRange.max !== ''
    || baselineFilter || triageFilter
  );

  const columns = useMemo(
    () => [
      {
        key: 'http_status',
        label: 'Status',
        type: 'status-code',
        accessor: (f) => (f.http_status ? Number(f.http_status) : null),
        render: (f) => (
          <div className="d-inline-flex align-items-center gap-1 flex-wrap">
            <HttpStatusCode code={f.http_status} />
            {typeof f.baseline_http_status === 'number' && (
              <span
                style={{
                  fontSize: 'var(--font-size-12)',
                  color: f.baseline_verdict === 'same' ? 'var(--text-secondary)' : 'var(--danger-text)',
                }}
                title={`baseline (rs0n) answered ${f.baseline_http_status}`}
              >
                vs {f.baseline_http_status}
              </span>
            )}
            {f.changed && (
              <span
                className="af-a2-badge is-danger"
                title={`was ${f.previous_http_status} / ${f.previous_response_size} bytes`}
              >
                was {f.previous_http_status}
              </span>
            )}
            {f.triage === 'interesting' && (
              <span className="af-a2-badge is-danger" title="marked interesting">
                interesting
              </span>
            )}
            {f.triage === 'dismissed' && (
              <span className="af-a2-badge is-muted" title="marked dismissed">
                dismissed
              </span>
            )}
          </div>
        ),
      },
      {
        key: 'method',
        label: 'Method',
        type: 'method',
        accessor: (f) => f.method || '',
      },
      {
        key: 'url',
        label: 'URL',
        type: 'url',
        accessor: (f) => f.url || '',
        searchValue: (f) => `${f.url || ''} ${payloadWords(f.payload)} ${f.payload || ''} ${f.http_status || ''}`,
      },
      {
        key: 'payload',
        label: 'Payload',
        type: 'text',
        mono: true,
        accessor: (f) => payloadWords(f.payload),
      },
      {
        key: 'response_size',
        label: 'Size',
        type: 'count',
        accessor: (f) => (f.response_size !== undefined && f.response_size !== null ? Number(f.response_size) : null),
        render: (f) => (
          <span className="af-mono">
            {f.response_size}
            {typeof f.baseline_response_size === 'number' && (
              <span
                style={{
                  marginLeft: '0.35rem',
                  fontSize: 'var(--font-size-12)',
                  color: f.baseline_verdict === 'same' ? 'var(--text-secondary)' : 'var(--danger-text)',
                }}
                title={`baseline (rs0n) returned ${f.baseline_response_size} bytes`}
              >
                vs {f.baseline_response_size}
              </span>
            )}
          </span>
        ),
      },
      {
        key: 'first_seen',
        label: 'First seen',
        type: 'timestamp',
        accessor: (f) => f.first_seen || '',
        render: (f) => (f.first_seen ? formatTimestamp(f.first_seen) : '-'),
      },
      {
        key: 'step_ordinal',
        label: 'Step',
        type: 'count',
        accessor: (f) => (f.step_ordinal >= 0 ? Number(f.step_ordinal) : null),
        render: (f) => (
          <span title={f.step_name || ''}>
            {f.step_ordinal >= 0 ? f.step_ordinal : '-'}
          </span>
        ),
      },
    ],
    []
  );

  const verdictOptions = [
    { value: '', label: 'Not dismissed' },
    { value: 'new', label: 'New', count: triageCounts.new },
    { value: 'interesting', label: 'Interesting', count: triageCounts.interesting },
    { value: 'dismissed', label: 'Dismissed', count: triageCounts.dismissed },
    { value: 'all', label: 'All', count: findings.length },
  ];

  const facets = [
    {
      key: 'status',
      label: 'Status',
      kind: 'select',
      value: statusFilter,
      onChange: setStatusFilter,
      options: statusOptions,
    },
    {
      key: 'method',
      label: 'Method',
      kind: 'select',
      value: methodFilter,
      onChange: setMethodFilter,
      options: methodOptions,
    },
    {
      key: 'baseline',
      label: 'Baseline',
      kind: 'select',
      value: baselineFilter,
      onChange: setBaselineFilter,
      options: [
        { value: '', label: 'Any baseline' },
        { value: 'differs', label: 'Differs from baseline', count: baselineCounts.differs },
        { value: 'same', label: 'Same as baseline', count: baselineCounts.same },
        { value: 'none', label: 'No baseline yet', count: baselineCounts.none },
      ],
    },
    {
      key: 'step',
      label: 'Step',
      kind: 'select',
      value: stepFilter,
      onChange: setStepFilter,
      options: stepOptions,
    },
    {
      key: 'size',
      label: 'Response size (bytes)',
      kind: 'range',
      value: sizeRange,
      onChange: setSizeRange,
      minPlaceholder: 'Min size',
      maxPlaceholder: 'Max size',
    },
  ];

  const activeFinding = useMemo(
    () => findings.find((f) => f.id === activeId) || null,
    [findings, activeId]
  );

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="xl"
      title="ffuf findings"
      lead="Fuzzing findings accumulated across runs for this target"
      headerActions={
        <Button
          tier="ghost"
          size="sm"
          icon="bi-arrow-clockwise"
          aria-label="Refresh findings"
          title="Refresh findings"
          disabled={loading}
          onClick={load}
        />
      }
      closeInFooter
      footerMeta={footerMeta || countOf(findings.length, 'findings')}
    >
      <DataTable
        tableId="ffuf-url-results"
        noun={{ one: 'finding', many: 'findings' }}
        rows={filteredFindings}
        columns={columns}
        columnCap={7}
        density="user"
        status={loading ? 'loading' : (error ? 'error' : 'ready')}
        error={error}
        onRetry={load}
        truncation={
          truncated
            ? {
                loaded: findings.length,
                total,
                message: `Loaded the newest ${formatCount(findings.length)} of ${formatCount(total)} findings. Filters apply to the loaded rows.`,
              }
            : null
        }
        rowKey={(f) => f.id}
        initialSort={[{ key: 'http_status', dir: 'asc' }]}
        activeKey={activeId}
        onActiveKeyChange={(nextKey) => {
          setActiveId(nextKey);
          if (nextKey && !details[nextKey]) loadDetail(nextKey);
        }}
        filter={{
          preset: 'triage',
          placeholder: 'Filter by URL, payload or status\u2026 (-term to exclude)',
          verdict: {
            label: 'Verdict',
            value: triageFilter,
            onChange: setTriageFilter,
            options: verdictOptions,
          },
          facets,
          hasActiveFilters: hasCustomFilters,
        }}
        hasExternalFilters={hasCustomFilters}
        onClearExternalFilters={clearFilters}
        detail={{
          render: (row, { onClose }) => (
            <DetailDrawer
              open
              onClose={onClose}
              width="34rem"
              title={`${row.method || 'GET'} ${row.url || ''}`}
              ariaLabel="ffuf finding details"
            >
              <FindingDetailBody detail={details[row.id]} onTriage={setTriage} />
            </DetailDrawer>
          ),
        }}
        copyAccessor={(f) => f.url}
        exportFilename="ffuf-findings"
        onFooterMetaChange={setFooterMeta}
        empty={{
          title: 'No ffuf findings yet',
          description: 'Build a scan flow in Configure, then start a scan. Findings accumulate across runs.',
        }}
      />
    </AppModal>
  );
};

export default FFUFURLResultsModal;
