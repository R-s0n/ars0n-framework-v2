import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Callout,
  DataTable,
  DetailDrawer,
  HttpStatusCode,
} from '../components/ui';
import {
  reflectionBadge,
  vectorGrade,
  survivedMarkup,
  reflectionStatusRank,
  probeAsVector,
  GRADE_ORDER,
  GRADE_LABEL,
  REFLECTION_BADGE,
  REFLECTION_STATUS_RANK,
} from '../data/reflectionGrades';

export { probeAsVector };

export const probeGrade = (p) => vectorGrade(probeAsVector(p));

export const byProbeInterest = (a, b) => {
  const ra = reflectionStatusRank(a && a.status);
  const rb = reflectionStatusRank(b && b.status);
  if (ra !== rb) return ra - rb;
  const gi = (p) => {
    const i = GRADE_ORDER.indexOf(probeGrade(p));
    return i === -1 ? GRADE_ORDER.length : i;
  };
  return gi(a) - gi(b);
};

export const sortProbes = (rows) => (rows || []).slice().sort(byProbeInterest);

export const NOT_MEASURED_NOTE = {
  reflected_in_location: 'The answer was a redirect without a page, so there was no markup to look at.',
  blocked: 'The probe was rejected before it reached the application, so there is no response '
    + 'body to have measured. Unknown, not clean.',
  error: 'The probe never completed, so there is no response body to have measured. Unknown, '
    + 'not clean.',
  needs_browser: 'A fragment never leaves the browser, so an HTTP probe had nothing to measure. '
    + 'domdig is the tool that can answer this.',
  is_credential: 'Nothing was sent: this input is the credential for this host, and a canary '
    + 'there throws the session away rather than testing the input.',
  probe_refused: 'Nothing was sent: the probe declined this request. The row detail says why.',
  not_probed: 'Nothing was sent. This input has never been probed.',
};

export const MEASURED_STATUSES = [
  'reflected_raw', 'reflected_observed', 'reflected_encoded', 'not_reflected',
];

export const survivedSummary = (survived, status) => {
  const s = String(status || 'not_probed');
  const recorded = Array.isArray(survived)
    ? survived.filter((c) => typeof c === 'string' && c !== '') : null;

  if (!MEASURED_STATUSES.includes(s) && !(recorded && recorded.length)) {
    return {
      chars: [], markup: false, weak: false, measured: false,
      note: NOT_MEASURED_NOTE[s] || 'No response body was measured for this input, so nothing '
        + 'here is a statement about the target.',
    };
  }
  if (!Array.isArray(survived)) {
    return {
      chars: [], markup: true, weak: false, measured: true,
      note: 'Not recorded. Counted as markup, the same way the grade counts it.',
    };
  }
  const chars = recorded;
  if (chars.length === 0) {
    return {
      chars: [], markup: false, weak: false, measured: true,
      note: s === 'reflected_observed'
        ? 'The value was found in a stored response. No dangerous character was in it to come '
          + 'back unencoded, because the crawl never sent one.'
        : 'The probe was sent and nothing came back unencoded.',
    };
  }
  if (survivedMarkup(chars)) {
    return {
      chars, markup: true, weak: false, measured: true,
      note: 'An angle bracket survived. That is the character that opens a tag.',
    };
  }
  return {
    chars, markup: false, weak: true, measured: true,
    note: 'No angle bracket. A lone quote is what JSON escaping always returns, and it cannot open '
      + 'a tag. It still matters for breaking out of an attribute or a JS string.',
  };
};

export const EVIDENCE_SOURCE = {
  passive: {
    label: 'stored',
    why: 'Read out of a request and response the crawl had already stored. No traffic was sent for '
      + 'this row, and the value is one the crawl happened to send, so no dangerous character was '
      + 'ever tested. It proves the input is echoed and nothing about the encoding.',
  },
  active: {
    label: 'probe',
    why: 'A canary this framework generated was sent to the target, and this is what came back. The '
      + 'characters in Survived are the ones that really made the round trip.',
  },
};

export const evidenceSource = (s) => EVIDENCE_SOURCE[String(s || 'active')] || EVIDENCE_SOURCE.active;

export const filterProbes = (rows, f) => {
  const q = f || {};
  const term = String(q.search || '').trim().toLowerCase();
  return (rows || []).filter((p) => {
    if (q.grade && probeGrade(p) !== q.grade) return false;
    if (q.status && (p.status || 'not_probed') !== q.status) return false;
    if (q.point && (p.insertion_point || '') !== q.point) return false;
    if (q.source && (p.evidence_source || 'active') !== q.source) return false;
    if (!term) return true;
    return `${p.domain || ''}${p.path || ''}${p.parameter || ''}${p.method || ''}`
      .toLowerCase().includes(term);
  });
};

export const summarise = (rows) => {
  const grades = {};
  GRADE_ORDER.forEach((g) => { grades[g] = 0; });
  const statuses = {};
  const notKnownStatuses = {};
  (rows || []).forEach((p) => {
    const g = probeGrade(p);
    grades[g] = (grades[g] || 0) + 1;
    const s = p.status || 'not_probed';
    statuses[s] = (statuses[s] || 0) + 1;
    if (g === 'xss_unknown') notKnownStatuses[s] = (notKnownStatuses[s] || 0) + 1;
  });
  return {
    total: (rows || []).length,
    grades,
    statuses,
    notKnown: grades.xss_unknown || 0,
    notKnownBreakdown: Object.entries(notKnownStatuses)
      .sort((a, b) => reflectionStatusRank(a[0]) - reflectionStatusRank(b[0])),
  };
};

export const MAX_ROWS = 300;

function GradeBadge({ probe }) {
  const b = reflectionBadge(probeAsVector(probe));
  return (
    <span
      data-reflection-badge="true"
      title={b.why}
      style={{
        display: 'inline-block',
        fontSize: 'var(--font-size-12)',
        lineHeight: 1.4,
        padding: '1px 6px',
        borderRadius: 'var(--radius-sm)',
        border: `1px solid ${b.border}`,
        background: b.background,
        color: b.color,
        whiteSpace: 'nowrap',
      }}
    >
      {b.label}
    </span>
  );
}

function ReflectionResultsPanel({ activeTarget }) {
  const [probes, setProbes] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  const [grade, setGrade] = useState('');
  const [status, setStatus] = useState('');
  const [point, setPoint] = useState('');
  const [source, setSource] = useState('');
  const [activeKey, setActiveKey] = useState(null);

  const load = useCallback(async () => {
    if (!activeTarget) return;
    setLoading(true);
    setError('');
    try {
      const res = await fetch(`/api/attack-vectors/${activeTarget.id}/reflection-probe/results`);
      if (!res.ok) {
        setError('Could not load reflection probe results.');
        return;
      }
      const data = await res.json();
      setProbes(data.probes || []);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [activeTarget]);

  useEffect(() => {
    load();
  }, [load]);

  const total = useMemo(() => summarise(probes), [probes]);
  const shownAll = useMemo(
    () => sortProbes(filterProbes(probes, { search, grade, status, point, source })),
    [probes, search, grade, status, point, source]
  );
  const shown = useMemo(
    () =>
      shownAll.slice(0, MAX_ROWS).map((p, i) => ({
        ...p,
        __key: `${p.vector_id || 'v'}-${p.insertion_point || ''}-${p.parameter || ''}-${i}`,
      })),
    [shownAll]
  );

  const tally = (values) => {
    const c = new Map();
    values.forEach((v) => c.set(v, (c.get(v) || 0) + 1));
    return [...c.entries()];
  };

  const pointOptions = useMemo(
    () => [
      { value: '', label: 'Any insertion point' },
      ...tally(probes.map((p) => p.insertion_point || ''))
        .sort((a, b) => b[1] - a[1])
        .map(([p, n]) => ({ value: p, label: p || 'unknown', count: n })),
    ],
    [probes]
  );

  const sentCount = useMemo(
    () => probes.filter((p) => (p.evidence_source || 'active') === 'active').length,
    [probes]
  );

  const gradeChips = useMemo(
    () =>
      GRADE_ORDER.map((g) => ({
        key: g,
        label: GRADE_LABEL[g] || g,
        count: total.grades[g] || 0,
        pressed: grade === g,
        onToggle: () => setGrade((prev) => (prev === g ? '' : g)),
      })).filter((c) => c.count > 0),
    [total.grades, grade]
  );

  const statusOptions = useMemo(
    () => [
      { value: '', label: 'Any probe result' },
      ...REFLECTION_STATUS_RANK
        .map((s) => ({ value: s, label: (REFLECTION_BADGE[s] || {}).label || s, count: total.statuses[s] || 0 }))
        .filter((o) => o.count > 0),
    ],
    [total.statuses]
  );

  const columns = useMemo(
    () => [
      {
        key: 'grade',
        label: 'Grade',
        type: 'text',
        sortable: false,
        accessor: (p) => reflectionBadge(probeAsVector(p)).label,
        render: (p) => <GradeBadge probe={p} />,
      },
      {
        key: 'input',
        label: 'Input',
        type: 'text',
        sortable: false,
        accessor: (p) => p.parameter || (p.insertion_point === 'path' ? 'path segment' : 'value'),
        render: (p) => (
          <span>
            <code>{p.parameter || (p.insertion_point === 'path' ? 'path segment' : 'value')}</code>{' '}
            <span style={{ color: 'var(--text-secondary)', fontSize: 'var(--font-size-12)' }}>
              {p.insertion_point}
            </span>
          </span>
        ),
      },
      {
        key: 'where',
        label: 'Where',
        type: 'url',
        sortable: false,
        accessor: (p) => `${p.method || ''} ${p.domain || ''}${p.path || ''}${p.fragment ? `#${p.fragment}` : ''}`,
      },
      {
        key: 'survived',
        label: 'Survived',
        type: 'text',
        sortable: false,
        accessor: (p) => survivedSummary(p.survived, p.status).chars.join(' '),
        cellProps: (p) => {
          const surv = survivedSummary(p.survived, p.status);
          return {
            title: surv.note,
            style: { color: surv.markup ? 'var(--severity-critical)' : 'var(--text-secondary)' },
          };
        },
        render: (p) => {
          const surv = survivedSummary(p.survived, p.status);
          return (
            <span>
              <code style={{ color: 'inherit' }}>{surv.chars.join(' ') || '-'}</code>
              {surv.markup && surv.chars.length > 0 && (
                <span className="ms-1" style={{ fontSize: 'var(--font-size-12)' }}>opens a tag</span>
              )}
              {surv.weak && (
                <span className="ms-1" style={{ fontSize: 'var(--font-size-12)' }}>quotes only</span>
              )}
            </span>
          );
        },
      },
      {
        key: 'how',
        label: 'How',
        type: 'text',
        sortable: false,
        accessor: (p) => evidenceSource(p.evidence_source).label,
        cellProps: (p) => ({ title: evidenceSource(p.evidence_source).why }),
        render: (p) => evidenceSource(p.evidence_source).label,
      },
      {
        key: 'answered',
        label: 'Answered',
        type: 'text',
        sortable: false,
        accessor: (p) => `${p.http_status || ''} ${String(p.content_type || '').split(';')[0] || '-'}`,
        render: (p) => (
          <span style={{ color: 'var(--text-secondary)' }}>
            {p.http_status ? <><HttpStatusCode code={p.http_status} />{' '}</> : null}
            {String(p.content_type || '').split(';')[0] || '-'}
            {p.auth_applied && (
              <span
                className="ms-1"
                style={{ fontSize: 'var(--font-size-12)' }}
                title="The probe carried this target session, so the response is what a logged-in user sees."
              >
                authed
              </span>
            )}
          </span>
        ),
      },
    ],
    []
  );

  const activeProbe = useMemo(
    () => shown.find((p) => p.__key === activeKey) || null,
    [shown, activeKey]
  );

  return (
    <div className="d-flex flex-column gap-3">
      {probes.length > 0 && (
        <div className="af-a2-strip">
          <span style={{ color: 'var(--text-secondary)' }}>
            Showing {shown.length}
            {shownAll.length > shown.length ? ` of ${shownAll.length} matching` : ''}
            {` \u00b7 ${total.total} input${total.total === 1 ? '' : 's'} probed`}
          </span>
          <span style={{ color: 'var(--severity-high)', fontWeight: 'var(--font-weight-semibold)' }}>
            {`${total.notKnown} not known`}
            {total.notKnownBreakdown.length > 0 &&
              ` (${total.notKnownBreakdown
                .map(([s, n]) => `${((REFLECTION_BADGE[s] || {}).label || s).toLowerCase()} ${n}`)
                .join(', ')})`}
          </span>
        </div>
      )}

      <DataTable
        tableId="reflection-probe-results"
        noun={{ one: 'probe row', many: 'probe rows' }}
        rows={shown}
        columns={columns}
        columnCap={6}
        density="user"
        status={loading ? 'loading' : (error ? 'error' : 'ready')}
        error={error}
        onRetry={load}
        rowKey={(p) => p.__key}
        activeKey={activeKey}
        onActiveKeyChange={setActiveKey}
        filter={
          probes.length > 0
            ? {
                preset: 'triage',
                query: search,
                onQueryChange: setSearch,
                placeholder: 'Search host, path or parameter\u2026',
                chips: gradeChips,
                facets: [
                  { key: 'status', label: 'Probe result', kind: 'select', value: status, onChange: setStatus, options: statusOptions },
                  { key: 'point', label: 'Insertion point', kind: 'select', value: point, onChange: setPoint, options: pointOptions },
                  {
                    key: 'source',
                    label: 'Sent or stored',
                    kind: 'select',
                    value: source,
                    onChange: setSource,
                    options: [
                      { value: '', label: 'Sent or stored' },
                      { value: 'active', label: 'From a probe sent', count: sentCount },
                      { value: 'passive', label: 'From stored traffic', count: probes.length - sentCount },
                    ],
                  },
                ],
                hasActiveFilters: Boolean(search || grade || status || point || source),
              }
            : false
        }
        hasExternalFilters={Boolean(search || grade || status || point || source)}
        onClearExternalFilters={() => {
          setSearch('');
          setGrade('');
          setStatus('');
          setPoint('');
          setSource('');
        }}
        detail={{
          render: (row, { onClose }) => {
            const surv = survivedSummary(row.survived, row.status);
            return (
              <DetailDrawer
                open
                onClose={onClose}
                title={row.parameter || row.insertion_point || 'Probe row'}
                tone={<GradeBadge probe={row} />}
                facts={[
                  { label: 'Where', value: `${row.method || ''} ${row.domain || ''}${row.path || ''}`, mono: true },
                  { label: 'Insertion point', value: row.insertion_point || '-', mono: true },
                  { label: 'How', value: evidenceSource(row.evidence_source).label },
                  { label: 'HTTP status', value: <HttpStatusCode code={row.http_status} /> },
                  { label: 'Content type', value: String(row.content_type || '').split(';')[0] || '-', mono: true },
                  { label: 'Canary', value: row.canary || '-', mono: true },
                ]}
              >
                <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                  {surv.note}
                </div>
                {row.detail && (
                  <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)' }}>
                    {row.detail}
                  </div>
                )}
                {row.probe_url && (
                  <code className="af-mono" style={{ fontSize: 'var(--font-size-12)', overflowWrap: 'anywhere' }}>
                    {row.probe_url}
                  </code>
                )}
                {row.evidence ? (
                  <pre className="af-a2-pre">{row.evidence}</pre>
                ) : (
                  <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                    No response snippet was kept for this row.
                  </div>
                )}
                <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-tertiary)' }}>
                  {row.probed_at || 'never probed'}
                </div>
              </DetailDrawer>
            );
          },
        }}
        empty={{
          title: 'No reflection probe rows yet',
          description: 'Run Investigate on the Consolidate Attack Vectors card to find out what each input does with a canary.',
        }}
      />

      {shownAll.length > shown.length && (
        <Callout tone="info" compact>
          {shownAll.length - shown.length} more rows match. Narrow the filters to see them.
        </Callout>
      )}
    </div>
  );
}

export default ReflectionResultsPanel;
