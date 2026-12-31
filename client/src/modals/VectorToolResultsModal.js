import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  MetricGrid,
  OlderRunNote,
  SegmentedControl,
  StatusPill,
  Tabs,
  showToast,
  standardRowActions,
} from '../components/ui';
import { unprovenRun } from '../scan/unprovenRun';
import { countOf, formatCount } from '../utils/formatters';

const KIND_STYLE = {
  V: {
    bg: 'danger',
    tone: 'danger',
    label: 'Reached executable position',
    detail: 'The payload landed somewhere it could execute. Nothing was observed executing it.',
  },
  A: {
    bg: 'warning',
    tone: 'warning',
    label: 'Source to sink in JS',
    detail: 'A data flow was traced from an attacker-controlled source to a dangerous sink.',
  },
  R: {
    bg: 'secondary',
    tone: 'muted',
    label: 'Reflected only',
    detail: 'The input came back unencoded. That is not by itself an injection.',
  },
  I: {
    bg: 'dark',
    tone: 'muted',
    label: 'Informational',
    detail: 'Recorded as context. Not a claim that anything is exploitable.',
  },
};

const KIND_DETAIL_BY_NAME = {
  'boolean-based blind': {
    bg: 'danger',
    tone: 'danger',
    detail: 'The tool changed a true/false condition and the response changed with it.',
  },
  'time-based blind': {
    bg: 'danger',
    tone: 'danger',
    detail: 'The tool made the database pause and the response time followed.',
  },
  'union-based': { bg: 'danger', tone: 'danger', detail: 'The tool read data back through an appended UNION query.' },
  'error-based': { bg: 'danger', tone: 'danger', detail: 'The tool read data back out of a database error message.' },
  'stacked-queries': { bg: 'danger', tone: 'danger', detail: 'A second statement was accepted after the first.' },
  'error-signature': {
    bg: 'warning',
    tone: 'warning',
    detail: 'A database error appeared. That is a lead to confirm, not a confirmed injection.',
  },
};

export const kindPresentation = (kind) => {
  const raw = String(kind == null ? '' : kind).trim();
  if (!raw) return { bg: 'secondary', tone: 'muted', label: 'Unclassified', detail: '', code: '' };

  const known = KIND_STYLE[raw];
  if (known) return { ...known, code: raw };

  const byName = KIND_DETAIL_BY_NAME[raw.toLowerCase()];
  return {
    bg: (byName && byName.bg) || 'secondary',
    tone: (byName && byName.tone) || 'muted',
    label: raw,
    detail: (byName && byName.detail) || '',
    code: '',
  };
};

const TRIAGE_ORDER = ['new', 'interesting', 'dismissed'];
const RECONSTRUCTED_BANNER = '#### RECONSTRUCTED REQUEST, NOT CAPTURED BYTES ####';

export const stripReconstructedBanner = (raw) => {
  const text = typeof raw === 'string' ? raw : '';
  if (!text.replace(/^[\s]+/, '').startsWith(RECONSTRUCTED_BANNER)) return text;
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    if (i === 0 || lines[i].startsWith('#')) continue;
    return lines.slice(i).join('\n');
  }
  return '';
};

export const originOf = (url) => {
  try {
    return new URL(String(url)).origin;
  } catch {
    return '';
  }
};

function SendToReplayButton({ finding, onSend }) {
  if (!onSend) return null;
  const bytes = stripReconstructedBanner(finding.raw_request);
  if (bytes.trim() === '') return null;
  const composed = finding.raw_request_origin === 'reconstructed';
  return (
    <Button
      tier="secondary"
      size="sm"
      icon="bi-arrow-repeat"
      onClick={(e) => {
        e.stopPropagation();
        onSend({
          raw_request: bytes,
          base_url: originOf(finding.url),
          label: `${finding.tool || 'a tool'} finding`,
        });
      }}
      title={
        composed
          ? 'Opens this request in Replay. The framework built it from the finding, so it is not a recording. Nothing is sent until you press Replay.'
          : 'Loads the bytes the scanner sent into the repeater, ready to send. Nothing is sent until you press Replay.'
      }
    >
      Send to Replay
    </Button>
  );
}

function VectorToolResultsModal({
  show,
  handleClose,
  activeTarget,
  tool,
  category,
  run = null,
  onSendToRepeater,
}) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [findings, setFindings] = useState([]);
  const [skipped, setSkipped] = useState([]);
  const [untested, setUntested] = useState([]);
  const [traces, setTraces] = useState([]);
  const [scan, setScan] = useState(null);
  const [canary, setCanary] = useState(null);
  const [openTraces, setOpenTraces] = useState({});
  const [status, setStatus] = useState(null);
  const [tab, setTab] = useState('findings');
  const [pointFilter, setPointFilter] = useState('');
  const [kindFilter, setKindFilter] = useState('');
  const [triageFilter, setTriageFilter] = useState('');
  const [footerMeta, setFooterMeta] = useState('');

  const toolKey = tool?.key;
  // The run whose findings are counted. Without one, the server takes the newest.
  const runId = run?.scan_id || run?.id || '';

  const load = useCallback(async () => {
    if (!activeTarget || !toolKey) return;
    setLoading(true);
    setError('');
    try {
      const [resultsRes, statusRes] = await Promise.all([
        fetch(`/api/${category}/${activeTarget.id}/${toolKey}/results${runId ? `?scan_id=${runId}` : ''}`),
        fetch(`/api/${category}/${activeTarget.id}/${toolKey}/status`),
      ]);
      if (!resultsRes.ok) {
        setError('Could not load these results.');
        return;
      }
      const data = await resultsRes.json();
      setFindings(data.findings || []);
      setSkipped(data.skipped || []);
      setUntested(data.untested || []);
      setTraces(data.traces || []);
      setScan(data.scan || null);
      setCanary(data.canary || null);
      if (statusRes.ok) setStatus(await statusRes.json());
    } catch (err) {
      setError(`Could not load these results: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [activeTarget, toolKey, category, runId]);

  useEffect(() => {
    if (show) load();
  }, [show, load]);

  const sendToRepeater = useMemo(
    () => (onSendToRepeater ? (payload) => onSendToRepeater(payload) : null),
    [onSendToRepeater]
  );

  const setTriage = useCallback(async (id, triage) => {
    setFindings((prev) => prev.map((f) => (f.id === id ? { ...f, triage } : f)));
    try {
      const res = await fetch(`/api/${category}/finding/${id}/triage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ triage }),
      });
      if (!res.ok) await load();
    } catch {
      await load();
    }
  }, [category, load]);

  const pointOptions = useMemo(() => {
    const counts = new Map();
    for (const f of findings) {
      if (f.insertion_point) counts.set(f.insertion_point, (counts.get(f.insertion_point) || 0) + 1);
    }
    return [
      { value: '', label: 'All insertion points' },
      ...[...counts.entries()]
        .sort((a, b) => a[0].localeCompare(b[0]))
        .map(([p, c]) => ({ value: p, label: p, count: c })),
    ];
  }, [findings]);

  const kindOptions = useMemo(() => {
    const counts = new Map();
    for (const f of findings) {
      if (f.kind) counts.set(f.kind, (counts.get(f.kind) || 0) + 1);
    }
    return [
      { value: '', label: 'All confidence classes' },
      ...[...counts.entries()]
        .sort((a, b) => a[0].localeCompare(b[0]))
        .map(([k, c]) => ({ value: k, label: kindPresentation(k).label, count: c })),
    ];
  }, [findings]);

  const triageCounts = useMemo(() => {
    const counts = { new: 0, interesting: 0, dismissed: 0 };
    for (const f of findings) {
      const t = f.triage || 'new';
      counts[t] = (counts[t] || 0) + 1;
    }
    return counts;
  }, [findings]);

  const shownFindings = useMemo(
    () =>
      findings.filter(
        (f) =>
          (!pointFilter || f.insertion_point === pointFilter) &&
          (!kindFilter || f.kind === kindFilter) &&
          (!triageFilter || (f.triage || 'new') === triageFilter)
      ),
    [findings, pointFilter, kindFilter, triageFilter]
  );

  const findingColumns = useMemo(
    () => [
      {
        key: 'kind',
        label: 'Confidence',
        type: 'text',
        accessor: (f) => kindPresentation(f.kind).label,
        render: (f) => {
          const p = kindPresentation(f.kind);
          return (
            <div className="d-flex flex-column gap-1">
              <span className={`af-a2-badge is-${p.tone}`} title={p.detail || undefined}>
                {p.label}{p.code ? ` (${p.code})` : ''}
              </span>
              {f.kind_label && f.kind_label !== p.label && (
                <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                  {f.kind_label}
                </span>
              )}
            </div>
          );
        },
      },
      {
        key: 'insertion_point',
        label: 'Insertion point',
        type: 'text',
        mono: true,
        accessor: (f) => f.insertion_point || '',
        render: (f) => (
          <span className="af-a2-badge is-muted">{f.insertion_point || '-'}</span>
        ),
      },
      {
        key: 'param',
        label: 'Parameter',
        type: 'text',
        mono: true,
        accessor: (f) => f.param || '',
      },
      {
        key: 'vector',
        label: 'Target',
        type: 'url',
        accessor: (f) => `${f.method || 'GET'} ${f.domain || ''}${f.vector_path || f.url || ''}`,
        searchValue: (f) => `${f.kind_label || ''} ${f.param || ''} ${f.url || ''} ${f.domain || ''} ${f.vector_path || ''} ${f.payload || ''} ${f.evidence || ''}`,
      },
      {
        key: 'triage',
        label: 'Verdict',
        type: 'text',
        accessor: (f) => f.triage || 'new',
        render: (f) => {
          const t = f.triage || 'new';
          return (
            <span className={`af-a2-badge is-${t === 'interesting' ? 'warning' : 'muted'}`}>
              {t}
            </span>
          );
        },
      },
      {
        key: 'exchange',
        label: 'Exchange',
        type: 'text',
        sortable: false,
        accessor: (f) => {
          if (!f.raw_request) return 'none';
          return f.raw_request_origin === 'reconstructed' ? 'composed' : 'captured';
        },
        render: (f) => {
          const hasBytes = stripReconstructedBanner(f.raw_request).trim() !== '';
          if (!f.raw_request && !f.raw_response) {
            return (
              <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                No raw exchange was captured for this finding.
              </span>
            );
          }
          if (hasBytes && sendToRepeater) {
            return <SendToReplayButton finding={f} onSend={sendToRepeater} />;
          }
          return (
            <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
              {f.raw_request_origin === 'reconstructed' ? 'Composed request' : 'Captured'}
            </span>
          );
        },
      },
    ],
    [sendToRepeater]
  );

  const findingDetail = useMemo(
    () => ({
      ariaLabel: 'Finding details',
      render: (f) => {
        const p = kindPresentation(f.kind);
        const triage = f.triage || 'new';
        const reproduction = f.reproduction || {};
        const reproSteps = Array.isArray(reproduction.steps) ? reproduction.steps : [];
        const facts = [
          { label: 'Confidence class', value: `${p.label}${p.code ? ` (${p.code})` : ''}` },
          ...(f.severity
            ? [{ label: 'Tool severity', value: `${f.severity} (${tool?.name || f.tool || 'Tool'} rating)` }]
            : []),
          { label: 'Insertion point', value: f.insertion_point || '-', mono: true },
          { label: 'Parameter', value: f.param || '-', mono: true },
          { label: 'Endpoint', value: `${f.method || 'GET'} ${f.url || `${f.domain || ''}${f.vector_path || ''}`}`, mono: true },
          { label: 'Verdict', value: triage },
        ];

        const sections = [];
        if (f.payload) {
          sections.push({ key: 'payload', type: 'code', title: 'Payload', content: String(f.payload) });
        }
        if (f.evidence) {
          sections.push({ key: 'evidence', type: 'markdown', title: 'Evidence', content: String(f.evidence) });
        }
        if (f.explain && f.explain.title) {
          const explainEntries = [
            f.explain.what_it_proved && { label: 'What this proved', value: f.explain.what_it_proved },
            f.explain.what_it_did_not_prove && { label: 'What it did not prove', value: f.explain.what_it_did_not_prove },
            f.explain.why_it_matters && { label: 'Why it matters', value: f.explain.why_it_matters },
            f.explain.false_positive_looks_like && { label: 'False positive shape', value: f.explain.false_positive_looks_like },
            f.explain.severity_note && { label: 'Severity note', value: f.explain.severity_note },
          ].filter(Boolean);
          if (explainEntries.length > 0) {
            sections.push({
              key: 'explain',
              type: 'key-value',
              title: f.explain.title,
              content: explainEntries,
            });
          }
          // Only for a tool without concrete steps. Both lists together say the same thing twice.
          if (reproSteps.length === 0 && f.explain.validation_steps?.length > 0) {
            sections.push({
              key: 'validation-steps',
              type: 'markdown',
              title: 'How to validate this kind of finding',
              content: f.explain.validation_steps.map((s) => `- ${s}`).join('\n'),
            });
          }
          if (f.explain.references?.length > 0) {
            sections.push({ key: 'references', type: 'url-list', title: 'References', content: f.explain.references });
          }
        }
        if (reproduction.curl || reproduction.raw_request || reproduction.url) {
          if (reproduction.caveat) {
            sections.push({ key: 'repro-caveat', type: 'markdown', title: 'Caveat', content: reproduction.caveat });
          }
          if (reproduction.url) {
            sections.push({ key: 'repro-url', type: 'code', title: 'Reproduce (URL)', content: reproduction.url });
          }
          if (reproduction.curl) {
            sections.push({ key: 'repro-curl', type: 'code', title: 'Reproduce (curl)', content: reproduction.curl });
          }
          if (reproSteps.length > 0) {
            sections.push({
              key: 'repro-steps',
              type: 'markdown',
              title: 'Step by step',
              content: reproSteps.map((s) => `- ${s}`).join('\n'),
            });
          }
        }
        const request = f.raw_request || reproduction.raw_request;
        if (request) {
          const stripped = stripReconstructedBanner(request);
          sections.push({
            key: 'request',
            type: 'http-request',
            title: f.raw_request ? 'Request' : 'Request (composed, not captured)',
            content: String(request),
            curl: reproduction.curl || undefined,
            onSendToReplay:
              sendToRepeater && stripped.trim()
                ? () =>
                    sendToRepeater({
                      raw_request: stripped,
                      base_url: originOf(f.url || reproduction.url),
                      label: `${f.tool || 'a tool'} finding`,
                    })
                : undefined,
          });
        }
        if (f.raw_response) {
          sections.push({
            key: 'response',
            type: 'http-response',
            title: 'Response',
            content: String(f.raw_response),
          });
        }
        if (!f.raw_request && !f.raw_response) {
          sections.push({
            key: 'no-exchange',
            type: 'markdown',
            title: 'Captured exchange',
            content: 'No raw exchange was captured for this finding.',
          });
        }

        const allFields = [
          { label: 'Kind label', value: f.kind_label },
          { label: 'Confidence', value: f.confidence },
          { label: 'Detection method', value: f.detection_method },
          { label: 'Inject type', value: f.inject_type },
          { label: 'Request origin', value: f.raw_request_origin },
          { label: 'URL', value: f.url },
        ].filter((item) => item.value);

        return {
          title: f.kind_label || p.label,
          actions: /^https?:\/\//i.test(reproduction.url || '') ? (
            <a
              href={reproduction.url}
              target="_blank"
              rel="noopener noreferrer"
              className="af-ui-btn af-ui-btn--ghost af-ui-btn--sm"
            >
              Open in browser
            </a>
          ) : null,
          facts,
          sections,
          allFields,
          footer: (
            <SegmentedControl
              ariaLabel="Finding verdict"
              value={triage}
              onChange={(val) => setTriage(f.id, val)}
              options={TRIAGE_ORDER.map((t) => ({ value: t, label: t }))}
            />
          ),
        };
      },
    }),
    [tool, sendToRepeater, setTriage]
  );

  const skippedColumns = useMemo(
    () => [
      { key: 'insertion_point', label: 'Insertion point', type: 'text', mono: true, accessor: (r) => r.insertion_point || '' },
      { key: 'method', label: 'Method', type: 'method', accessor: (r) => r.method || '' },
      { key: 'endpoint', label: 'Endpoint', type: 'url', accessor: (r) => `${r.domain || ''}${r.path || ''}` },
      { key: 'reason', label: 'Reason', type: 'text', wrap: true, accessor: (r) => r.reason || 'No reason recorded.' },
    ],
    []
  );

  const untestedColumns = useMemo(
    () => [
      { key: 'method', label: 'Method', type: 'method', accessor: (r) => r.method || '' },
      { key: 'endpoint', label: 'Endpoint', type: 'url', accessor: (r) => `${r.domain || ''}${r.path || ''}` },
      { key: 'insertion_point', label: 'Insertion point', type: 'text', mono: true, accessor: (r) => r.insertion_point || '' },
      { key: 'reason', label: 'Reason', type: 'text', wrap: true, accessor: (r) => r.reason || '' },
    ],
    []
  );

  const traceColumns = useMemo(
    () => [
      {
        key: 'exit_detail',
        label: 'Exit',
        type: 'text',
        accessor: (t) => (t.timed_out ? 'timed out' : (t.exit_detail || 'exited').split(',')[0]),
        render: (t) => {
          const ok = t.exit_detail && t.exit_detail.startsWith('0') && !t.timed_out;
          return (
            <span className={`af-a2-badge is-${ok ? 'muted' : 'warning'}`}>
              {t.timed_out ? 'timed out' : (t.exit_detail || 'exited').split(',')[0]}
            </span>
          );
        },
      },
      { key: 'target_url', label: 'Target URL', type: 'url', accessor: (t) => t.target_url || '' },
      { key: 'duration_ms', label: 'Duration', type: 'duration', accessor: (t) => t.duration_ms ?? null },
      { key: 'stdout_bytes', label: 'Output', type: 'bytes', accessor: (t) => t.stdout_bytes ?? null },
    ],
    []
  );

  const eligibility = status?.eligibility;
  const newest = status?.scan;
  const shownRun = scan && newest && scan.id !== newest.scan_id ? { ...scan, newerRun: newest } : newest;
  const unproven = unprovenRun(shownRun);

  const tabs = [
    { key: 'findings', label: 'Findings', count: findings.length },
    { key: 'skipped', label: 'Not tested', count: skipped.length },
    ...(untested.length > 0 ? [{ key: 'untested', label: 'Unknown', count: untested.length }] : []),
    { key: 'traces', label: 'What ran', count: traces.length },
  ];

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      size="xl"
      title={`${tool?.name || 'Tool'} results`}
      lead="Findings, skipped vectors, and command traces for this attack tool"
      status={shownRun?.status
        ? <StatusPill status={unproven?.status || shownRun.status} label={unproven?.label} />
        : null}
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
      tabs={<Tabs tabs={tabs} active={tab} onChange={setTab} />}
      tools={
        eligibility ? (
          <MetricGrid
            metrics={[
              { label: 'Findings', value: formatCount(findings.length) },
              {
                label: 'vectors tested',
                value: `${formatCount(scan?.verdict === 'nothing_tested' ? 0 : eligibility.eligible)} / ${formatCount(eligibility.total)}`,
              },
              ...(skipped.length > 0 ? [{ label: 'never tested', value: formatCount(skipped.length), tone: 'warning' }] : []),
              ...(untested.length > 0 ? [{ label: 'unknown', value: formatCount(untested.length), tone: 'danger' }] : []),
            ]}
          />
        ) : null
      }
      closeInFooter
      footerMeta={footerMeta || countOf(findings.length, 'findings')}
    >
      <div className="d-flex flex-column gap-3">
        <OlderRunNote run={shownRun} />
        {canary && (
          <Callout tone={canary.fired ? 'success' : 'warning'} compact>
            <strong>{canary.fired ? 'Self test passed' : 'No self test result'}:</strong> {canary.meaning}
            {canary.hit_count > 0 && (
              <> The findings below do not include {countOf(canary.hit_count, 'hits')} on the test page {canary.host}.</>
            )}
          </Callout>
        )}

        {scan && scan.verdict === 'unverified' && (
          <Callout tone="danger" title="The results of this scan are not confirmed">
            {scan.error ||
              `${countOf(untested.length, 'vectors')} not fully tested, so they can still have a problem.`}
          </Callout>
        )}

        {scan && scan.verdict === 'nothing_tested' && (
          <Callout tone="warning" title="Nothing tested">
            {scan.verdict_reason} No findings here does not mean the target is safe.
          </Callout>
        )}

        {scan && scan.verdict === 'clean' && findings.length === 0 && (
          <Callout tone="success" compact>
            This scan tested all its vectors and found nothing. The Not tested tab lists the vectors this tool cannot test.
          </Callout>
        )}

        {scan?.rate_advice && <Callout tone="info" compact>{scan.rate_advice}</Callout>}

        {tab === 'findings' && (
          <DataTable
            tableId={`vector-results-${toolKey || 'tool'}`}
            noun={{ one: 'finding', many: 'findings' }}
            rows={shownFindings}
            columns={findingColumns}
            columnCap={6}
            density="user"
            status={loading ? 'loading' : (error ? 'error' : 'ready')}
            error={error}
            onRetry={load}
            rowKey={(f) => f.id}
            filter={{
              preset: 'triage',
              placeholder: 'Filter findings, parameters, URLs or payloads\u2026 (-term to exclude)',
              verdict: {
                label: 'Verdict',
                value: triageFilter,
                onChange: setTriageFilter,
                options: [
                  { value: '', label: 'All', count: findings.length },
                  { value: 'new', label: 'New', count: triageCounts.new },
                  { value: 'interesting', label: 'Interesting', count: triageCounts.interesting },
                  { value: 'dismissed', label: 'Dismissed', count: triageCounts.dismissed },
                ],
              },
              facets: [
                { key: 'point', label: 'Insertion point', kind: 'select', value: pointFilter, onChange: setPointFilter, options: pointOptions },
                { key: 'kind', label: 'Confidence class', kind: 'select', value: kindFilter, onChange: setKindFilter, options: kindOptions },
              ],
              hasActiveFilters: Boolean(pointFilter || kindFilter || triageFilter),
            }}
            hasExternalFilters={Boolean(pointFilter || kindFilter || triageFilter)}
            onClearExternalFilters={() => {
              setPointFilter('');
              setKindFilter('');
              setTriageFilter('');
            }}
            detail={findingDetail}
            rowActions={standardRowActions({
              copy: (f) => f.url || f.reproduction?.url,
              url: (f) => f.reproduction?.url,
            })}
            copyAccessor={(f) => f.url || `${f.domain || ''}${f.vector_path || ''}`}
            exportFilename={`${toolKey || 'tool'}-findings`}
            onFooterMetaChange={setFooterMeta}
            empty={{
              title: 'No findings recorded',
              description:
                skipped.length > 0
                  ? `Check the Not tested tab: ${formatCount(skipped.length)} vectors were never sent.`
                  : 'Run this tool against eligible attack vectors to collect findings.',
            }}
          />
        )}

        {tab === 'skipped' && (
          <DataTable
            tableId={`vector-skipped-${toolKey || 'tool'}`}
            noun={{ one: 'vector', many: 'vectors' }}
            rows={skipped}
            columns={skippedColumns}
            columnCap={4}
            density="user"
            rowKey={(r, i) => r.vector_id || `${r.domain}${r.path}-${i}`}
            groupBy={{
              key: (r) => r.reason || 'No reason recorded.',
              label: (reason, grpRows) => `${reason} (${formatCount(grpRows.length)})`,
            }}
            onFooterMetaChange={setFooterMeta}
            empty={{
              title: `Every attack vector was tested by ${tool?.name || 'this tool'}`,
              description: 'No vectors were skipped.',
            }}
          />
        )}

        {tab === 'untested' && (
          <DataTable
            tableId={`vector-untested-${toolKey || 'tool'}`}
            noun={{ one: 'vector', many: 'vectors' }}
            rows={untested}
            columns={untestedColumns}
            columnCap={4}
            density="user"
            rowKey={(r, i) => r.vector_id || r.target_url || String(i)}
            onFooterMetaChange={setFooterMeta}
            empty={{ title: 'No untested vectors', description: 'Every scheduled vector completed.' }}
          />
        )}

        {tab === 'traces' && (
          <DataTable
            tableId={`vector-traces-${toolKey || 'tool'}`}
            noun={{ one: 'command', many: 'commands' }}
            rows={traces}
            columns={traceColumns}
            columnCap={4}
            density="user"
            rowKey={(t) => t.id}
            expandable={{
              render: (t) => {
                const loaded = openTraces[t.id];
                return (
                  <div className="d-flex flex-column gap-2">
                    <div className="d-flex justify-content-between align-items-center">
                      <strong style={{ fontSize: 'var(--font-size-12)' }}>Command</strong>
                      <Button
                        tier="ghost"
                        size="sm"
                        onClick={async () => {
                          try {
                            await navigator.clipboard?.writeText(t.command || '');
                            showToast('Copied command', 'success');
                          } catch {
                            // Ignore clipboard errors
                          }
                        }}
                      >
                        Copy
                      </Button>
                    </div>
                    <pre className="af-a2-pre">{t.command || '-'}</pre>
                    {loaded ? (
                      <>
                        <strong style={{ fontSize: 'var(--font-size-12)' }}>Output</strong>
                        <pre className="af-a2-pre">{loaded.stdout || '(no output)'}</pre>
                      </>
                    ) : (
                      <div>
                        <Button
                          tier="secondary"
                          size="sm"
                          onClick={async () => {
                            try {
                              const res = await fetch(`/api/${category}/trace/${t.id}`);
                              if (res.ok) {
                                const data = await res.json();
                                setOpenTraces((prev) => ({ ...prev, [t.id]: data }));
                              }
                            } catch {
                              showToast('Could not load trace output', 'warning');
                            }
                          }}
                        >
                          {t.stdout_pruned
                            ? `Output aged out (was ${t.stdout_bytes} bytes)`
                            : `Load output (${t.stdout_bytes} bytes)`}
                        </Button>
                      </div>
                    )}
                  </div>
                );
              },
            }}
            onFooterMetaChange={setFooterMeta}
            empty={{
              title: 'No commands were executed for this scan',
              description: 'Check the Not tested and Unknown tabs for the reason.',
            }}
          />
        )}
      </div>
    </AppModal>
  );
}

export default VectorToolResultsModal;
