import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Form } from 'react-bootstrap';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  FormField,
  HttpStatusCode,
  Spin,
  Tabs,
  standardRowActions,
  useTypedForm,
} from '../components/ui';
import ReflectionResultsPanel, { survivedSummary } from './ReflectionResultsPanel';
import {
  reflectionBadge,
  vectorGrade,
  vectorReflectionStatus,
  probeAsVector,
  REFLECTION_FILTERS,
  matchesReflectionFilter,
  GRADE_LABEL,
} from '../data/reflectionGrades';
import { countOf, formatCount } from '../utils/formatters';

const SIGNAL_LABEL = {
  jwt: ['JWT', 'Carries a JSON Web Token. Algorithm confusion, an unverified signature and a swapped subject all live here.'],
  uuid: ['ID', 'Carries an object identifier. Swapping it for one belonging to another account is the access-control test.'],
  numeric_id: ['NUM ID', 'Carries a numeric identifier, which is enumerable as well as swappable.'],
  high_entropy: ['TOKEN', 'Carries a high-entropy value, so it identifies or authorises something.'],
  custom_header: ['CUSTOM', 'Headers the application invented rather than the browser, so the application reads them back.'],
};

const POINT_TONE = {
  query: 'is-danger',
  body: 'is-danger',
  header: 'is-muted',
  cookie: 'is-muted',
  path: 'is-muted',
  fragment: 'is-warning',
};

function ReflectionBadge({ vector }) {
  const b = reflectionBadge(vector);
  return (
    <span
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

function Assumed({ when, children }) {
  if (!when) return null;
  return (
    <span style={{ color: 'var(--text-tertiary)', fontSize: 'var(--font-size-12)' }} title={children}>
      {' '}assumed
    </span>
  );
}

export function VectorDetail({ vector, request, note, onNoteChange, onSaveNote, saving }) {
  const copy = () => {
    navigator.clipboard?.writeText(request?.raw || '');
  };

  const probeRows = useMemo(
    () => (vector.reflection_probes || []).map((p, i) => ({
      ...p,
      __key: `${p.parameter || 'path'}-${p.insertion_point || ''}-${i}`,
    })),
    [vector.reflection_probes]
  );

  const probeColumns = useMemo(
    () => [
      {
        key: 'input',
        label: 'Input',
        type: 'text',
        sortable: false,
        accessor: (p) => p.parameter || (p.insertion_point === 'path' ? 'path segment' : 'value'),
        render: (p) => (
          <div>
            <code>{p.parameter || (p.insertion_point === 'path' ? 'path segment' : 'value')}</code>
            {p.detail && (
              <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                {p.detail}
              </div>
            )}
          </div>
        ),
      },
      {
        key: 'result',
        label: 'Result',
        type: 'text',
        sortable: false,
        accessor: (p) => reflectionBadge(probeAsVector(p)).label,
        render: (p) => <ReflectionBadge vector={probeAsVector(p)} />,
      },
      {
        key: 'how',
        label: 'How',
        type: 'text',
        sortable: false,
        accessor: (p) => (p.evidence_source === 'passive' ? 'stored' : 'probe'),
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
              {!surv.measured && (
                <span className="ms-1" style={{ fontSize: 'var(--font-size-12)', color: 'var(--warning-text)' }}>
                  not measured
                </span>
              )}
            </span>
          );
        },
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
          </span>
        ),
      },
    ],
    []
  );

  return (
    <div className="row g-3">
      <div className="col-lg-7 d-flex flex-column gap-2">
        <div className="d-flex justify-content-between align-items-center">
          <strong style={{ fontSize: 'var(--font-size-13)' }}>
            {request?.reconstructed ? 'The request this vector describes' : 'The request as recorded'}
          </strong>
          {request?.raw && (
            <Button tier="ghost" size="sm" onClick={copy}>
              Copy
            </Button>
          )}
        </div>

        {!request ? (
          <div className="d-flex align-items-center gap-2" style={{ color: 'var(--text-secondary)', fontSize: 'var(--font-size-13)' }}>
            <Spin size={14} />
            <span>Rendering request{'\u2026'}</span>
          </div>
        ) : request.error ? (
          <div style={{ color: 'var(--text-secondary)', fontSize: 'var(--font-size-13)' }}>{request.error}</div>
        ) : (
          <pre className="af-a2-pre">
            {(request.parts || []).map((p, i) =>
              p.input ? (
                <mark
                  key={i}
                  className="af-a2-mark"
                  title={p.param ? `${p.param} is user-controlled` : 'user-controlled'}
                >
                  {p.text}
                </mark>
              ) : (
                <span key={i}>{p.text}</span>
              )
            )}
          </pre>
        )}

        {request?.note && (
          <div style={{ color: 'var(--text-secondary)', fontSize: 'var(--font-size-12)' }}>
            {request.note}
          </div>
        )}

        {probeRows.length > 0 && (
          <div className="d-flex flex-column gap-2 mt-2">
            <strong style={{ fontSize: 'var(--font-size-13)' }}>What the reflection probe found</strong>
            <DataTable
              tableId={`vector-probes-${vector.id}`}
              noun={{ one: 'probe', many: 'probes' }}
              rows={probeRows}
              columns={probeColumns}
              columnCap={5}
              filter={false}
              rowKey={(p) => p.__key}
            />
            {probeRows.some((p) => p.evidence) && (
              <pre className="af-a2-pre">
                {probeRows
                  .filter((p) => p.evidence)
                  .map((p) => `${p.parameter || 'path'}: ${p.evidence}`)
                  .join('\n')}
              </pre>
            )}
          </div>
        )}
      </div>

      <div className="col-lg-5 d-flex flex-column gap-2">
        <strong style={{ fontSize: 'var(--font-size-13)' }}>Notes</strong>
        <Form.Control
          as="textarea"
          rows={6}
          placeholder="What you tried, what came back, what to test next."
          value={note}
          onChange={(e) => onNoteChange(e.target.value)}
        />
        <div className="d-flex justify-content-between align-items-center">
          <span style={{ color: 'var(--text-secondary)', fontSize: 'var(--font-size-12)' }}>
            {vector.sources?.length ? `Found by ${vector.sources.join(', ')}` : ''}
          </span>
          <Button tier="primary" size="sm" onClick={onSaveNote} disabled={saving}>
            {saving ? 'Saving\u2026' : 'Save note'}
          </Button>
        </div>
      </div>
    </div>
  );
}

function AttackVectorsModal({ show, handleClose, activeTarget, onChanged }) {
  const [vectors, setVectors] = useState([]);
  const [tab, setTab] = useState('vectors');
  const [reloadKey, setReloadKey] = useState(0);
  const [counts, setCounts] = useState({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [pointFilter, setPointFilter] = useState('');
  const [hostFilter, setHostFilter] = useState('');
  const [sourceFilter, setSourceFilter] = useState('');
  const [signalFilter, setSignalFilter] = useState('');
  const [reflectionFilter, setReflectionFilter] = useState('');
  const [editing, setEditing, { dirty: editDirty, load: openEditor }] = useTypedForm(null);
  const [busy, setBusy] = useState(false);
  const [requests, setRequests] = useState({});
  const [noteDrafts, setNoteDrafts] = useState({});
  const [savingNote, setSavingNote] = useState('');
  const [footerMeta, setFooterMeta] = useState('');

  const load = useCallback(async () => {
    if (!activeTarget) return;
    setLoading(true);
    setError('');
    try {
      const res = await fetch(`/api/attack-vectors/${activeTarget.id}`);
      if (!res.ok) {
        setError('Could not load attack vectors.');
        return;
      }
      const data = await res.json();
      setVectors(data.vectors || []);
      setCounts({ total: data.total, hosts: data.hosts, manual: data.manual });
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [activeTarget]);

  useEffect(() => {
    if (show) load();
  }, [show, load]);

  const mutate = async (fn) => {
    setBusy(true);
    setError('');
    try {
      const res = await fn();
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'That change could not be saved.');
        return false;
      }
      await load();
      if (onChanged) onChanged();
      return true;
    } catch (err) {
      setError(err.message);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const ensureRequestLoaded = useCallback(async (v) => {
    setNoteDrafts((prev) => (v.id in prev ? prev : { ...prev, [v.id]: v.notes || '' }));
    if (requests[v.id]) return;
    try {
      const res = await fetch(`/api/attack-vectors/item/${v.id}/request`);
      const data = res.ok
        ? await res.json()
        : { error: 'The request for this vector could not be rendered.' };
      setRequests((prev) => ({ ...prev, [v.id]: data }));
    } catch (err) {
      setRequests((prev) => ({ ...prev, [v.id]: { error: err.message } }));
    }
  }, [requests]);

  const saveNote = async (v) => {
    setSavingNote(v.id);
    try {
      const res = await fetch(`/api/attack-vectors/item/${v.id}/notes`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ notes: noteDrafts[v.id] ?? '' }),
      });
      if (!res.ok) {
        setError('That note could not be saved.');
        return false;
      }
      setVectors((prev) => prev.map((x) => (
        x.id === v.id ? { ...x, notes: noteDrafts[v.id] } : x
      )));
      if (onChanged) onChanged();
      return true;
    } catch (err) {
      setError(err.message);
      return false;
    } finally {
      setSavingNote('');
    }
  };

  const remove = (v) => mutate(() => fetch(`/api/attack-vectors/item/${v.id}`, { method: 'DELETE' }));

  const saveEdit = async () => {
    const ok = await mutate(() => fetch(`/api/attack-vectors/item/${editing.id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        method: editing.method,
        scheme: editing.scheme,
        domain: editing.domain,
        path: editing.path,
        insertion_point: editing.insertion_point,
        parameters: String(editing.parametersText || '')
          .split(',').map((p) => p.trim()).filter(Boolean),
        fragment: editing.insertion_point === 'fragment' ? (editing.fragment || '') : '',
        notes: editing.notes,
      }),
    }));
    if (ok) openEditor(null);
    return ok;
  };

  const tally = (values) => {
    const c = new Map();
    values.forEach((v) => c.set(v, (c.get(v) || 0) + 1));
    return [...c.entries()].sort((a, b) => b[1] - a[1]);
  };

  const pointOptions = useMemo(() => [
    { value: '', label: 'Any insertion point' },
    ...tally(vectors.map((v) => v.insertion_point)).map(([p, n]) => ({ value: p, label: p, count: n })),
  ], [vectors]);

  const reflectionOptions = useMemo(() => [
    { value: '', label: 'Any reflection result' },
    ...REFLECTION_FILTERS
      .map((f) => ({ value: f.key, label: f.label, count: vectors.filter(f.match).length }))
      .filter((o) => o.count > 0),
  ], [vectors]);

  const hostOptions = useMemo(() => [
    { value: '', label: 'Any host' },
    ...tally(vectors.map((v) => v.domain)).map(([h, n]) => ({ value: h, label: h, count: n })),
  ], [vectors]);

  const signalOptions = useMemo(() => [
    { value: '', label: 'Any signal' },
    ...tally(vectors.flatMap((v) => v.signals || []))
      .map(([sig, n]) => ({ value: sig, label: (SIGNAL_LABEL[sig] || [sig])[0], count: n })),
  ], [vectors]);

  const sourceOptions = useMemo(() => [
    { value: '', label: 'Any source' },
    ...tally(vectors.flatMap((v) => v.sources || [])).map(([s, n]) => ({ value: s, label: s, count: n })),
  ], [vectors]);

  const highCandidates = useMemo(
    () => vectors.filter((v) => vectorGrade(v) === 'xss_candidate_high').length,
    [vectors]
  );

  const filteredVectors = useMemo(
    () =>
      vectors.filter((v) => {
        if (!matchesReflectionFilter(v, reflectionFilter)) return false;
        if (pointFilter && v.insertion_point !== pointFilter) return false;
        if (hostFilter && v.domain !== hostFilter) return false;
        if (sourceFilter && !(v.sources || []).includes(sourceFilter)) return false;
        if (signalFilter && !(v.signals || []).includes(signalFilter)) return false;
        return true;
      }),
    [vectors, reflectionFilter, pointFilter, hostFilter, sourceFilter, signalFilter]
  );

  const columns = useMemo(
    () => [
      {
        key: 'method',
        label: 'Verb',
        type: 'method',
        accessor: (v) => v.method || '',
        render: (v) => (
          <span>
            <span className="af-mono">{v.method}</span>
            <Assumed when={v.method_confidence === 'implied'}>
              No tool observed a verb for this row, so GET was assumed.
            </Assumed>
          </span>
        ),
      },
      {
        key: 'domain',
        label: 'Host',
        type: 'host',
        accessor: (v) => v.domain || '',
      },
      {
        key: 'path',
        label: 'Path',
        type: 'url',
        accessor: (v) => (v.fragment ? `${v.path}#${v.fragment}` : v.path || ''),
        searchValue: (v) => `${v.domain || ''} ${v.path || ''} ${v.fragment || ''} ${v.method || ''} ${(v.parameters || []).join(' ')}`,
        render: (v) => (
          <span className="af-mono">
            {v.path}
            {v.fragment ? <span style={{ color: 'var(--warning-text)' }}>#{v.fragment}</span> : null}
          </span>
        ),
      },
      {
        key: 'insertion_point',
        label: 'Insertion',
        type: 'text',
        accessor: (v) => v.insertion_point || '',
        render: (v) => (
          <span>
            <span className={`af-a2-badge ${POINT_TONE[v.insertion_point] || 'is-muted'}`}>
              {v.insertion_point}
            </span>
            <Assumed when={v.insertion_confidence === 'implied'}>
              Arjun derives the place from the verb rather than measuring it.
            </Assumed>
          </span>
        ),
      },
      {
        key: 'reflection',
        label: 'Reflection',
        type: 'text',
        accessor: (v) => reflectionBadge(v).label,
        render: (v) => (
          <div>
            <ReflectionBadge vector={v} />
            {v.reflection_content_type && vectorReflectionStatus(v).startsWith('reflected_') && (
              <div style={{ color: 'var(--text-secondary)', fontSize: 'var(--font-size-12)' }}>
                {String(v.reflection_content_type).split(';')[0]}
              </div>
            )}
          </div>
        ),
      },
      {
        key: 'parameters',
        label: 'Parameters',
        type: 'text',
        mono: true,
        accessor: (v) => (v.parameters || []).join(', ') || 'none',
        render: (v) => (
          <span>
            <code>{(v.parameters || []).join(', ') || 'none'}</code>
            {v.parameters_origin === 'union' && (
              <span
                className="af-a2-badge is-warning ms-1"
                title="Every parameter ever seen on this endpoint, pooled. Not a combination observed together in one request."
              >
                union {'\u00b7'} not seen together
              </span>
            )}
          </span>
        ),
      },
      {
        key: 'signals_sources',
        label: 'Signals / Sources',
        type: 'text',
        defaultHidden: true,
        accessor: (v) => `${(v.signals || []).join(' ')} ${(v.sources || []).join(', ')}`,
        render: (v) => (
          <span className="d-inline-flex flex-wrap gap-1 align-items-center">
            {(v.signals || []).map((sig) => {
              const [label, why] = SIGNAL_LABEL[sig] || [sig, sig];
              const strong = sig === 'jwt' || sig === 'uuid' || sig === 'numeric_id';
              return (
                <span key={sig} title={why} className={`af-a2-badge ${strong ? 'is-danger' : 'is-muted'}`}>
                  {label}
                </span>
              );
            })}
            <span style={{ color: 'var(--text-secondary)', fontSize: 'var(--font-size-12)' }}>
              {(v.sources || []).join(', ')}
            </span>
            {v.manual_added && <span className="af-a2-badge is-danger">by hand</span>}
          </span>
        ),
      },
    ],
    []
  );

  const rowActions = useMemo(
    () =>
      standardRowActions({
        copy: (v) => `${v.method} ${v.scheme || 'https'}://${v.domain}${v.path}`,
        extra: (v) => [
          {
            key: 'edit',
            label: 'Edit',
            icon: 'bi-pencil',
            onSelect: () => openEditor({ ...v, parametersText: (v.parameters || []).join(', ') }),
          },
        ],
        onDelete: (v) => remove(v),
        deleteLabel: 'Delete vector',
        deleteConfirm: (v) => ({
          title: 'Delete this attack vector?',
          body: `Remove ${v.method} ${v.domain}${v.path} (${v.insertion_point})? This cannot be undone.`,
          confirmLabel: 'Delete vector',
          tone: 'danger',
        }),
      }),
    [busy]
  );

  const tabs = [
    { key: 'vectors', label: 'Attack vectors', count: vectors.length },
    { key: 'probes', label: 'Reflection results' },
  ];

  const changedNotes = vectors.filter((v) => v.id in noteDrafts && noteDrafts[v.id] !== (v.notes || ''));

  const leadParts = [];
  if (counts.hosts) leadParts.push(`${formatCount(counts.hosts)} host${counts.hosts === 1 ? '' : 's'}`);
  if (counts.manual) leadParts.push(`${formatCount(counts.manual)} by hand`);
  if (highCandidates > 0) leadParts.push(`${formatCount(highCandidates)} ${GRADE_LABEL.xss_candidate_high}`);

  return (
    <>
      <AppModal
        show={show}
        onHide={handleClose}
        size="xl"
        title="Attack vectors"
        dirty={changedNotes.length > 0}
        onSaveFromGuard={async () => {
          for (const v of changedNotes) {
            // eslint-disable-next-line no-await-in-loop
            if (!await saveNote(v)) return false;
          }
          return true;
        }}
        lead={leadParts.join(' \u00b7 ') || 'Consolidated attack vectors and per-input reflection probe results'}
        headerActions={
          <Button
            tier="ghost"
            size="sm"
            icon="bi-arrow-clockwise"
            aria-label="Refresh vectors"
            title="Refresh vectors"
            disabled={loading}
            onClick={() => {
              load();
              setReloadKey((k) => k + 1);
            }}
          />
        }
        tabs={<Tabs tabs={tabs} active={tab} onChange={setTab} />}
        closeInFooter
        footerMeta={footerMeta || countOf(vectors.length, 'vectors')}
      >
        {tab === 'probes' && (
          <ReflectionResultsPanel key={reloadKey} activeTarget={activeTarget} />
        )}

        {tab === 'vectors' && (
          <div className="d-flex flex-column gap-3">
            {error && <Callout tone="danger" compact>{error}</Callout>}

            <DataTable
              tableId="attack-vectors"
              noun={{ one: 'attack vector', many: 'attack vectors' }}
              rows={filteredVectors}
              columns={columns}
              columnCap={6}
              density="user"
              status={loading ? 'loading' : 'ready'}
              rowKey={(v) => v.id}
              filter={{
                preset: 'triage',
                placeholder: 'Search host, path or parameter\u2026 (-term to exclude)',
                facets: [
                  { key: 'point', label: 'Insertion point', kind: 'select', value: pointFilter, onChange: setPointFilter, options: pointOptions },
                  { key: 'reflection', label: 'Reflection result', kind: 'select', value: reflectionFilter, onChange: setReflectionFilter, options: reflectionOptions },
                  { key: 'host', label: 'Host', kind: 'select', value: hostFilter, onChange: setHostFilter, options: hostOptions },
                  { key: 'signal', label: 'Signal', kind: 'select', value: signalFilter, onChange: setSignalFilter, options: signalOptions },
                  { key: 'source', label: 'Source', kind: 'select', value: sourceFilter, onChange: setSourceFilter, options: sourceOptions },
                ],
                hasActiveFilters: Boolean(pointFilter || reflectionFilter || hostFilter || signalFilter || sourceFilter),
              }}
              hasExternalFilters={Boolean(pointFilter || reflectionFilter || hostFilter || signalFilter || sourceFilter)}
              onClearExternalFilters={() => {
                setPointFilter('');
                setReflectionFilter('');
                setHostFilter('');
                setSignalFilter('');
                setSourceFilter('');
              }}
              expandable={{
                render: (v) => {
                  if (!requests[v.id]) ensureRequestLoaded(v);
                  return (
                    <VectorDetail
                      vector={v}
                      request={requests[v.id]}
                      note={noteDrafts[v.id] ?? v.notes ?? ''}
                      onNoteChange={(text) => setNoteDrafts((prev) => ({ ...prev, [v.id]: text }))}
                      onSaveNote={() => saveNote(v)}
                      saving={savingNote === v.id}
                    />
                  );
                },
              }}
              rowActions={rowActions}
              copyAccessor={(v) => `${v.method} ${v.scheme || 'https'}://${v.domain}${v.path}`}
              exportFilename="attack-vectors"
              onFooterMetaChange={setFooterMeta}
              empty={{
                title: 'No attack vectors yet',
                description: 'Run Consolidate to build them from crawls, archives, Arjun, x8, and ffuf, or add one by hand.',
              }}
            />
          </div>
        )}
      </AppModal>

      <AppModal
        show={Boolean(editing)}
        onHide={() => openEditor(null)}
        size="md"
        title="Edit attack vector"
        dirty={editDirty}
        onSaveFromGuard={saveEdit}
        lead="Saving marks this vector as manually curated so future consolidations keep your changes."
        footerActions={({ requestClose }) => (
          <>
            <Button tier="primary" onClick={saveEdit} disabled={busy}>
              {busy ? 'Saving\u2026' : 'Save'}
            </Button>
            <Button tier="link" onClick={requestClose} disabled={busy}>
              Cancel
            </Button>
          </>
        )}
      >
        {editing && (
          <div className="d-flex flex-column gap-3">
            <div className="row g-2">
              <div className="col-3">
                <FormField label="Verb" htmlFor="edit-vec-method">
                  <Form.Select
                    id="edit-vec-method"
                    value={editing.method}
                    onChange={(e) => setEditing({ ...editing, method: e.target.value })}
                  >
                    {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((m) => (
                      <option key={m} value={m}>{m}</option>
                    ))}
                  </Form.Select>
                </FormField>
              </div>
              <div className="col-3">
                <FormField label="Scheme" htmlFor="edit-vec-scheme">
                  <Form.Select
                    id="edit-vec-scheme"
                    value={editing.scheme || 'https'}
                    onChange={(e) => setEditing({ ...editing, scheme: e.target.value })}
                  >
                    <option value="https">https</option>
                    <option value="http">http</option>
                  </Form.Select>
                </FormField>
              </div>
              <div className="col-6">
                <FormField label="Host" htmlFor="edit-vec-domain">
                  <Form.Control
                    id="edit-vec-domain"
                    value={editing.domain}
                    onChange={(e) => setEditing({ ...editing, domain: e.target.value })}
                  />
                </FormField>
              </div>
            </div>

            <FormField label="Path" htmlFor="edit-vec-path">
              <Form.Control
                id="edit-vec-path"
                value={editing.path}
                onChange={(e) => setEditing({ ...editing, path: e.target.value })}
              />
            </FormField>

            <div className="row g-2">
              <div className="col-5">
                <FormField label="Insertion point" htmlFor="edit-vec-point">
                  <Form.Select
                    id="edit-vec-point"
                    value={editing.insertion_point}
                    onChange={(e) => setEditing({ ...editing, insertion_point: e.target.value })}
                  >
                    {['query', 'body', 'header', 'cookie', 'path', 'fragment'].map((p) => (
                      <option key={p} value={p}>{p}</option>
                    ))}
                  </Form.Select>
                </FormField>
              </div>
              <div className="col-7">
                <FormField label="Parameters" htmlFor="edit-vec-params" hint="Comma separated">
                  <Form.Control
                    id="edit-vec-params"
                    placeholder="id, q"
                    value={editing.parametersText}
                    onChange={(e) => setEditing({ ...editing, parametersText: e.target.value })}
                  />
                </FormField>
              </div>
            </div>

            {editing.insertion_point === 'fragment' && (
              <FormField
                label="Fragment"
                htmlFor="edit-vec-fragment"
                hint="The part after #, as the browser holds it. Required for domdig."
              >
                <Form.Control
                  id="edit-vec-fragment"
                  placeholder="/billing, or access_token=...&token_type=..."
                  value={editing.fragment || ''}
                  onChange={(e) => setEditing({ ...editing, fragment: e.target.value })}
                />
              </FormField>
            )}

            <FormField label="Note" htmlFor="edit-vec-note">
              <Form.Control
                id="edit-vec-note"
                value={editing.notes || ''}
                onChange={(e) => setEditing({ ...editing, notes: e.target.value })}
              />
            </FormField>
          </div>
        )}
      </AppModal>
    </>
  );
}

export default AttackVectorsModal;
