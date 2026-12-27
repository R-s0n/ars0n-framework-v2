import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { Form } from 'react-bootstrap';
import {
  Button,
  Callout,
  ConfigureToolSheet,
  LoadingState,
  PickerTable,
  SettingsPane,
  useConfigDraft,
} from '../components/ui';
import GraphQLEndpointHelper, { appendEndpoints } from './GraphQLEndpointHelper';
import {
  reflectionBadge,
  vectorReflectionStatus,
  byReflectionInterest,
  isReflecting,
  gradeCounts,
  REFLECTION_FILTERS,
  matchesReflectionFilter,
  GRADE_WHY,
} from '../data/reflectionGrades';
import { formatCount } from '../utils/formatters';

const POINT_LABEL = {
  query: 'query',
  body: 'body',
  header: 'header',
  cookie: 'cookie',
  path: 'path',
  fragment: 'fragment',
};

const ReflectionBadge = ({ vector }) => {
  const b = reflectionBadge(vector);
  return (
    <span
      title={b.why}
      style={{
        display: 'inline-block',
        flexShrink: 0,
        fontSize: 'var(--font-size-12)',
        lineHeight: 1.4,
        padding: '0 var(--space-2)',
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
};

/**
 * Vector selector rendered on PickerTable (BUILD-SPEC 3.9.8 / 3.15.1 row 139).
 * When `stagedSelection` and `onStagedSelectionChange` are passed, selection changes
 * stage in the parent draft and flush on Save. When rendered standalone, changes POST directly.
 */
export const VectorSelector = ({
  category,
  targetId,
  tool,
  toolName,
  scanUnit,
  onCoverage,
  selectionData = null,
  selectionLoading = false,
  selectionError = '',
  stagedSelection = null,
  onStagedSelectionChange = null,
  onSelectAllAction = null,
  onReload = null,
}) => {
  const isControlled = Boolean(onStagedSelectionChange);
  const [localData, setLocalData] = useState(null);
  const [localLoading, setLocalLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [localError, setLocalError] = useState('');
  const [reflectionFilter, setReflectionFilter] = useState('');
  const [reflectionFirst, setReflectionFirst] = useState(false);

  const onCoverageRef = useRef(onCoverage);
  useEffect(() => {
    onCoverageRef.current = onCoverage;
  }, [onCoverage]);

  const loadLocal = useCallback(async () => {
    if (isControlled || !targetId || !tool) return;
    setLocalLoading(true);
    setLocalError('');
    try {
      const res = await fetch(`/api/${category}/${targetId}/${tool}/selection`);
      if (!res.ok) {
        setLocalError('Could not load the attack vector list');
        return;
      }
      const body = await res.json();
      setLocalData(body);
      if (onCoverageRef.current) {
        onCoverageRef.current({ eligible: body.eligible, total: body.total });
      }
    } catch (err) {
      setLocalError('Could not load the attack vector list: ' + err.message);
    } finally {
      setLocalLoading(false);
    }
  }, [isControlled, category, targetId, tool]);

  useEffect(() => {
    if (!isControlled) loadLocal();
  }, [isControlled, loadLocal]);

  const data = isControlled ? selectionData : localData;
  const loading = isControlled ? selectionLoading : localLoading;
  const error = isControlled ? selectionError : localError;

  const postDirect = async (body) => {
    setBusy(true);
    setLocalError('');
    try {
      const res = await fetch(`/api/${category}/${targetId}/${tool}/selection`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        setLocalError('Could not save the selection');
        return;
      }
      await loadLocal();
    } catch (err) {
      setLocalError('Could not save the selection: ' + err.message);
    } finally {
      setBusy(false);
    }
  };

  const allVectors = useMemo(() => (data && data.vectors) || [], [data]);
  const unreachable = useMemo(() => (data && data.unreachable) || [], [data]);
  const name = toolName || data?.tool_name || tool;

  const isLockedByTool = useCallback(
    (v) => !v.eligible && !v.deselected_by_operator,
    []
  );

  // Selected set for PickerTable checkboxes (tracks only switchable vectors)
  const selectedKeys = useMemo(() => {
    if (isControlled && stagedSelection instanceof Set) {
      return stagedSelection;
    }
    const s = new Set();
    allVectors.forEach((v) => {
      if (v.selected && !isLockedByTool(v)) s.add(String(v.vector_id));
    });
    return s;
  }, [isControlled, stagedSelection, allVectors, isLockedByTool]);

  const reflection = useMemo(() => {
    const counts = gradeCounts(allVectors);
    const probed = allVectors.filter((v) => vectorReflectionStatus(v) !== 'not_probed').length;
    const blocked = allVectors.filter((v) => vectorReflectionStatus(v) === 'blocked').length;
    const reflectingIds = allVectors.filter(isReflecting).map((v) => String(v.vector_id));
    return { counts, probed, blocked, reflectingIds };
  }, [allVectors]);

  const applySelectionSet = (nextSet, meta = null) => {
    if (isControlled) {
      onStagedSelectionChange(nextSet, meta);
      return;
    }
    // Standalone immediate mode: compute diff
    const prev = selectedKeys;
    const added = [...nextSet].filter((id) => !prev.has(id));
    const removed = [...prev].filter((id) => !nextSet.has(id));
    if (meta && meta.kind === 'all') {
      postDirect({ all: true, enabled: meta.enabled });
      return;
    }
    if (added.length > 0 && removed.length === 0) {
      postDirect({ vector_ids: added, enabled: true });
    } else if (removed.length > 0 && added.length === 0) {
      postDirect({ vector_ids: removed, enabled: false });
    } else if (added.length > 0 || removed.length > 0) {
      postDirect({ vector_ids: added.length ? added : removed, enabled: added.length > 0 });
    }
  };

  const setAll = (enabled) => {
    if (onSelectAllAction) {
      onSelectAllAction(enabled);
      return;
    }
    if (!enabled) {
      applySelectionSet(new Set(), { kind: 'all', enabled: false });
      return;
    }
    const allSwitchable = new Set(
      allVectors.filter((v) => !isLockedByTool(v)).map((v) => String(v.vector_id))
    );
    applySelectionSet(allSwitchable, { kind: 'all', enabled: true });
  };

  const setGroup = (groupItems, enabled) => {
    const groupIds = groupItems.map((v) => String(v.vector_id));
    if (!isControlled) {
      postDirect({ vector_ids: groupIds, enabled });
      return;
    }
    const next = new Set(selectedKeys);
    groupItems.forEach((v) => {
      if (isLockedByTool(v)) return;
      if (enabled) next.add(String(v.vector_id));
      else next.delete(String(v.vector_id));
    });
    onStagedSelectionChange(next, { kind: 'group', vector_ids: groupIds, enabled });
  };

  const selectOnlyReflecting = async () => {
    if (!reflection.reflectingIds.length) return;
    if (isControlled) {
      const switchableReflecting = new Set(
        allVectors
          .filter((v) => !isLockedByTool(v) && reflection.reflectingIds.includes(String(v.vector_id)))
          .map((v) => String(v.vector_id))
      );
      onStagedSelectionChange(switchableReflecting, {
        kind: 'only-reflecting',
        vector_ids: reflection.reflectingIds,
      });
      return;
    }
    setBusy(true);
    setLocalError('');
    try {
      const url = `/api/${category}/${targetId}/${tool}/selection`;
      const send = (body) =>
        fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
      const off = await send({ all: true, enabled: false });
      if (!off.ok) {
        setLocalError('Could not clear the selection');
        return;
      }
      const on = await send({ vector_ids: reflection.reflectingIds, enabled: true });
      if (!on.ok) {
        setLocalError(
          'Cleared the selection but could not select the reflecting vectors. Nothing is selected right now.'
        );
        return;
      }
      await loadLocal();
    } catch (err) {
      setLocalError('Could not apply the reflecting selection: ' + err.message);
    } finally {
      setBusy(false);
    }
  };

  const filteredVectors = useMemo(() => {
    let rows = allVectors.filter((v) => matchesReflectionFilter(v, reflectionFilter));
    if (reflectionFirst) {
      rows = rows.slice().sort(byReflectionInterest);
    }
    return rows;
  }, [allVectors, reflectionFilter, reflectionFirst]);

  // Full per-group counts (never shrunk by active reflection filter)
  const groupStats = useMemo(() => {
    const map = new Map();
    allVectors.forEach((v) => {
      const point = v.insertion_point || 'unknown';
      if (!map.has(point)) map.set(point, []);
      map.get(point).push(v);
    });
    const stats = new Map();
    map.forEach((items, point) => {
      const best = items.length ? [...items].sort(byReflectionInterest)[0] : null;
      const selected = items.filter((v) =>
        isLockedByTool(v) ? Boolean(v.selected) : selectedKeys.has(String(v.vector_id))
      ).length;
      const eligible = items.filter((v) => {
        if (isLockedByTool(v)) return false;
        return selectedKeys.has(String(v.vector_id));
      }).length;
      const reflectingHere = items.filter(isReflecting).length;
      stats.set(point, { items, selected, eligible, reflectingHere, best });
    });
    return stats;
  }, [allVectors, isLockedByTool, selectedKeys]);

  if (loading && !data) {
    return <LoadingState label="Loading attack vectors..." />;
  }

  if (error && !data) {
    return (
      <Callout
        tone="danger"
        action={onReload ? { label: 'Retry', onClick: onReload } : null}
      >
        {error}
      </Callout>
    );
  }

  if (!data || !data.total) {
    const emptyName = toolName || tool;
    const scansVectors = !scanUnit || scanUnit === 'vector';
    const onTarget = data?.target_vectors || 0;
    return (
      <Callout tone="info">
        {data?.needs && onTarget > 0 ? (
          <>
            {onTarget === 1 ? 'The attack vector' : `None of the ${formatCount(onTarget)} attack vectors`} on
            this target {onTarget === 1 ? 'does not fit' : 'fits'} {emptyName}. It needs {data.needs}.
          </>
        ) : scansVectors ? (
          <>
            No attack vectors yet for this target. Consolidate endpoints and build the attack vector
            table first, and every vector it produces will be selected for {emptyName} by default.
          </>
        ) : (
          <>
            {emptyName} does not choose its targets from the attack vector table. It scans by{' '}
            {scanUnit}, and builds that list itself, so there is nothing to pick here and
            consolidating more endpoints will not add anything to this tab. What it will scan is
            decided on its Options tab.
          </>
        )}
      </Callout>
    );
  }

  const gap = data.selected_but_unreachable || 0;
  const switchedOff = data.total - data.selected;

  return (
    <div className="d-flex flex-column gap-3">
      <div
        className="p-3 d-flex flex-column gap-2"
        style={{
          background: 'var(--surface-panel)',
          border: '1px solid var(--border-hairline)',
          borderRadius: 'var(--radius-md)',
        }}
      >
        <div className="d-flex align-items-baseline gap-2 flex-wrap">
          <span
            className="af-tabular"
            style={{ fontSize: 'var(--font-size-20)', fontWeight: 600, color: 'var(--text)' }}
          >
            {data.eligible}
          </span>
          <span style={{ fontSize: 'var(--font-size-14)', color: 'var(--text)' }}>
            {`of ${data.total} vectors will be scanned`}
          </span>
          {(data.reachable || []).map((p) => (
            <span
              key={p}
              className="af-mono"
              style={{
                fontSize: 'var(--font-size-12)',
                padding: '1px var(--space-2)',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              {POINT_LABEL[p] || p}
            </span>
          ))}
        </div>

        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
          <span>
            {data.selected} of {data.total} selected
            {switchedOff > 0 ? `, ${switchedOff} switched off here.` : '.'}
          </span>{' '}
          {gap > 0 ? (
            <span style={{ color: 'var(--warning-text)' }}>
              {gap} selected {gap === 1 ? 'vector' : 'vectors'} will not be sent by {name}. Each one
              below says why.
            </span>
          ) : (
            <span>Every selected vector will be sent.</span>
          )}
        </div>

        {data.limitation && (
          <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
            {data.limitation}
          </div>
        )}

        <div
          className="pt-2 d-flex flex-column gap-2"
          style={{ borderTop: '1px solid var(--border-hairline)' }}
        >
          {reflection.probed === 0 ? (
            <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
              No reflection probe has run against these vectors. Every row below reads{' '}
              <strong>Not Probed</strong>, which means unknown, not clean. Run{' '}
              <strong>Probe</strong> on the Consolidate attack vectors card to fill this in, then
              come back and aim {name} at what answered.
            </div>
          ) : (
            <div
              className="d-flex align-items-center gap-3 flex-wrap"
              style={{ fontSize: 'var(--font-size-13)' }}
            >
              <span style={{ color: 'var(--red-fg)', fontWeight: 600 }}>
                {reflection.counts.xss_candidate_high} XSS High
              </span>
              <span style={{ color: 'var(--af-chain-text)' }}>
                {reflection.counts.xss_candidate_chain ?? 0} Needs a Chain
              </span>
              <span style={{ color: 'var(--warning-text)' }}>
                {reflection.counts.xss_candidate_low} XSS Low
              </span>
              <span style={{ color: 'var(--text-secondary)' }}>
                {reflection.counts.xss_candidate_none} no candidate
              </span>
              {reflection.blocked > 0 && (
                <span
                  style={{ color: 'var(--severity-high)' }}
                  title="The target rejected the probe on these, so whether they reflect is unknown. A payload carrying an angle bracket is exactly what a WAF drops."
                >
                  {reflection.blocked} blocked by the target
                </span>
              )}
              <span style={{ color: 'var(--text-secondary)' }}>
                {reflection.counts.xss_unknown} unknown
              </span>
            </div>
          )}

          <div className="d-flex align-items-center gap-2 flex-wrap">
            <Form.Select
              size="sm"
              style={{ width: 'auto' }}
              value={reflectionFilter}
              onChange={(e) => setReflectionFilter(e.target.value)}
              aria-label="Filter the list by what the reflection probe found"
            >
              <option value="">Any reflection result</option>
              {REFLECTION_FILTERS.map((f) => (
                <option key={f.key} value={f.key}>
                  {f.label}
                </option>
              ))}
            </Form.Select>

            <button
              type="button"
              className="af-chip"
              aria-pressed={reflectionFirst}
              onClick={() => setReflectionFirst((v) => !v)}
              title="Order the insertion points, and the rows inside them, by what the probe found. XSS High floats to the top."
            >
              <span>Reflecting first</span>
            </button>

            <Button
              tier="secondary"
              size="sm"
              disabled={busy || reflection.reflectingIds.length === 0}
              onClick={selectOnlyReflecting}
              title={
                reflection.reflectingIds.length === 0
                  ? 'No vector on this tool reflected a canary raw, so this would deselect everything.'
                  : `Deselects every vector, then selects the ${reflection.reflectingIds.length} that reflected a canary raw. ${GRADE_WHY.xss_candidate_low}`
              }
            >
              Select only reflecting ({reflection.reflectingIds.length})
            </Button>

            <div className="ms-auto d-flex align-items-center gap-2">
              <Button tier="link" size="sm" disabled={busy} onClick={() => setAll(true)}>
                Select all
              </Button>
              <Button tier="link" size="sm" disabled={busy} onClick={() => setAll(false)}>
                None
              </Button>
            </div>
          </div>
        </div>
      </div>

      {error && <Callout tone="danger" compact>{error}</Callout>}

      {reflectionFilter && filteredVectors.length === 0 && (
        <Callout tone="info" compact>
          No vector on {name} matches that reflection result.
        </Callout>
      )}

      <PickerTable
        tableId={`vector-selector-${tool}`}
        noun={{ one: 'vector', many: 'vectors' }}
        rows={filteredVectors}
        rowKey={(v) => String(v.vector_id)}
        selection={selectedKeys}
        onSelectionChange={(next) => applySelectionSet(next)}
        isRowSelectable={(v) =>
          isLockedByTool(v)
            ? `${name} will not send this vector as configured, so a checkbox here would change nothing.`
            : true
        }
        renderLockedCheck={(v, reason) => (
          <span
            className="d-inline-block text-center"
            style={{ width: '1.1rem', color: 'var(--text-tertiary)' }}
            title={reason}
          >
            <i className="bi bi-slash-circle" aria-hidden="true" />
          </span>
        )}
        rowCheckboxLabel={(v) => `${v.method} ${v.url}`}
        tbodyTestId="vector-rows"
        groupBy={{
          key: (v) => v.insertion_point || 'unknown',
          checkbox: false,
          order: reflectionFirst ? undefined : 'first-seen',
          sort: reflectionFirst
            ? (a, b) => {
                const ba = groupStats.get(a.key)?.best;
                const bb = groupStats.get(b.key)?.best;
                if (!ba || !bb) return 0;
                return byReflectionInterest(ba, bb);
              }
            : undefined,
          label: (point, shownRows) => {
            const st = groupStats.get(point) || { items: shownRows, selected: 0, eligible: 0, reflectingHere: 0 };
            const pointIsUnreachable = unreachable.includes(point);
            return (
              <div className="d-flex align-items-center gap-2 flex-wrap w-100">
                <span
                  className="af-mono"
                  style={{
                    fontSize: 'var(--font-size-12)',
                    padding: '1px var(--space-2)',
                    borderRadius: 'var(--radius-sm)',
                    border: `1px solid ${pointIsUnreachable ? 'var(--border-subtle)' : 'var(--danger-icon)'}`,
                    color: pointIsUnreachable ? 'var(--text-secondary)' : 'var(--red-fg)',
                  }}
                >
                  {POINT_LABEL[point] || point}
                </span>
                <span style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                  {`${st.selected} of ${st.items.length} selected, ${st.eligible} will be scanned`}
                </span>
                {st.reflectingHere > 0 && (
                  <span style={{ fontSize: 'var(--font-size-13)', color: 'var(--red-fg)' }}>
                    {st.reflectingHere} reflecting
                  </span>
                )}
                {reflectionFilter && shownRows.length !== st.items.length && (
                  <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-tertiary)' }}>
                    showing {shownRows.length}
                  </span>
                )}
                {pointIsUnreachable && (
                  <span style={{ fontSize: 'var(--font-size-13)', color: 'var(--warning-text)' }}>
                    {name} cannot reach a {POINT_LABEL[point] || point} insertion point
                  </span>
                )}
                <span
                  className="ms-auto d-inline-flex align-items-center gap-2"
                  onClick={(e) => e.stopPropagation()}
                >
                  <Button
                    tier="link"
                    size="sm"
                    disabled={busy}
                    onClick={() => setGroup(st.items, true)}
                  >
                    All
                  </Button>
                  <Button
                    tier="link"
                    size="sm"
                    disabled={busy}
                    onClick={() => setGroup(st.items, false)}
                  >
                    None
                  </Button>
                </span>
              </div>
            );
          },
        }}
        columns={[
          {
            key: 'vector',
            label: 'Vector',
            type: 'text',
            accessor: (v) => `${v.method} ${v.url} ${v.parameters || ''} ${v.reason || ''}`,
            render: (v) => {
              const locked = isLockedByTool(v);
              return (
                <div className="d-flex flex-column gap-1" style={{ minWidth: 0 }}>
                  <div className="d-flex align-items-baseline gap-2 flex-wrap">
                    <span className="af-mono" style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                      {v.method}
                    </span>
                    <code className="af-mono" style={{ fontSize: 'var(--font-size-13)', color: 'var(--text)', wordBreak: 'break-all' }}>
                      {v.url}
                    </code>
                  </div>
                  {v.parameters && (
                    <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                      {v.parameters}
                    </div>
                  )}
                  {v.reason && (
                    <div
                      style={{
                        fontSize: 'var(--font-size-12)',
                        color: locked ? 'var(--warning-text)' : 'var(--text-secondary)',
                      }}
                    >
                      {v.reason}
                    </div>
                  )}
                  {v.reflection_content_type &&
                    vectorReflectionStatus(v).startsWith('reflected_') && (
                      <div style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                        answered {v.reflection_content_type}
                      </div>
                    )}
                </div>
              );
            },
          },
          {
            key: 'reflection',
            label: 'Reflection',
            type: 'text',
            sortable: false,
            render: (v) => <ReflectionBadge vector={v} />,
          },
          {
            key: 'status',
            label: 'Status',
            type: 'text',
            sortable: false,
            render: (v) => {
              const locked = isLockedByTool(v);
              if (locked) {
                return (
                  <span
                    style={{
                      fontSize: 'var(--font-size-12)',
                      padding: '1px var(--space-2)',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--warning-icon)',
                      color: 'var(--warning-text)',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    not sent
                  </span>
                );
              }
              if (v.deselected_by_operator || !selectedKeys.has(String(v.vector_id))) {
                return (
                  <span
                    style={{
                      fontSize: 'var(--font-size-12)',
                      padding: '1px var(--space-2)',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      color: 'var(--text-secondary)',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    switched off
                  </span>
                );
              }
              return (
                <span style={{ fontSize: 'var(--font-size-12)', color: 'var(--text-secondary)' }}>
                  will send
                </span>
              );
            },
          },
        ]}
      />

      {data.note && (
        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
          {data.note}
        </div>
      )}
    </div>
  );
};

function VectorToolConfigModal({ show, handleClose, activeTarget, tool, category, onSaved }) {
  const targetId = activeTarget?.id;
  const toolKey = tool?.key;

  const [meta, setMeta] = useState({});
  const [groups, setGroups] = useState([]);
  const [eligibility, setEligibility] = useState(null);
  const [note, setNote] = useState('');
  const [carried, setCarried] = useState({});
  const [foundTokens, setFoundTokens] = useState(null);
  const [globalWebhook, setGlobalWebhook] = useState(null);
  const [usingGlobalWebhook, setUsingGlobalWebhook] = useState(false);

  // Selection data fetched alongside settings
  const [selectionData, setSelectionData] = useState(null);
  const [selectionError, setSelectionError] = useState('');
  const pendingSelectionOpsRef = useRef([]);

  useEffect(() => {
    if (!show || toolKey !== 'jwt-tool' || !targetId) {
      setFoundTokens(null);
      return;
    }
    (async () => {
      try {
        const res = await fetch(`/api/misc/${targetId}/found-jwts`);
        if (res.ok) setFoundTokens(await res.json());
      } catch {
        // explanatory only
      }
    })();
  }, [show, toolKey, targetId]);

  const draft = useConfigDraft({
    show,
    selectionTab: 'targets',
    load: async () => {
      if (!targetId || !toolKey) {
        return { values: {}, defaults: {}, selection: new Set() };
      }
      pendingSelectionOpsRef.current = [];
      setSelectionError('');
      const [settingsRes, selRes] = await Promise.all([
        fetch(`/api/${category}/${targetId}/${toolKey}/settings`),
        fetch(`/api/${category}/${targetId}/${toolKey}/selection`).catch(() => null),
      ]);
      if (!settingsRes.ok) {
        throw new Error(`Could not load the ${tool?.name || toolKey} settings for this target.`);
      }
      const data = await settingsRes.json();
      const options = data.options || {};
      setMeta(options);
      setGroups(data.groups || []);
      setEligibility(data.eligibility || null);
      setNote(data.note || '');
      setGlobalWebhook(data.global_webhook || null);
      setUsingGlobalWebhook(Boolean(data.using_global_webhook));

      const asText = {};
      const keep = {};
      Object.entries(data.settings || {}).forEach(([k, v]) => {
        if (!options[k]) {
          keep[k] = v;
          return;
        }
        if (typeof v === 'boolean') {
          asText[k] = v;
          return;
        }
        asText[k] = Array.isArray(v) ? v.join('\n') : String(v);
      });
      setCarried(keep);

      const defaults = {};
      Object.keys(options).forEach((k) => {
        if (options[k]?.group === 'Webhook' && asText[k] !== undefined) {
          defaults[k] = asText[k];
        } else {
          defaults[k] = undefined;
        }
      });

      let selSet = new Set();
      if (selRes && selRes.ok) {
        const selBody = await selRes.json();
        setSelectionData(selBody);
        const vectors = selBody.vectors || [];
        selSet = new Set(
          vectors
            .filter((v) => v.selected && !(!v.eligible && !v.deselected_by_operator))
            .map((v) => String(v.vector_id))
        );
      } else {
        setSelectionData(null);
        if (selRes && !selRes.ok) setSelectionError('Could not load the attack vector list');
      }

      return { values: asText, defaults, selection: selSet };
    },
    countOptions: ({ values }) => {
      const optionKeys = Object.keys(meta);
      let set = 0;
      optionKeys.forEach((k) => {
        const v = values?.[k];
        if (v !== undefined && v !== null && v !== '' && v !== false) set += 1;
      });
      return { setCount: set, optionCount: optionKeys.length };
    },
    save: async ({ values, selection }, previous) => {
      if (!targetId || !toolKey) return { ok: false, error: 'No active target selected.' };

      // 1. Selection first (BUILD-SPEC 3.9.4 #3)
      const prevSel = previous.selection instanceof Set ? previous.selection : new Set();
      const ops = pendingSelectionOpsRef.current;
      const selChanged =
        ops.length > 0 ||
        selection.size !== prevSel.size ||
        [...selection].some((id) => !prevSel.has(id));

      let selectionSaved = false;
      if (selChanged && selectionData && selectionData.total > 0) {
        const selUrl = `/api/${category}/${targetId}/${toolKey}/selection`;
        const postSel = (body) =>
          fetch(selUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
          });

        const lastOp = ops[ops.length - 1];
        if (ops.length === 1 && lastOp?.kind === 'all') {
          const r = await postSel({ all: true, enabled: lastOp.enabled });
          if (!r.ok) return { ok: false, error: 'Could not save the target selection.' };
        } else if (ops.length === 1 && lastOp?.kind === 'group') {
          const r = await postSel({ vector_ids: lastOp.vector_ids, enabled: lastOp.enabled });
          if (!r.ok) return { ok: false, error: 'Could not save the group selection.' };
        } else if (ops.length === 1 && lastOp?.kind === 'only-reflecting') {
          const off = await postSel({ all: true, enabled: false });
          if (!off.ok) return { ok: false, error: 'Could not clear the selection.' };
          const on = await postSel({ vector_ids: lastOp.vector_ids, enabled: true });
          if (!on.ok) return { ok: false, error: 'Cleared selection but could not select reflecting vectors.' };
        } else {
          const toEnable = [...selection].filter((id) => !prevSel.has(id));
          const toDisable = [...prevSel].filter((id) => !selection.has(id));
          if (toEnable.length > 0) {
            const r = await postSel({ vector_ids: toEnable, enabled: true });
            if (!r.ok) return { ok: false, error: 'Could not save the target selection.' };
          }
          if (toDisable.length > 0) {
            const r = await postSel({ vector_ids: toDisable, enabled: false });
            if (!r.ok) return { ok: false, error: 'Could not save the target selection.' };
          }
        }
        pendingSelectionOpsRef.current = [];
        selectionSaved = true;

        // Refresh selection counts from server
        const refreshed = await fetch(selUrl).catch(() => null);
        if (refreshed && refreshed.ok) {
          const nextSelData = await refreshed.json();
          setSelectionData(nextSelData);
          setEligibility((prev) =>
            prev ? { ...prev, eligible: nextSelData.eligible, total: nextSelData.total } : prev
          );
        }
      }

      // 2. Settings second (only when tool has options or carried settings)
      if (Object.keys(meta).length > 0 || Object.keys(carried).length > 0) {
        const payload = { ...carried };
        Object.entries(values || {}).forEach(([key, raw]) => {
          const m = meta[key];
          if (!m) return;
          if (m.kind === 'bool') {
            if (raw === true) payload[key] = true;
            return;
          }
          const text = String(raw ?? '').trim();
          if (text === '') return;
          if (m.repeatable) {
            const items = text.split('\n').map((s) => s.trim()).filter(Boolean);
            if (items.length) payload[key] = items;
            return;
          }
          if (m.kind === 'int') {
            payload[key] = parseInt(text, 10);
            return;
          }
          if (m.kind === 'float') {
            payload[key] = parseFloat(text);
            return;
          }
          payload[key] = text;
        });

        const res = await fetch(`/api/${category}/${targetId}/${toolKey}/settings`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ settings: payload, replace: true }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          return {
            ok: false,
            selectionSaved,
            error: selectionSaved
              ? `Targets saved. Settings were refused: ${data.message || 'Could not save these settings.'}`
              : data.message || 'Could not save these settings.',
          };
        }

        const consequential = data.blinded_warning || data.warning;
        if (consequential) {
          if (onSaved) onSaved(consequential, 'warning');
          return { ok: true, notice: consequential, noticeTone: 'warning' };
        }

        const touchedWebhook = Object.keys(payload).some((key) => meta[key]?.group === 'Webhook');
        let message = 'Saved. The next scan uses these settings.';
        let tone = 'success';
        if (touchedWebhook && data.webhook_configured === true) {
          message = 'Webhook saved. Both URLs are set, so REcollapse can run.';
        } else if (data.webhook_configured === false) {
          message = 'Saved, but the webhook needs BOTH URLs before a callback can prove anything.';
          tone = 'warning';
        }
        if (onSaved) onSaved(message, tone);
        return { ok: true, notice: message, noticeTone: tone };
      }

      return { ok: true };
    },
  });

  const handleStagedSelectionChange = (nextSet, opMeta) => {
    if (opMeta) {
      pendingSelectionOpsRef.current = [...pendingSelectionOpsRef.current, opMeta];
    } else {
      pendingSelectionOpsRef.current = [];
    }
    draft.setSelection(nextSet);
  };

  const renderControl = (key) => {
    const m = meta[key] || {};
    const val = draft.values?.[key];

    let control;
    if (m.kind === 'bool') {
      control = (
        <Form.Check
          type="switch"
          id={`xss-${toolKey}-${key}`}
          checked={val === true}
          label={val === true ? 'on' : m.placeholder ? `default: ${m.placeholder}` : 'off'}
          onChange={(e) => draft.setValue(key, e.target.checked ? true : undefined)}
        />
      );
    } else if (m.kind === 'enum') {
      control = (
        <Form.Select
          size="sm"
          value={val ?? ''}
          onChange={(e) => draft.setValue(key, e.target.value || undefined)}
        >
          <option value="">{m.placeholder ? `default: ${m.placeholder}` : 'not set'}</option>
          {(m.choices || []).map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </Form.Select>
      );
    } else if (m.repeatable || m.kind === 'csv') {
      control = (
        <Form.Control
          size="sm"
          as="textarea"
          rows={2}
          placeholder={m.placeholder ? `${m.placeholder} (one per line)` : 'one per line'}
          value={val ?? ''}
          onChange={(e) => draft.setValue(key, e.target.value)}
        />
      );
    } else {
      control = (
        <Form.Control
          size="sm"
          type={m.kind === 'int' || m.kind === 'float' ? 'number' : 'text'}
          step={m.kind === 'float' ? '0.1' : undefined}
          placeholder={m.placeholder || 'not set'}
          value={val ?? ''}
          onChange={(e) => draft.setValue(key, e.target.value)}
        />
      );
    }

    return (
      <div key={key} className="af-option-field" style={key === 'endpoints' ? { gridColumn: '1 / -1' } : undefined}>
        <div className="af-option-label-row">
          <span className="af-option-label">{m.label || key}</span>
          {m.flag && <code className="af-option-flag">{m.flag}</code>}
          <code className="af-option-flag">{key}</code>
        </div>
        {control}
        {key === 'endpoints' && (
          <GraphQLEndpointHelper
            activeTarget={activeTarget}
            current={val ?? ''}
            onAppend={(found) => draft.setValue(key, appendEndpoints(val ?? '', found))}
            onSet={(next) => draft.setValue(key, next)}
            category={category}
            tool={toolKey}
          />
        )}
        {m.choices && m.kind === 'csv' && (
          <div className="af-option-hint">Comma separated. Options: {m.choices.join(', ')}</div>
        )}
        {m.help && <div className="af-option-hint">{m.help}</div>}
      </div>
    );
  };

  const blinded = eligibility?.blinded || {};
  const hasBlinding = Object.keys(blinded).length > 0;

  const optionGroups = useMemo(() => {
    return groups.map((g) => {
      const keys = Object.keys(meta)
        .filter((k) => meta[k]?.group === g)
        .sort((a, b) => (meta[a].label || a).localeCompare(meta[b].label || b));
      const setInGroup = keys.filter(
        (k) => draft.values?.[k] !== undefined && draft.values?.[k] !== '' && draft.values?.[k] !== false
      ).length;
      return {
        key: g,
        title: g,
        setCount: setInGroup,
        content: (
          <>
            {g === 'Webhook' && globalWebhook && (
              <div style={{ gridColumn: '1 / -1' }}>
                <Callout tone={usingGlobalWebhook ? 'info' : 'neutral'} compact>
                  {usingGlobalWebhook ? (
                    <>
                      <strong>Using global OOB webhook:</strong>{' '}
                      <code>{globalWebhook.listening_url}</code>
                      {globalWebhook.provider ? ` (${globalWebhook.provider.replace('_', '.')})` : ''}.
                      {' '}Leave these fields blank to keep using your global receiver from Settings &gt; OOB and webhooks, or enter URLs below to override for this target only.
                    </>
                  ) : globalWebhook.configured ? (
                    <>
                      <strong>Target override active.</strong> Clear the fields below to fall back to your global OOB webhook (<code>{globalWebhook.listening_url}</code>) configured in Settings &gt; OOB and webhooks.
                    </>
                  ) : (
                    <>
                      Configure a reusable webhook once in <strong>Settings &gt; OOB and webhooks</strong>, or enter a target-specific pair below.
                    </>
                  )}
                </Callout>
              </div>
            )}
            {keys.map(renderControl)}
          </>
        ),
      };
    });
  }, [groups, meta, draft.values, globalWebhook, usingGlobalWebhook]); // eslint-disable-line react-hooks/exhaustive-deps

  const renderCoveragePanel = () => {
    if (!eligibility) return null;
    return (
      <div
        className="p-3 d-flex flex-column gap-2"
        style={{
          background: 'var(--surface-panel)',
          border: '1px solid var(--border-hairline)',
          borderRadius: 'var(--radius-md)',
        }}
      >
        <div className="d-flex align-items-baseline gap-2 flex-wrap">
          <span className="af-tabular" style={{ fontSize: 'var(--font-size-20)', fontWeight: 600, color: 'var(--text)' }}>
            {eligibility.eligible}
          </span>
          <span style={{ fontSize: 'var(--font-size-14)', color: 'var(--text-secondary)' }}>
            of {eligibility.total} attack vectors can be tested by {tool?.name}
          </span>
          {(eligibility.reachable || []).map((p) => (
            <span
              key={p}
              className="af-mono"
              style={{
                fontSize: 'var(--font-size-12)',
                padding: '1px var(--space-2)',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border-subtle)',
                color: 'var(--text-secondary)',
              }}
            >
              {POINT_LABEL[p] || p}
            </span>
          ))}
        </div>
        {eligibility.limitation && (
          <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
            {eligibility.limitation}
          </div>
        )}
        {hasBlinding && (
          <Callout tone="warning" compact>
            {Object.entries(blinded).map(([point, keys]) => (
              <div key={point}>
                {keys.join(' and ')}{' '}
                {point === 'all'
                  ? 'stops this tool sending payloads at all.'
                  : `makes every ${point} vector untestable.`}
                {' '}Those vectors are reported as skipped rather than clean.
              </div>
            ))}
          </Callout>
        )}
      </div>
    );
  };

  const renderFoundTokens = () => {
    if (toolKey !== 'jwt-tool' || !foundTokens) return null;
    return (
      <div
        className="p-3 d-flex flex-column gap-2"
        style={{
          background: 'var(--surface-panel)',
          border: '1px solid var(--border-hairline)',
          borderRadius: 'var(--radius-md)',
        }}
      >
        <div style={{ fontSize: 'var(--font-size-14)', fontWeight: 600, color: 'var(--text)' }}>
          {foundTokens.count} token{foundTokens.count === 1 ? '' : 's'} found in this target&apos;s captured traffic
        </div>
        <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
          Deduplicated by token: the same token on many endpoints is one thing to attack. Nothing
          needs picking. Reading a token proves nothing, so set a target URL and a canary value on
          the Request options to find out whether the server accepts a forgery.
        </div>
        {(foundTokens.tokens || []).slice(0, 8).map((t, i) => (
          <div key={i} className="d-flex align-items-baseline gap-2 flex-wrap" style={{ fontSize: 'var(--font-size-12)' }}>
            <span
              style={{
                padding: '1px var(--space-2)',
                borderRadius: 'var(--radius-sm)',
                border: `1px solid ${t.alg && t.alg.toLowerCase() === 'none' ? 'var(--danger-icon)' : 'var(--border-subtle)'}`,
                color: t.alg && t.alg.toLowerCase() === 'none' ? 'var(--red-fg)' : 'var(--text-secondary)',
              }}
            >
              {t.alg || 'unknown alg'}
            </span>
            <code className="af-mono" style={{ color: 'var(--text-secondary)', wordBreak: 'break-all' }}>
              {t.preview}
            </code>
            {t.issuer && <span style={{ color: 'var(--text-tertiary)' }}>from {t.issuer}</span>}
          </div>
        ))}
      </div>
    );
  };

  const tabs = [
    {
      key: 'targets',
      kind: 'targets',
      label: 'Targets',
      count: eligibility ? `${eligibility.eligible} / ${eligibility.total}` : undefined,
      render: () => (
        <VectorSelector
          category={category}
          targetId={targetId}
          tool={toolKey}
          toolName={tool?.name || toolKey}
          scanUnit={eligibility?.scan_unit}
          selectionData={selectionData}
          selectionLoading={draft.status === 'loading'}
          selectionError={selectionError}
          stagedSelection={draft.selection}
          onStagedSelectionChange={handleStagedSelectionChange}
          onReload={draft.reload}
        />
      ),
    },
    ...(groups.length > 0
      ? [
          {
            key: 'options',
            kind: 'options',
            label: 'Options',
            count: draft.setCount > 0 ? `${draft.setCount} set` : undefined,
            render: () => (
              <div className="d-flex flex-column gap-3">
                {renderCoveragePanel()}
                {renderFoundTokens()}
                <SettingsPane groups={optionGroups} />
                {note && (
                  <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
                    {note}
                  </div>
                )}
              </div>
            ),
          },
        ]
      : []),
    {
      key: 'what-runs',
      kind: 'what-runs',
      label: 'What runs',
      render: () => (
        <div className="d-flex flex-column gap-3">
          {renderCoveragePanel()}
          {renderFoundTokens()}
          {note && (
            <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
              {note}
            </div>
          )}
          {!eligibility && !note && (
            <div style={{ fontSize: 'var(--font-size-13)', color: 'var(--text-secondary)' }}>
              {tool?.name || toolKey} runs against the targets selected on the Targets tab with the
              saved options.
            </div>
          )}
        </div>
      ),
    },
  ];

  const lead = activeTarget?.scope_target
    ? `${activeTarget.scope_target} \u00b7 Attack testing`
    : 'Attack testing';

  return (
    <ConfigureToolSheet
      show={show}
      onHide={handleClose}
      size="xl"
      title={`Configure ${tool?.name || 'attack tool'}`}
      lead={lead}
      tabs={tabs}
      draft={draft}
    />
  );
}

export default VectorToolConfigModal;
