import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Button, DataTable, ErrorBanner, LoadingState, StatusPill } from '../../components/ui';
import { showToast } from '../../components/ui/ToastProvider';
import { formatCount } from '../../utils/formatters';

const STEP_TITLES = {
  // Wildcard workflow
  'active-enumeration': 'Active enumeration',
  'subdomain-scraping': 'Subdomain scraping',
  'consolidate-round-1': 'Consolidate and probe, round 1',
  'brute-force': 'Brute force',
  'consolidate-round-2': 'Consolidate and probe, round 2',
  'javascript-discovery': 'JavaScript discovery',
  'consolidate-round-3': 'Consolidate and probe, round 3',
  'decision-point': 'Decision point',
  'url-workflow': 'URL workflow',
  nuclei: 'Nuclei',
  // URL workflow
  'starting-point': 'Starting point',
  'request-flows': 'Request flows',
  authentication: 'Authentication',
  authorization: 'Authorization',
  'archive-js-mining': 'Archive and JavaScript mining',
  'live-crawling': 'Live crawling',
  endpoints: 'Endpoints',
  'hidden-vectors-chunking': 'Hidden vectors, parameter enumeration',
  'hidden-vectors-brute-force': 'Hidden vectors, brute force',
  'access-bypass': '403 and access bypass',
  graphql: 'GraphQL',
  'sensitive-leak': 'Secrets and data leaks',
  'exposed-git': 'Exposed Git directories',
  'attack-vectors': 'Attack vectors',
  xss: 'Cross-site scripting',
  sqli: 'SQL and NoSQL injection',
  cmdi: 'Command injection and SSTI',
  lfi: 'Local file inclusion',
  'redirect-ssrf': 'Server-side request forgery',
  cache: 'Web cache poisoning',
  smuggling: 'Request smuggling',
  misc: 'Miscellaneous',
  'threat-modeling': 'Threat modeling',
  'threat-model-results': 'Threat model results',
};

function statusMeta(status) {
  switch (status) {
    case 'running':
      return { pill: 'running', label: 'Running' };
    case 'finished':
      return { pill: 'completed', label: 'Finished' };
    case 'in_progress':
      return { pill: 'partial', label: 'In progress' };
    case 'not_started':
      return { pill: 'not_run', label: 'Not started' };
    default:
      return { pill: 'not_run', label: 'Not added' };
  }
}

function stepLabelFor(childType, slug, status) {
  if (status === 'not_added') return '-';
  if (status === 'finished') return 'All steps';
  if (status === 'not_started') {
    return childType === 'Wildcard' ? 'Active enumeration' : 'Starting point';
  }
  if (!slug) return '-';
  return STEP_TITLES[slug] || slug.replace(/-/g, ' ');
}

function filterItems(items, filter) {
  if (filter === 'not_added') return items.filter((it) => it.status === 'not_added');
  if (filter === 'in_progress') {
    return items.filter(
      (it) => it.status === 'running' || it.status === 'in_progress' || it.status === 'not_started'
    );
  }
  if (filter === 'finished') return items.filter((it) => it.status === 'finished');
  return items;
}

/**
 * Board 4: Shared body for nested workflow steps:
 * - Company 1.1.1 URL workflow (on-prem live web servers)
 * - Company 4.1 Wildcard workflow (consolidated root domains)
 * - Wildcard 4.1 URL workflow (live web servers)
 */
export default function NestedWorkflowStepBody({
  ws = {},
  childType = 'Wildcard',
  sectionId = '',
  workflowId = null,
}) {
  const parentId = ws?.activeTarget?.id || null;
  const parentType = ws?.activeTarget?.type || '';
  const parentWfKey = parentType ? parentType.toLowerCase() : '';
  const resolvedSectionId = sectionId || ws?.route?.sectionId || (childType === 'Wildcard' ? 'wildcard-workflow' : 'url-workflow');

  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filter, setFilter] = useState('all');
  const [busyBatch, setBusyBatch] = useState(false);
  const [busyRowName, setBusyRowName] = useState(null);

  const isWildcard = childType === 'Wildcard';
  const pluralNoun = isWildcard ? 'wildcard targets' : 'URL targets';
  const colPrimaryLabel = isWildcard ? 'Root domain' : 'Live web server';

  const loadChildren = useCallback(async () => {
    if (!parentId) {
      setItems([]);
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/scopetarget/${parentId}/children?type=${encodeURIComponent(childType)}`);
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(text || `Failed to load ${pluralNoun} (${res.status})`);
      }
      const data = await res.json();
      const list = Array.isArray(data?.items) ? data.items : [];
      setItems(list);
      if (typeof ws.setSectionChildTargets === 'function' && parentWfKey && resolvedSectionId) {
        ws.setSectionChildTargets(`${parentWfKey}/${resolvedSectionId}`, list);
      }
    } catch (err) {
      setError(err?.message || `Failed to load ${pluralNoun}.`);
    } finally {
      setLoading(false);
    }
  }, [parentId, childType, pluralNoun, ws.setSectionChildTargets, parentWfKey, resolvedSectionId]);

  useEffect(() => {
    loadChildren();
  }, [loadChildren]);

  const counts = useMemo(() => {
    let notAdded = 0;
    let inProgress = 0;
    let finished = 0;
    for (const it of items) {
      if (it.status === 'not_added') notAdded += 1;
      else if (it.status === 'finished') finished += 1;
      else inProgress += 1;
    }
    return { all: items.length, notAdded, inProgress, finished };
  }, [items]);

  const visibleItems = useMemo(() => filterItems(items, filter), [items, filter]);
  const addedTargetIds = useMemo(
    () => items.filter((it) => it.target_id).map((it) => it.target_id),
    [items]
  );
  const notAddedNames = useMemo(
    () => items.filter((it) => it.status === 'not_added').map((it) => it.name),
    [items]
  );

  const addChildren = async (values) => {
    if (!parentId || !values.length) return null;
    const payload = { type: childType, values };
    if (workflowId) payload.workflow_id = workflowId;
    const res = await fetch(`/api/scopetarget/${parentId}/children`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      const txt = await res.text().catch(() => '');
      throw new Error(txt || `Request failed (${res.status})`);
    }
    const data = await res.json();
    await ws.fetchScopeTargets?.();
    await loadChildren();
    ws.refreshTargetData?.();
    return data;
  };

  const handleBatchAdd = async () => {
    if (busyBatch || notAddedNames.length === 0) return;
    setBusyBatch(true);
    try {
      const slice = notAddedNames.slice(0, 500);
      const data = await addChildren(slice);
      const createdCount = data?.created?.length || 0;
      const reusedCount = data?.reused?.length || 0;
      const count = (n) => `${formatCount(n)} ${n === 1 ? (isWildcard ? 'wildcard target' : 'URL target') : pluralNoun}`;
      const already = `${count(reusedCount)} ${reusedCount === 1 ? 'was' : 'were'} already added`;
      showToast({
        variant: 'success',
        title: createdCount > 0 || reusedCount === 0 ? `Added ${count(createdCount)}` : already,
        ...(createdCount > 0 && reusedCount > 0 ? { message: `${already}.` } : {}),
      });
    } catch (err) {
      showToast({ variant: 'danger', title: err?.message || `Failed to add ${pluralNoun}` });
    } finally {
      setBusyBatch(false);
    }
  };

  const handleAddOne = async (row) => {
    if (!row?.name || busyRowName) return;
    setBusyRowName(row.name);
    try {
      const data = await addChildren([row.name]);
      showToast(data?.reused?.length > 0
        ? { variant: 'info', title: `${row.name} was already added` }
        : { variant: 'success', title: `Added ${row.name}` });
    } catch (err) {
      showToast({ variant: 'danger', title: err?.message || `Failed to add ${row.name}` });
    } finally {
      setBusyRowName(null);
    }
  };

  const handleOpenRow = async (row) => {
    if (!row?.target_id || busyRowName) return;
    setBusyRowName(row.name);
    try {
      // Store the parent link if this existing target was matched by name without one.
      if (!row.linked && parentId) {
        try {
          await addChildren([row.name]);
        } catch {
          // Opening the target still works even if linking fails (e.g. viewer role).
        }
      }
      const freshList = Array.isArray(ws.scopeTargets) ? ws.scopeTargets : [];
      const found = freshList.find((t) => t.id === row.target_id) || {
        id: row.target_id,
        type: childType,
        scope_target: row.name,
        parent_id: parentId,
        workflow_id: row.workflow_id || null,
      };
      ws.selectTarget?.(found);
    } finally {
      setBusyRowName(null);
    }
  };

  const handleAutoScanTargets = () => {
    if (!isWildcard || addedTargetIds.length === 0) return;
    if (typeof ws.openGlobalScansWithTargets === 'function') {
      ws.openGlobalScansWithTargets(addedTargetIds);
    } else if (typeof ws.navigate === 'function') {
      ws.navigate('#/global-scans');
    }
  };

  const footerNote =
    isWildcard && parentWfKey === 'company'
      ? 'Subdomains and live web servers found in these workflows flow back into Full attack surface when you consolidate it.'
      : 'Each row opens its own URL target workspace. Use the rail path or browser Back button to return here.';

  return (
    <div className="af-nested-pane">
      <div className="af-nested-toolbar">
        <div className="af-nested-chips" role="tablist" aria-label="Filter child targets">
          <button
            type="button"
            role="tab"
            aria-selected={filter === 'all'}
            className={`af-chip${filter === 'all' ? ' is-active' : ''}`}
            onClick={() => setFilter('all')}
          >
            <span>All</span>
            {' '}
            <span className="af-chip-count">{formatCount(counts.all)}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={filter === 'not_added'}
            className={`af-chip${filter === 'not_added' ? ' is-active' : ''}`}
            onClick={() => setFilter('not_added')}
          >
            <span>Not added</span>
            {' '}
            <span className="af-chip-count">{formatCount(counts.notAdded)}</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={filter === 'in_progress'}
            className={`af-chip${filter === 'in_progress' ? ' is-active' : ''}`}
            onClick={() => setFilter('in_progress')}
          >
            <span>In progress</span>
            {' '}
            <span className="af-chip-count">{formatCount(counts.inProgress)}</span>
          </button>
          {isWildcard && (
            <button
              type="button"
              role="tab"
              aria-selected={filter === 'finished'}
              className={`af-chip${filter === 'finished' ? ' is-active' : ''}`}
              onClick={() => setFilter('finished')}
            >
              <span>Finished</span>
              {' '}
              <span className="af-chip-count">{formatCount(counts.finished)}</span>
            </button>
          )}
        </div>

        <div className="af-nested-actions">
          {isWildcard && addedTargetIds.length > 0 && (
            <Button tier="secondary" size="lg" onClick={handleAutoScanTargets}>
              Auto scan these targets
            </Button>
          )}
          {counts.notAdded > 0 && (
            <Button
              tier="primary"
              size="lg"
              busy={busyBatch}
              busyLabel="Adding\u2026"
              onClick={handleBatchAdd}
            >
              {`Add ${formatCount(Math.min(counts.notAdded, 500))} ${counts.notAdded === 1 ? (isWildcard ? 'wildcard target' : 'URL target') : pluralNoun}`}
            </Button>
          )}
        </div>
      </div>

      {error && <ErrorBanner error={error} onRetry={loadChildren} />}

      {loading ? (
        <LoadingState message={`Loading ${pluralNoun}\u2026`} />
      ) : visibleItems.length === 0 ? (
        <div className="af-nested-empty">
          {items.length === 0
            ? `No ${pluralNoun} found yet.`
            : 'No targets match this filter.'}
        </div>
      ) : (
        <DataTable
          columnCap={7}
          columnsMenu={false}
          persist={false}
          noun={
            isWildcard
              ? { one: 'wildcard target', many: 'wildcard targets' }
              : { one: 'URL target', many: 'URL targets' }
          }
          columns={[
            {
              key: 'name',
              label: colPrimaryLabel,
              sortable: false,
              render: (row) => (
                <>
                  <span className="af-nested-name">{row.name}</span>
                  {row.linked_to && <span className="af-nested-step"> Linked to {row.linked_to}</span>}
                </>
              ),
            },
            {
              key: 'status',
              label: 'Status',
              sortable: false,
              render: (row) => {
                const st = statusMeta(row.status);
                return <StatusPill status={st.pill} label={st.label} />;
              },
            },
            {
              key: 'step',
              label: 'Current step',
              sortable: false,
              render: (row) => (
                <span className="af-nested-step">
                  {stepLabelFor(childType, row.current_step, row.status)}
                </span>
              ),
            },
            ...(isWildcard
              ? [
                  {
                    key: 'subdomains',
                    label: 'Subdomains',
                    align: 'end',
                    sortable: false,
                    render: (row) =>
                      typeof row.counts?.subdomains === 'number'
                        ? formatCount(row.counts.subdomains)
                        : '-',
                  },
                  {
                    key: 'live_servers',
                    label: 'Live web servers',
                    align: 'end',
                    sortable: false,
                    render: (row) =>
                      typeof row.counts?.live_servers === 'number'
                        ? formatCount(row.counts.live_servers)
                        : '-',
                  },
                  {
                    key: 'findings',
                    label: 'Findings',
                    align: 'end',
                    sortable: false,
                    render: (row) =>
                      typeof row.counts?.findings === 'number'
                        ? formatCount(row.counts.findings)
                        : '-',
                  },
                ]
              : [
                  {
                    key: 'endpoints',
                    label: 'Endpoints',
                    align: 'end',
                    sortable: false,
                    render: (row) =>
                      typeof row.counts?.endpoints === 'number'
                        ? formatCount(row.counts.endpoints)
                        : '-',
                  },
                  {
                    key: 'attack_vectors',
                    label: 'Attack vectors',
                    align: 'end',
                    sortable: false,
                    render: (row) =>
                      typeof row.counts?.attack_vectors === 'number'
                        ? formatCount(row.counts.attack_vectors)
                        : '-',
                  },
                  {
                    key: 'findings',
                    label: 'Findings',
                    align: 'end',
                    sortable: false,
                    render: (row) =>
                      typeof row.counts?.findings === 'number'
                        ? formatCount(row.counts.findings)
                        : '-',
                  },
                ]),
            {
              key: 'action',
              label: '',
              align: 'end',
              sortable: false,
              hideable: false,
              render: (row) => {
                const isBusy = busyRowName === row.name;
                return row.target_id ? (
                  <Button
                    tier="secondary"
                    size="sm"
                    busy={isBusy}
                    busyLabel="Opening\u2026"
                    onClick={() => handleOpenRow(row)}
                  >
                    Open
                  </Button>
                ) : (
                  <Button
                    tier="secondary"
                    size="sm"
                    busy={isBusy}
                    busyLabel="Adding\u2026"
                    onClick={() => handleAddOne(row)}
                  >
                    Add
                  </Button>
                );
              },
            },
          ]}
          rows={visibleItems}
          rowKey={(row) => row.target_id || row.name}
          maxHeight={null}
        />
      )}

      <p className="af-nested-note">{footerNote}</p>
    </div>
  );
}
