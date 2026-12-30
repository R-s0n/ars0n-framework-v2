import React, { useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import {
  Button,
  Callout,
  DataTable,
  EmptyState,
  ErrorBanner,
  InlineConfirm,
  OverflowMenu,
  StatusPill,
} from '../components/ui';
import { showToast } from '../components/ui/ToastProvider';
import { useAuth } from '../contexts/AuthContext';
import { TARGET_TYPES, targetTypeById } from '../data/targetTypes';
import { useNow } from '../scan/useNow';
import {
  STATUS_WORDS,
  formatCount,
  formatDate,
  formatElapsedClock,
  matchesQuery,
  normalizeScanStatus,
  parseServerTime,
} from '../utils/formatters';
import ScopeRulesModal from '../modals/ScopeRulesModal';
import { WorkspaceContext } from './WorkspaceContext';

const STATUS_SORT_ORDER = new Map(
  STATUS_WORDS.map((word, idx) => [word.toLowerCase(), idx])
);

function formatAndList(items) {
  if (items.length === 0) return '';
  if (items.length === 1) return items[0];
  if (items.length === 2) return `${items[0]} and ${items[1]}`;
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

function summarizeDeletedMetrics(targets, metricsMap, definitionsMap) {
  const totalsByLabel = new Map();
  for (const t of targets) {
    const rowMetrics = metricsMap[t.id] || {};
    const defs = definitionsMap[t.type] || [];
    for (const def of defs) {
      const val = rowMetrics[def.key];
      if (typeof val === 'number' && val > 0) {
        const lowerLabel = String(def.label || def.key).toLowerCase();
        totalsByLabel.set(lowerLabel, (totalsByLabel.get(lowerLabel) || 0) + val);
      }
    }
  }
  const parts = [];
  for (const [label, sum] of totalsByLabel.entries()) {
    parts.push(`${formatCount(sum)} ${label}`);
  }
  return formatAndList(parts);
}

function resolveWorkflowState(target, typeRec, latestSessions, sessionsHitLimit, latestRuns, hasLatestRuns) {
  if (typeRec?.hasAutoScan) {
    const sess = latestSessions[target.id];
    if (!sess) {
      if (sessionsHitLimit) {
        return { kind: 'unknown', label: '-', statusKey: null, startedAt: null };
      }
      return { kind: 'status', label: 'Not run', statusKey: 'not_run', startedAt: null };
    }
    const raw = String(sess.status || '').toLowerCase();
    const norm = normalizeScanStatus(raw, { pendingMeans: 'queued' });
    const startedAt = parseServerTime(sess.started_at);
    return {
      kind: 'status',
      label: norm.label,
      statusKey: norm.key,
      startedAt: norm.key === 'running' ? startedAt : null,
    };
  }

  if (hasLatestRuns) {
    const latest = latestRuns?.[target.id];
    if (!latest) {
      return { kind: 'status', label: 'Not run', statusKey: 'not_run', startedAt: null };
    }
    const norm = normalizeScanStatus(latest.status, { pendingMeans: 'running' });
    const startedAt = parseServerTime(latest.started_at);
    return {
      kind: 'status',
      label: norm.label,
      statusKey: norm.key,
      startedAt: norm.key === 'running' ? startedAt : null,
    };
  }

  return {
    kind: 'unrecorded',
    label: '-',
    statusKey: null,
    startedAt: null,
    title: 'Recorded once run history ships',
  };
}

/**
 * Full-page Scope targets view at #/targets (BUILD-SPEC 1.12).
 * Generic columns work across every registered TargetTypeRecord in TARGET_TYPES.
 */
export default function TargetsPage({
  scopeTargets: scopeTargetsProp = null,
  activeTarget: activeTargetProp = null,
  autoScan: autoScanProp = null,
  isWildfireRunning: isWildfireProp = null,
  targetTypes = TARGET_TYPES,
  onSelectTarget = null,
  onDeleteTarget = null,
  onAddTarget = null,
  onOpenImport = null,
  onExport = null,
  onManageAccess = null,
}) {
  const ctxWs = useContext(WorkspaceContext);
  const { user, isAdmin } = useAuth();
  const ws = ctxWs || {};

  const scopeTargets = scopeTargetsProp ?? ws.scopeTargets ?? [];
  const activeTarget = activeTargetProp !== undefined && activeTargetProp !== null
    ? activeTargetProp
    : (scopeTargetsProp ? null : ws.activeTarget ?? null);
  const autoScan = autoScanProp ?? ws.autoScan ?? null;
  const isWildfireRunning = isWildfireProp ?? Boolean(ws.isWildfireRunning);

  const selectTargetFn = onSelectTarget || ws.selectTarget;
  const deleteTargetFn = onDeleteTarget || ws.handleDelete;
  const addTargetFn = onAddTarget || ws.handleOpen;
  const openImportFn = onOpenImport || (() => ws.setMethodChooserIntent?.('file'));
  const exportFn = onExport || ws.handleOpenExportModal;
  const manageAccessFn = onManageAccess || ws.setAccessModalTarget;

  const typeOrderMap = useMemo(
    () => new Map(targetTypes.map((rec, idx) => [rec.id, idx])),
    [targetTypes]
  );
  const typeRecMap = useMemo(
    () => new Map(targetTypes.map((rec) => [rec.id, rec])),
    [targetTypes]
  );

  const [selectedType, setSelectedType] = useState(() => {
    if (activeTarget?.type && targetTypes.some((t) => t.id === activeTarget.type)) {
      return activeTarget.type;
    }
    return 'all';
  });
  const [searchQuery, setSearchQuery] = useState('');
  const [onlyFindings, setOnlyFindings] = useState(false);
  const [onlyRestricted, setOnlyRestricted] = useState(false);
  const [sort, setSort] = useState({ key: 'scope_target', dir: 'asc' });
  const [selectedIds, setSelectedIds] = useState(() => new Set());

  const [metrics, setMetrics] = useState({});
  const [definitions, setDefinitions] = useState({});
  const [targetChanges, setTargetChanges] = useState({});
  const [latestRuns, setLatestRuns] = useState(null);
  const [hasLatestRuns, setHasLatestRuns] = useState(false);
  const [metricsLoading, setMetricsLoading] = useState(true);
  const [metricsError, setMetricsError] = useState(false);

  const [latestSessions, setLatestSessions] = useState({});
  const [sessionsHitLimit, setSessionsHitLimit] = useState(false);

  const [deleteQueue, setDeleteQueue] = useState(null);
  const [deletingProgress, setDeletingProgress] = useState(null);
  const [deleteFailures, setDeleteFailures] = useState([]);
  const [rulesTarget, setRulesTarget] = useState(null);

  const selectAllRef = useRef(null);

  const loadMetricsAndSessions = useCallback(async () => {
    setMetricsLoading(true);
    setMetricsError(false);

    const anyHasAutoScan = targetTypes.some((t) => t.hasAutoScan);

    const metricsPromise = fetch('/api/scope-target-metrics')
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        setMetrics(data.metrics || {});
        setDefinitions(data.definitions || {});
        setTargetChanges(data.changes || {});
        if (Object.prototype.hasOwnProperty.call(data, 'latest_runs')) {
          setHasLatestRuns(true);
          setLatestRuns(data.latest_runs || {});
        } else {
          setHasLatestRuns(false);
          setLatestRuns(null);
        }
      })
      .catch(() => {
        setMetricsError(true);
      });

    const sessionsPromise = anyHasAutoScan
      ? fetch('/api/api/auto-scan/sessions')
          .then(async (res) => {
            if (!res.ok) return;
            const list = await res.json();
            if (!Array.isArray(list)) return;
            setSessionsHitLimit(list.length >= 100);
            const newestByTarget = {};
            for (const row of list) {
              const tid = row.scope_target_id || row.target_id;
              if (!tid) continue;
              const prev = newestByTarget[tid];
              const rowTime = parseServerTime(row.started_at) || 0;
              const prevTime = prev ? (parseServerTime(prev.started_at) || 0) : -1;
              if (!prev || rowTime > prevTime) {
                newestByTarget[tid] = row;
              }
            }
            setLatestSessions(newestByTarget);
          })
          .catch(() => {
            // Best effort; Workflow state falls back gracefully.
          })
      : Promise.resolve();

    await Promise.all([metricsPromise, sessionsPromise]);
    setMetricsLoading(false);
  }, [targetTypes]);

  useEffect(() => {
    loadMetricsAndSessions();
  }, [loadMetricsAndSessions]);

  const switchDisabledReason = useMemo(() => {
    if (isWildfireRunning) {
      return 'Wildfire is moving through your targets. Cancel Wildfire to switch targets.';
    }
    return '';
  }, [isWildfireRunning]);

  const switchDisabled = Boolean(switchDisabledReason);

  const countByType = useMemo(() => {
    const counts = new Map();
    for (const rec of targetTypes) counts.set(rec.id, 0);
    for (const t of scopeTargets) {
      counts.set(t.type, (counts.get(t.type) || 0) + 1);
    }
    return counts;
  }, [scopeTargets, targetTypes]);

  const targetsInSelectedType = useMemo(() => {
    if (selectedType === 'all') return scopeTargets;
    return scopeTargets.filter((t) => t.type === selectedType);
  }, [scopeTargets, selectedType]);

  const findingsCountInType = useMemo(
    () =>
      targetsInSelectedType.filter((t) => {
        const f = metrics[t.id]?.findings;
        return typeof f === 'number' && f > 0;
      }).length,
    [targetsInSelectedType, metrics]
  );

  const restrictedCountInType = useMemo(
    () => targetsInSelectedType.filter((t) => t.visibility === 'restricted').length,
    [targetsInSelectedType]
  );

  const workflowStatesById = useMemo(() => {
    const map = new Map();
    for (const t of scopeTargets) {
      const rec = typeRecMap.get(t.type) || targetTypeById(t.type);
      map.set(
        t.id,
        resolveWorkflowState(t, rec, latestSessions, sessionsHitLimit, latestRuns, hasLatestRuns)
      );
    }
    return map;
  }, [scopeTargets, typeRecMap, latestSessions, sessionsHitLimit, latestRuns, hasLatestRuns]);

  const anyRunningRow = useMemo(() => {
    for (const st of workflowStatesById.values()) {
      if (st.statusKey === 'running' && st.startedAt) return true;
    }
    return false;
  }, [workflowStatesById]);

  const nowMs = useNow('second', anyRunningRow);

  const visibleTargets = useMemo(() => {
    const q = searchQuery.trim();
    const filtered = targetsInSelectedType.filter((t) => {
      if (q && !matchesQuery(t.scope_target || '', q)) return false;
      if (onlyFindings) {
        const f = metrics[t.id]?.findings;
        if (!(typeof f === 'number' && f > 0)) return false;
      }
      if (onlyRestricted && t.visibility !== 'restricted') return false;
      return true;
    });

    const sorted = [...filtered].sort((a, b) => {
      const mul = sort.dir === 'asc' ? 1 : -1;
      if (sort.key === 'scope_target') {
        return mul * String(a.scope_target || '').localeCompare(String(b.scope_target || ''));
      }
      if (sort.key === 'type') {
        const ai = typeOrderMap.get(a.type) ?? 999;
        const bi = typeOrderMap.get(b.type) ?? 999;
        if (ai !== bi) return mul * (ai - bi);
        return String(a.scope_target || '').localeCompare(String(b.scope_target || ''));
      }
      if (sort.key === 'assets') {
        const recA = typeRecMap.get(a.type) || targetTypeById(a.type);
        const recB = typeRecMap.get(b.type) || targetTypeById(b.type);
        const valA = recA?.headlineMetric ? metrics[a.id]?.[recA.headlineMetric.key] : undefined;
        const valB = recB?.headlineMetric ? metrics[b.id]?.[recB.headlineMetric.key] : undefined;
        const numA = typeof valA === 'number' ? valA : -1;
        const numB = typeof valB === 'number' ? valB : -1;
        if (numA !== numB) return mul * (numA - numB);
        return String(a.scope_target || '').localeCompare(String(b.scope_target || ''));
      }
      if (sort.key === 'findings') {
        const valA = metrics[a.id]?.findings;
        const valB = metrics[b.id]?.findings;
        const numA = typeof valA === 'number' ? valA : -1;
        const numB = typeof valB === 'number' ? valB : -1;
        if (numA !== numB) return mul * (numA - numB);
        return String(a.scope_target || '').localeCompare(String(b.scope_target || ''));
      }
      if (sort.key === 'state') {
        const stA = workflowStatesById.get(a.id);
        const stB = workflowStatesById.get(b.id);
        const rankA = stA?.kind === 'status' ? (STATUS_SORT_ORDER.get(stA.label.toLowerCase()) ?? 99) : 999;
        const rankB = stB?.kind === 'status' ? (STATUS_SORT_ORDER.get(stB.label.toLowerCase()) ?? 99) : 999;
        if (rankA !== rankB) return mul * (rankA - rankB);
        return String(a.scope_target || '').localeCompare(String(b.scope_target || ''));
      }
      if (sort.key === 'created') {
        const tsA = parseServerTime(a.created_at) ?? -1;
        const tsB = parseServerTime(b.created_at) ?? -1;
        if (tsA !== tsB) return mul * (tsA - tsB);
        return String(a.scope_target || '').localeCompare(String(b.scope_target || ''));
      }
      return 0;
    });

    return sorted;
  }, [
    targetsInSelectedType,
    searchQuery,
    onlyFindings,
    onlyRestricted,
    metrics,
    sort,
    typeOrderMap,
    typeRecMap,
    workflowStatesById,
  ]);

  const handleChangeType = (nextType) => {
    setSelectedType(nextType);
    setSelectedIds(new Set());
    setOnlyRestricted(false);
    setDeleteQueue(null);
    setDeleteFailures([]);
  };

  const toggleSort = (key, defaultDir = 'asc') => {
    setSort((prev) => {
      if (prev.key === key) {
        return { key, dir: prev.dir === 'asc' ? 'desc' : 'asc' };
      }
      return { key, dir: defaultDir };
    });
  };

  const toggleRowSelection = (id) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const visibleSelectedCount = useMemo(
    () => visibleTargets.filter((t) => selectedIds.has(t.id)).length,
    [visibleTargets, selectedIds]
  );

  const allVisibleSelected = visibleTargets.length > 0 && visibleSelectedCount === visibleTargets.length;
  const someVisibleSelected = visibleSelectedCount > 0 && !allVisibleSelected;

  useEffect(() => {
    if (selectAllRef.current) {
      selectAllRef.current.indeterminate = someVisibleSelected;
    }
  }, [someVisibleSelected]);

  const toggleAllVisible = () => {
    if (allVisibleSelected) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(visibleTargets.map((t) => t.id)));
    }
  };

  const selectedTargetsList = useMemo(
    () => scopeTargets.filter((t) => selectedIds.has(t.id)),
    [scopeTargets, selectedIds]
  );

  const openDeleteConfirm = (list) => {
    if (!Array.isArray(list) || list.length === 0) return;
    setDeleteFailures([]);
    setDeleteQueue(list);
  };

  const handleConfirmDelete = async () => {
    if (!deleteQueue || deleteQueue.length === 0 || !deleteTargetFn) return;
    const total = deleteQueue.length;
    const failures = [];
    let succeeded = 0;

    setDeleteFailures([]);
    for (let i = 0; i < total; i += 1) {
      const target = deleteQueue[i];
      setDeletingProgress({ done: i + 1, total });
      try {
        const res = await deleteTargetFn(target.id);
        if (res && res.ok === false) {
          failures.push({ target, reason: res.error || 'Could not delete target.' });
        } else {
          succeeded += 1;
        }
      } catch (err) {
        failures.push({ target, reason: err?.message || 'Could not delete target.' });
      }
    }

    setDeletingProgress(null);
    await loadMetricsAndSessions();

    if (failures.length === 0) {
      setDeleteQueue(null);
      setSelectedIds(new Set());
      showToast({
        variant: 'success',
        title: `Deleted ${succeeded} ${succeeded === 1 ? 'target' : 'targets'}`,
      });
    } else {
      const failedIds = new Set(failures.map((f) => f.target.id));
      setSelectedIds(failedIds);
      setDeleteFailures(failures);
      setDeleteQueue(failures.map((f) => f.target));
    }
  };

  const buildDeleteCopy = (list) => {
    if (!list || list.length === 0) return { title: '', body: '', confirmLabel: '' };
    const n = list.length;
    let title;
    if (n === 1) {
      title = `Delete ${list[0].scope_target}?`;
    } else {
      const distinctTypes = new Set(list.map((t) => t.type));
      if (distinctTypes.size === 1) {
        const onlyType = [...distinctTypes][0];
        const rec = typeRecMap.get(onlyType) || targetTypeById(onlyType);
        title = `Delete ${n} ${rec?.labelInSentence || onlyType.toLowerCase()} targets?`;
      } else {
        title = `Delete ${n} targets?`;
      }
    }

    const metricList = summarizeDeletedMetrics(list, metrics, definitions);
    let body = metricList
      ? `This can't be undone. Their scans, results and notes go too: ${metricList}.`
      : "This can't be undone. Their scans, results and notes go too.";

    if (activeTarget && list.some((t) => t.id === activeTarget.id)) {
      body += ` ${activeTarget.scope_target} is your active target. The workspace switches to the next target.`;
    }

    const confirmLabel = `Delete ${n} ${n === 1 ? 'target' : 'targets'}`;

    return { title, body, confirmLabel };
  };

  const assetsHeaderTitle = useMemo(() => {
    const nouns = targetTypes
      .map((t) => t.headlineMetric?.noun)
      .filter(Boolean);
    return `The type's headline count: ${nouns.join(', ')}`;
  }, [targetTypes]);

  const sortHeaderButton = (colKey, label, defaultDir = 'asc', title = undefined) => {
    const active = sort.key === colKey;
    return (
      <button
        type="button"
        className="af-sort-btn"
        title={title}
        onClick={() => toggleSort(colKey, defaultDir)}
      >
        <span>{label}</span>
        {active && (
          <i
            className={`bi ${sort.dir === 'asc' ? 'bi-chevron-up' : 'bi-chevron-down'}`}
            aria-hidden="true"
          />
        )}
      </button>
    );
  };

  const columns = [
    {
      key: 'select',
      sortable: false,
      label: (
        <input
          ref={selectAllRef}
          type="checkbox"
          aria-label="Select all filtered targets"
          checked={allVisibleSelected}
          onChange={toggleAllVisible}
        />
      ),
      render: (t) => (
        <input
          type="checkbox"
          aria-label={`Select ${t.scope_target}`}
          checked={selectedIds.has(t.id)}
          onClick={(e) => e.stopPropagation()}
          onChange={() => toggleRowSelection(t.id)}
        />
      ),
    },
    {
      key: 'scope_target',
      sortable: false,
      label: sortHeaderButton('scope_target', 'Scope target', 'asc'),
      render: (t) => {
        const ch = targetChanges[t.id];
        const freshTotal = (Number(ch?.new) || 0) + (Number(ch?.back) || 0);
        return (
          <span className="af-targets-name-cell">
            <span className="af-mono af-targets-name">{t.scope_target}</span>
            {activeTarget?.id === t.id && <span className="af-badge">Active</span>}
            {freshTotal > 0 && (
              <span className="af-fresh-pill">{`${formatCount(freshTotal)} new`}</span>
            )}
            {t.visibility === 'restricted' && <span className="af-badge">Restricted</span>}
          </span>
        );
      },
    },
    {
      key: 'type',
      sortable: false,
      label: sortHeaderButton('type', 'Type', 'asc'),
      render: (t) => {
        const rec = typeRecMap.get(t.type) || targetTypeById(t.type);
        return <span className="af-type-tag">{rec?.tag || t.type}</span>;
      },
    },
    {
      key: 'assets',
      sortable: false,
      label: sortHeaderButton('assets', 'Assets', 'desc', assetsHeaderTitle),
      render: (t) => {
        if (metricsLoading) {
          return <span className="af-stat-skel" aria-hidden="true" />;
        }
        const rec = typeRecMap.get(t.type) || targetTypeById(t.type);
        const rowMetrics = metrics[t.id] || {};
        const defs = definitions[t.type] || [];
        const tipParts = [];
        for (const def of defs) {
          const v = rowMetrics[def.key];
          if (typeof v === 'number') {
            tipParts.push(`${def.label} ${formatCount(v)}`);
          }
        }
        const cellTitle = tipParts.length > 0 ? tipParts.join(' \u00b7 ') : undefined;
        const hm = rec?.headlineMetric;
        const val = hm ? rowMetrics[hm.key] : undefined;
        if (typeof val !== 'number') {
          return (
            <span data-metric-empty="" className="af-overview-quiet" title={cellTitle}>
              -
            </span>
          );
        }
        const noun = val === 1 ? hm.nounOne : hm.noun;
        return (
          <span
            className={`af-tabular${val === 0 ? ' af-overview-quiet' : ''}`}
            title={cellTitle}
          >
            {formatCount(val)} {noun}
          </span>
        );
      },
    },
    {
      key: 'findings',
      sortable: false,
      label: sortHeaderButton('findings', 'Findings', 'desc'),
      align: 'right',
      render: (t) => {
        if (metricsLoading) {
          return <span className="af-stat-skel" aria-hidden="true" />;
        }
        const val = metrics[t.id]?.findings;
        if (typeof val !== 'number') {
          return (
            <span data-metric-empty="" className="af-overview-quiet">
              -
            </span>
          );
        }
        return (
          <span className={`af-tabular${val === 0 ? ' af-overview-quiet' : ''}`}>
            {formatCount(val)}
          </span>
        );
      },
    },
    {
      key: 'state',
      sortable: false,
      label: sortHeaderButton('state', 'Workflow state', 'asc'),
      render: (t) => {
        if (metricsLoading) {
          return <span className="af-stat-skel" aria-hidden="true" />;
        }
        const st = workflowStatesById.get(t.id);
        if (!st || st.kind !== 'status') {
          return (
            <span className="af-overview-quiet" title={st?.title}>
              -
            </span>
          );
        }
        const suffix =
          st.statusKey === 'running' && st.startedAt
            ? formatElapsedClock(Math.max(0, nowMs - st.startedAt))
            : undefined;
        return <StatusPill status={st.statusKey} suffix={suffix} />;
      },
    },
    {
      key: 'created',
      sortable: false,
      label: sortHeaderButton('created', 'Created', 'desc'),
      render: (t) => {
        const formatted = t.created_at ? formatDate(t.created_at) : '';
        return <span className="af-mono af-overview-quiet">{formatted || '-'}</span>;
      },
    },
    {
      key: 'actions',
      sortable: false,
      label: <span className="visually-hidden">Actions</span>,
      align: 'right',
      render: (t) => {
        const rec = typeRecMap.get(t.type) || targetTypeById(t.type);
        const isCurrent = activeTarget?.id === t.id;
        const items = [
          {
            id: 'make-active',
            label: 'Make active',
            disabled: isCurrent || switchDisabled,
            onClick: () => selectTargetFn?.(t),
          },
        ];
        if (t.can_manage_access !== false && manageAccessFn) {
          items.push({
            id: 'manage-access',
            label: 'Manage access',
            onClick: () => manageAccessFn(t),
          });
        }
        items.push({ id: 'scope-rules', label: 'Scope rules', onClick: () => setRulesTarget(t) });
        for (const extra of rec?.rowActions || []) {
          items.push({
            id: extra.id,
            label: extra.label,
            onClick: () => extra.run(t),
          });
        }
        items.push({ type: 'separator' });
        items.push({
          id: 'delete',
          label: 'Delete',
          tone: 'danger',
          onClick: () => openDeleteConfirm([t]),
        });

        return (
          <div onClick={(e) => e.stopPropagation()}>
            <OverflowMenu
              label={`Actions for ${t.scope_target}`}
              items={items}
              renderTrigger={(triggerProps) => (
                <button
                  {...triggerProps}
                  type="button"
                  className="af-ui-btn af-ui-btn--ghost af-ui-btn--sm af-targets-row-menu"
                  aria-label={`Actions for ${t.scope_target}`}
                >
                  <i className="bi bi-three-dots-vertical" aria-hidden="true" />
                </button>
              )}
            />
          </div>
        );
      },
    },
  ];

  const hasActiveFilters = Boolean(searchQuery.trim() || onlyFindings || onlyRestricted);
  const selectedTypeRec = selectedType !== 'all'
    ? (typeRecMap.get(selectedType) || targetTypeById(selectedType))
    : null;
  const useSelectForTypes = targetTypes.length > 4;
  const deleteCopy = buildDeleteCopy(deleteQueue);

  return (
    <div className="af-section-pane af-targets-page" data-view="targets">
      <header className="af-sec-head">
        <div className="af-sec-title">
          <h1 id="af-section-title" tabIndex={-1}>
            Scope targets
          </h1>
          <p className="af-sec-lead">
            {formatCount(scopeTargets.length)} {scopeTargets.length === 1 ? 'target' : 'targets'} {'\u00b7'} a hyphen means not recorded yet
          </p>
        </div>
        <div className="af-sec-actions">
          <Button tier="primary" size="md" onClick={addTargetFn}>
            Add scope target
          </Button>
          <Button tier="secondary" size="md" onClick={openImportFn}>
            Import
          </Button>
        </div>
      </header>

      <div className="af-targets-fbar">
        {useSelectForTypes ? (
          <select
            className="af-select af-targets-type-select"
            aria-label="Target type"
            value={selectedType}
            onChange={(e) => handleChangeType(e.target.value)}
          >
            <option value="all">
              All types ({formatCount(scopeTargets.length)})
            </option>
            {targetTypes.map((rec) => (
              <option key={rec.id} value={rec.id}>
                {rec.label} ({formatCount(countByType.get(rec.id) || 0)})
              </option>
            ))}
          </select>
        ) : (
          <div className="af-targets-type-group" role="group" aria-label="Target type">
            <button
              type="button"
              className="af-chip"
              aria-pressed={selectedType === 'all'}
              onClick={() => handleChangeType('all')}
            >
              <span>All</span>{' '}
              <span className="af-chip-n">{formatCount(scopeTargets.length)}</span>
            </button>
            {targetTypes.map((rec) => (
              <button
                key={rec.id}
                type="button"
                className="af-chip"
                aria-pressed={selectedType === rec.id}
                onClick={() => handleChangeType(rec.id)}
              >
                <span>{rec.label}</span>{' '}
                <span className="af-chip-n">{formatCount(countByType.get(rec.id) || 0)}</span>
              </button>
            ))}
          </div>
        )}

        <div className="af-targets-search">
          <i className="bi bi-search af-targets-search-ico" aria-hidden="true" />
          <input
            type="search"
            className="af-input af-targets-search-input"
            aria-label="Filter targets"
            placeholder="Filter targets… (-term to exclude)"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>

        <button
          type="button"
          className="af-chip"
          aria-pressed={onlyFindings}
          onClick={() => setOnlyFindings((v) => !v)}
        >
          <span>Has findings</span>{' '}
          <span className="af-chip-n">{formatCount(findingsCountInType)}</span>
        </button>

        {restrictedCountInType > 0 && (
          <button
            type="button"
            className="af-chip"
            aria-pressed={onlyRestricted}
            onClick={() => setOnlyRestricted((v) => !v)}
          >
            <span>Restricted</span>{' '}
            <span className="af-chip-n">{formatCount(restrictedCountInType)}</span>
          </button>
        )}

        <span className="af-targets-count">
          <strong>{formatCount(visibleTargets.length)}</strong> of {formatCount(scopeTargets.length)}
        </span>
      </div>

      {selectedIds.size > 0 && (
        <div className="af-targets-bulk" role="region" aria-label="Bulk actions">
          <strong>{formatCount(selectedIds.size)} selected</strong>
          {(!user || isAdmin) && (
            <Button
              tier="secondary"
              size="sm"
              onClick={() => exportFn?.([...selectedIds])}
            >
              Export
            </Button>
          )}
          <Button
            tier="secondary"
            size="sm"
            onClick={() => openDeleteConfirm(selectedTargetsList)}
          >
            Delete {formatCount(selectedIds.size)} {selectedIds.size === 1 ? 'target' : 'targets'}
          </Button>
          <Button
            tier="link"
            size="sm"
            className="af-targets-bulk-clear"
            onClick={() => setSelectedIds(new Set())}
          >
            Clear selection
          </Button>
        </div>
      )}

      <InlineConfirm
        open={Boolean(deleteQueue && deleteQueue.length > 0)}
        tone="danger"
        title={deleteCopy.title}
        body={deleteCopy.body}
        confirmLabel={`Delete ${String(deleteCopy.confirmLabel || '').replace(/^Delete\s+/i, '')}`}
        pending={Boolean(deletingProgress)}
        pendingLabel={
          deletingProgress
            ? `Deleting ${deletingProgress.done} of ${deletingProgress.total}\u2026`
            : null
        }
        error={
          deleteFailures.length > 0
            ? deleteFailures.map((f) => (
                <div key={f.target.id}>
                  {f.target.scope_target}: {f.reason}
                </div>
              ))
            : null
        }
        cancelLabel="Cancel"
        onCancel={() => {
          if (deletingProgress) return;
          setDeleteQueue(null);
          setDeleteFailures([]);
        }}
        onConfirm={handleConfirmDelete}
      />

      {switchDisabled && (
        <Callout tone="warning" compact>
          {switchDisabledReason}
        </Callout>
      )}

      {metricsError && (
        <ErrorBanner
          error="Couldn't load target metrics. The list still works."
          onRetry={loadMetricsAndSessions}
        />
      )}

      {targetsInSelectedType.length === 0 ? (
        <EmptyState
          title={
            selectedTypeRec
              ? `No ${selectedTypeRec.labelInSentence} targets yet`
              : 'No scope targets yet'
          }
          description={
            selectedTypeRec
              ? `Add one to start the ${selectedTypeRec.label} workflow.`
              : 'Add a scope target to get started.'
          }
        />
      ) : visibleTargets.length === 0 && hasActiveFilters ? (
        <EmptyState
          title="No targets match these filters"
          description="Try a different search term or clear your active filters."
          action={
            <Button
              tier="link"
              size="sm"
              onClick={() => {
                setSearchQuery('');
                setOnlyFindings(false);
                setOnlyRestricted(false);
              }}
            >
              Clear filters
            </Button>
          }
        />
      ) : (
        <DataTable
          className={`af-targets-table${switchDisabled ? ' is-switch-disabled' : ''}`}
          columns={columns}
          columnCap={columns.length}
          filter={false}
          rows={visibleTargets}
          rowKey={(t) => t.id}
          maxHeight={null}
          onRowClick={switchDisabled ? null : (t) => selectTargetFn?.(t)}
        />
      )}
      {rulesTarget && <ScopeRulesModal target={rulesTarget} onHide={() => setRulesTarget(null)} />}
    </div>
  );
}
