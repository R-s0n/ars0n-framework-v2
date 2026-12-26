import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { EmptyState, ErrorBanner } from './StateBlocks';
import Callout from './Callout';
import Button from './Button';
import FilterBar from './FilterBar';
import OverflowMenu from './OverflowMenu';
import InlineConfirm from './InlineConfirm';
import DetailDrawer from './DetailDrawer';
import VirtualizedTable from '../VirtualizedTable';
import { COLUMN_TYPES } from '../../data/columnTypes';
import { useDebounce } from '../../hooks/useDebounce';
import { useTableState, useCompactTablesPreference } from '../../utils/tableState';
import {
  compareByType,
  compareValues,
  downloadCsv,
  downloadJson,
  formatCount,
  matchesQuery,
} from '../../utils/formatters';

const UNIT_SEP = '\u001f';

function todayIsoDate() {
  const d = new Date();
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function normalizeSortInput(input) {
  if (!input) return [];
  const arr = Array.isArray(input) ? input : [input];
  return arr
    .filter((item) => item && item.key && (item.dir === 'asc' || item.dir === 'desc'))
    .slice(0, 3);
}

function stripExportExt(name) {
  return String(name || 'results').replace(/\.(csv|json)$/i, '');
}

function getColumnRawValue(col, row) {
  return col.accessor ? col.accessor(row) : row?.[col.key];
}

function getColumnSearchText(col, row) {
  if (col.searchValue) return String(col.searchValue(row) ?? '');
  const val = getColumnRawValue(col, row);
  if (val === null || val === undefined) return '';
  if (Array.isArray(val)) return val.join(' ');
  if (typeof val === 'object') {
    try {
      return JSON.stringify(val);
    } catch {
      return String(val);
    }
  }
  return String(val);
}

function getColumnCopyText(col, row) {
  if (col.copyValue) return String(col.copyValue(row) ?? '');
  if (col.exportValue) return String(col.exportValue(row) ?? '');
  const val = getColumnRawValue(col, row);
  return val === null || val === undefined ? '' : String(val);
}

/**
 * Standard row kebab items helper in fixed spec order (BUILD-SPEC 3.1.5):
 * Copy value, Open in new tab, Add as scope target, Send to replay, extra tool items, Delete (danger).
 */
export function standardRowActions({
  copy = null,
  url = null,
  onAddScopeTarget = null,
  onSendToReplay = null,
  onDelete = null,
  deleteLabel = 'Delete',
  deleteConfirm = null,
  extra = [],
} = {}) {
  return (row) => {
    const items = [];
    if (copy) {
      const val = typeof copy === 'function' ? copy(row) : copy;
      if (val) {
        items.push({
          key: 'copy',
          label: 'Copy value',
          icon: 'bi-clipboard',
          copyText: String(val),
        });
      }
    }
    if (url) {
      const href = typeof url === 'function' ? url(row) : url;
      if (href && /^https?:\/\//i.test(String(href))) {
        items.push({
          key: 'open',
          label: 'Open in new tab',
          icon: 'bi-box-arrow-up-right',
          href: String(href),
          external: true,
        });
      }
    }
    if (onAddScopeTarget) {
      items.push({
        key: 'add-scope-target',
        label: 'Add as scope target',
        icon: 'bi-bullseye',
        onSelect: () => onAddScopeTarget(row),
      });
    }
    if (onSendToReplay) {
      items.push({
        key: 'send-to-replay',
        label: 'Send to replay',
        icon: 'bi-arrow-repeat',
        onSelect: () => onSendToReplay(row),
      });
    }
    const extraItems = typeof extra === 'function' ? extra(row) : extra;
    if (Array.isArray(extraItems)) {
      items.push(...extraItems.filter(Boolean));
    }
    if (onDelete) {
      items.push({
        key: 'delete',
        label: deleteLabel,
        icon: 'bi-trash',
        tone: 'danger',
        confirm: typeof deleteConfirm === 'function' ? deleteConfirm(row) : deleteConfirm,
        onSelect: () => onDelete(row),
      });
    }
    return items;
  };
}

function RowKebabMenu({ row, identifier, rowActions, onRequestConfirm }) {
  const [copiedKey, setCopiedKey] = useState(null);

  useEffect(() => {
    if (!copiedKey) return undefined;
    const t = setTimeout(() => setCopiedKey(null), 1800);
    return () => clearTimeout(t);
  }, [copiedKey]);

  const rawItems = useMemo(() => {
    const list = typeof rowActions === 'function' ? rowActions(row) : [];
    return Array.isArray(list) ? list.filter(Boolean) : [];
  }, [rowActions, row]);

  if (rawItems.length === 0) return null;

  const regular = [];
  const danger = [];
  for (const act of rawItems) {
    if (act.tone === 'danger') danger.push(act);
    else regular.push(act);
  }

  const toMenuItem = (act) => {
    const isDisabled = Boolean(act.disabled);
    const disabledReason = typeof act.disabled === 'string' ? act.disabled : act.disabledReason;
    if (act.copyText !== undefined) {
      const isCopied = copiedKey === act.key;
      return {
        id: act.key,
        label: isCopied ? 'Copied' : act.label,
        icon: isCopied ? 'bi-check2' : act.icon,
        disabled: isDisabled,
        disabledReason,
        keepOpen: true,
        onClick: async () => {
          try {
            if (navigator.clipboard && navigator.clipboard.writeText) {
              await navigator.clipboard.writeText(act.copyText);
            }
            setCopiedKey(act.key);
          } catch {
            // Clipboard unavailable
          }
          act.onSelect?.(row);
        },
      };
    }
    return {
      id: act.key,
      label: act.label,
      icon: act.icon,
      href: act.href,
      external: act.external,
      tone: act.tone,
      disabled: isDisabled,
      disabledReason,
      onClick: () => {
        if (act.confirm) {
          onRequestConfirm(act);
        } else {
          act.onSelect?.(row);
        }
      },
    };
  };

  const menuItems = [
    ...regular.map(toMenuItem),
    ...(danger.length > 0 && regular.length > 0 ? [{ type: 'separator' }] : []),
    ...danger.map(toMenuItem),
  ];

  return (
    <OverflowMenu
      size="sm"
      align="right"
      label={`Actions for ${identifier}`}
      items={menuItems}
      onClick={(e) => e.stopPropagation()}
    />
  );
}

/**
 * Standardized DataTable v2 (BUILD-SPEC 3.1 through 3.4).
 * The only file allowed to render an HTML table element.
 */
function DataTable({
  tableId = null,
  noun = { one: 'row', many: 'rows' },
  columns = [],
  rows = [],
  rowKey = (r, i) => r?.id ?? i,
  filter = undefined,
  searchable = undefined,
  searchPlaceholder = undefined,
  onQueryChange = null,
  copyable = undefined,
  copyAccessor = null,
  copyLabel = undefined,
  exportable = undefined,
  exportFilename = undefined,
  exportFormats = ['csv', 'json'],
  facets = [],
  chips = [],
  hasExternalFilters = false,
  onClearExternalFilters = null,
  extraActions = null,
  selectedCount = 0,
  bulkActions = null,
  initialSort = null,
  sort: controlledSort = undefined,
  onSortChange = null,
  selectable = false,
  selectedKeys: controlledSelectedKeys = undefined,
  onSelectionChange = null,
  isRowSelectable = null,
  renderLockedCheck = null,
  rowCheckboxLabel = null,
  tbodyTestId = null,
  rowActions = null,
  onRowClick = null,
  detail = null,
  activeKey: controlledActiveKey = undefined,
  onActiveKeyChange = null,
  expandable = null,
  groupBy = null,
  columnsMenu = undefined,
  columnCap = 5,
  density = 'comfortable',
  status = 'ready',
  error = null,
  onRetry = null,
  loadingLabel = null,
  partial = null,
  runStrip = null,
  newRowKeys = null,
  stale = false,
  empty = null,
  emptyTitle = undefined,
  emptyDescription = undefined,
  filteredEmptyTitle = 'No rows match these filters',
  filteredEmptyDescription = undefined,
  notApplicable = null,
  virtualizeAbove = 500,
  maxHeight = '62vh',
  pagination = null,
  truncation = null,
  persist = true,
  caption = null,
  onFooterMetaChange = null,
  className = '',
}) {
  const tableRegionId = useId();
  const captionId = `${tableRegionId}-caption`;
  const vtableRef = useRef(null);
  const headerCheckboxRef = useRef(null);
  const lastClickedKeyRef = useRef(null);
  const rowRefs = useRef(new Map());

  const safeNoun = useMemo(
    () => ({
      one: noun?.one || 'row',
      many: noun?.many || 'rows',
    }),
    [noun]
  );

  // Normalize columns against COLUMN_TYPES and apply default columnCap (3.1.17, 3.1.18)
  const normalizedColumns = useMemo(() => {
    let visibleCount = 0;
    return (Array.isArray(columns) ? columns : []).map((col, idx) => {
      const typeDef = col.type ? COLUMN_TYPES[col.type] : null;
      const isPrimary = idx === 0;
      const hideable = col.hideable !== undefined ? Boolean(col.hideable) : !isPrimary;
      let defaultHidden = Boolean(col.defaultHidden);
      if (!isPrimary && !defaultHidden) {
        if (visibleCount >= columnCap) {
          defaultHidden = true;
        }
      }
      if (!defaultHidden) visibleCount += 1;

      const align =
        col.align === 'right' || col.align === 'end'
          ? 'end'
          : col.align === 'left' || col.align === 'start'
            ? 'start'
            : (typeDef ? typeDef.align : 'start');

      const sortable =
        col.sortable !== undefined
          ? Boolean(col.sortable)
          : (typeDef ? typeDef.sortable : true);

      return {
        ...col,
        typeDef,
        align,
        mono: col.mono !== undefined ? Boolean(col.mono) : Boolean(typeDef && typeDef.font === 'mono'),
        tabular: col.tabular !== undefined ? Boolean(col.tabular) : Boolean(typeDef && typeDef.tabular),
        sortable,
        hideable,
        defaultHidden,
        exportable: col.exportable !== false,
      };
    });
  }, [columns, columnCap]);

  const defaultHiddenKeys = useMemo(
    () => normalizedColumns.filter((c) => c.defaultHidden && c.hideable).map((c) => c.key),
    [normalizedColumns]
  );

  const defaultSortKeys = useMemo(() => normalizeSortInput(initialSort), [initialSort]);

  const persistId = persist && tableId ? tableId : null;
  const [persistedState, setPersistedState, resetPersistedState] = useTableState(persistId, {
    query: '',
    sort: defaultSortKeys,
    hiddenColumns: defaultHiddenKeys,
    collapsedGroups: [],
  });

  const query = persistedState.query ?? '';
  const setQuery = useCallback(
    (next) => {
      setPersistedState((prev) => {
        const nextVal = typeof next === 'function' ? next(prev.query ?? '') : next;
        if (onQueryChange) onQueryChange(nextVal);
        return {
          ...prev,
          query: nextVal,
        };
      });
    },
    [setPersistedState, onQueryChange]
  );

  const activeSortKeys = useMemo(() => {
    if (controlledSort !== undefined) return normalizeSortInput(controlledSort);
    return normalizeSortInput(persistedState.sort);
  }, [controlledSort, persistedState.sort]);

  const setSortKeys = useCallback(
    (next) => {
      const normalized = normalizeSortInput(next);
      if (onSortChange) {
        onSortChange(normalized);
      }
      if (controlledSort === undefined) {
        setPersistedState((prev) => ({ ...prev, sort: normalized }));
      }
    },
    [controlledSort, onSortChange, setPersistedState]
  );

  const hiddenSet = useMemo(() => {
    const raw = Array.isArray(persistedState.hiddenColumns)
      ? persistedState.hiddenColumns
      : defaultHiddenKeys;
    const valid = new Set(normalizedColumns.filter((c) => c.hideable).map((c) => c.key));
    return new Set(raw.filter((k) => valid.has(k)));
  }, [persistedState.hiddenColumns, defaultHiddenKeys, normalizedColumns]);

  const toggleColumnVisibility = useCallback(
    (colKey) => {
      setPersistedState((prev) => {
        const cur = new Set(Array.isArray(prev.hiddenColumns) ? prev.hiddenColumns : defaultHiddenKeys);
        if (cur.has(colKey)) cur.delete(colKey);
        else cur.add(colKey);
        return { ...prev, hiddenColumns: [...cur] };
      });
    },
    [setPersistedState, defaultHiddenKeys]
  );

  const resetColumns = useCallback(() => {
    resetPersistedState(['hiddenColumns']);
  }, [resetPersistedState]);

  const collapsedGroupSet = useMemo(
    () => new Set(Array.isArray(persistedState.collapsedGroups) ? persistedState.collapsedGroups : []),
    [persistedState.collapsedGroups]
  );

  const toggleGroupCollapsed = useCallback(
    (gKey) => {
      setPersistedState((prev) => {
        const cur = new Set(Array.isArray(prev.collapsedGroups) ? prev.collapsedGroups : []);
        if (cur.has(gKey)) cur.delete(gKey);
        else cur.add(gKey);
        return { ...prev, collapsedGroups: [...cur] };
      });
    },
    [setPersistedState]
  );

  const [compactPref, setCompactPref] = useCompactTablesPreference();
  const isCompact = density === 'compact' || (density === 'user' && compactPref);

  const [internalSelectedKeys, setInternalSelectedKeys] = useState(() => new Set());
  const selectedSet = useMemo(() => {
    if (controlledSelectedKeys !== undefined) {
      return controlledSelectedKeys instanceof Set
        ? controlledSelectedKeys
        : new Set(controlledSelectedKeys || []);
    }
    return internalSelectedKeys;
  }, [controlledSelectedKeys, internalSelectedKeys]);

  const updateSelection = useCallback(
    (nextSet) => {
      const normalized = nextSet instanceof Set ? nextSet : new Set(nextSet);
      if (controlledSelectedKeys === undefined) {
        setInternalSelectedKeys(normalized);
      }
      onSelectionChange?.(normalized);
    },
    [controlledSelectedKeys, onSelectionChange]
  );

  const [internalActiveKey, setInternalActiveKey] = useState(null);
  const currentActiveKey = controlledActiveKey !== undefined ? controlledActiveKey : internalActiveKey;
  const setActiveKey = useCallback(
    (nextKey) => {
      if (controlledActiveKey === undefined) {
        setInternalActiveKey(nextKey);
      }
      onActiveKeyChange?.(nextKey);
    },
    [controlledActiveKey, onActiveKeyChange]
  );

  const [expandedKeys, setExpandedKeys] = useState(() => new Set());
  const [focusedRowKey, setFocusedRowKey] = useState(null);
  const [pendingRowConfirm, setPendingRowConfirm] = useState(null);
  const [copied, setCopied] = useState(false);
  const [announcement, setAnnouncement] = useState('');

  useEffect(() => {
    if (!copied) return undefined;
    const t = setTimeout(() => setCopied(false), 1800);
    return () => clearTimeout(t);
  }, [copied]);

  const allRows = useMemo(() => (Array.isArray(rows) ? rows : []), [rows]);
  const debouncedQuery = useDebounce(query, 150);
  const effectiveQuery = allRows.length > 2000 ? debouncedQuery : query;

  const filterConfig = filter && typeof filter === 'object' ? filter : null;
  const searchEnabled =
    filter === false
      ? false
      : searchable !== undefined
        ? Boolean(searchable)
        : Boolean(filterConfig ? filterConfig.searchable !== false && filterConfig.preset !== 'query' : false);

  const visibleColumns = useMemo(
    () => normalizedColumns.filter((col) => !col.hideable || !hiddenSet.has(col.key)),
    [normalizedColumns, hiddenSet]
  );

  const getKey = useCallback(
    (row, idx) => String(rowKey(row, idx)),
    [rowKey]
  );

  // Filter rows using unit-separator haystack so quoted phrases cannot span two columns (3.2)
  const filteredRows = useMemo(() => {
    const q = String(effectiveQuery || '').trim();
    if (!searchEnabled || !q) return allRows;
    return allRows.filter((row) => {
      const haystack = normalizedColumns
        .map((col) => getColumnSearchText(col, row))
        .join(UNIT_SEP);
      return matchesQuery(haystack, q);
    });
  }, [allRows, effectiveQuery, searchEnabled, normalizedColumns]);

  const sortRowList = useCallback(
    (list) => {
      if (activeSortKeys.length === 0) return list;
      const colMap = new Map(normalizedColumns.map((c) => [c.key, c]));
      return [...list].sort((a, b) => {
        for (const s of activeSortKeys) {
          const col = colMap.get(s.key);
          if (!col) continue;
          const av = col.sortValue
            ? col.sortValue(a)
            : (col.typeDef ? col.typeDef.sortKey(getColumnRawValue(col, a)) : getColumnRawValue(col, a));
          const bv = col.sortValue
            ? col.sortValue(b)
            : (col.typeDef ? col.typeDef.sortKey(getColumnRawValue(col, b)) : getColumnRawValue(col, b));
          const cmp = col.type
            ? compareByType(col.type, av, bv, s.dir)
            : compareValues(av, bv, s.dir);
          if (cmp !== 0) return cmp;
        }
        return 0;
      });
    },
    [activeSortKeys, normalizedColumns]
  );

  // Build grouped or flat sorted rows
  const { sortedRows, groups } = useMemo(() => {
    if (!groupBy || typeof groupBy.key !== 'function') {
      return { sortedRows: sortRowList(filteredRows), groups: null };
    }
    const map = new Map();
    for (const row of filteredRows) {
      const gKey = String(groupBy.key(row) ?? '');
      if (!map.has(gKey)) map.set(gKey, []);
      map.get(gKey).push(row);
    }
    let entries = [...map.entries()].map(([gKey, gRows]) => ({
      key: gKey,
      rows: sortRowList(gRows),
    }));
    if (typeof groupBy.sort === 'function') {
      entries.sort(groupBy.sort);
    } else if (groupBy.order !== 'first-seen') {
      entries.sort((a, b) => compareValues(a.key, b.key, 'asc'));
    }
    const flat = [];
    for (const g of entries) {
      const collapsed =
        groupBy.collapsible !== false &&
        (collapsedGroupSet.has(g.key) || (groupBy.defaultCollapsed && !collapsedGroupSet.has(`!${g.key}`)));
      g.collapsed = collapsed;
      if (!collapsed) {
        flat.push(...g.rows);
      }
    }
    return { sortedRows: flat, groups: entries };
  }, [filteredRows, groupBy, sortRowList, collapsedGroupSet]);

  // Every filtered row in display order. sortedRows leaves out the rows of collapsed groups.
  const outputRows = useMemo(
    () => (groups ? groups.flatMap((g) => g.rows) : sortedRows),
    [groups, sortedRows]
  );

  const rowKeyToRow = useMemo(() => {
    const map = new Map();
    allRows.forEach((r, i) => map.set(getKey(r, i), r));
    return map;
  }, [allRows, getKey]);

  const selectableCheck = useCallback(
    (row) => {
      if (!isRowSelectable) return { allowed: true, reason: null };
      const res = isRowSelectable(row);
      if (typeof res === 'string') return { allowed: false, reason: res };
      return { allowed: Boolean(res), reason: null };
    },
    [isRowSelectable]
  );

  const visibleSelectableKeys = useMemo(() => {
    if (!selectable) return [];
    const list = [];
    sortedRows.forEach((row, idx) => {
      if (selectableCheck(row).allowed) list.push(getKey(row, idx));
    });
    return list;
  }, [selectable, sortedRows, selectableCheck, getKey]);

  const visibleSelectedCount = useMemo(() => {
    if (!selectable) return 0;
    let count = 0;
    for (const k of visibleSelectableKeys) {
      if (selectedSet.has(k)) count += 1;
    }
    return count;
  }, [selectable, visibleSelectableKeys, selectedSet]);

  const allVisibleSelected =
    visibleSelectableKeys.length > 0 && visibleSelectedCount === visibleSelectableKeys.length;
  const someVisibleSelected =
    visibleSelectedCount > 0 && visibleSelectedCount < visibleSelectableKeys.length;

  useEffect(() => {
    if (headerCheckboxRef.current) {
      headerCheckboxRef.current.indeterminate = someVisibleSelected;
    }
  }, [someVisibleSelected]);

  const handleToggleAllVisible = () => {
    const next = new Set(selectedSet);
    if (allVisibleSelected) {
      for (const k of visibleSelectableKeys) next.delete(k);
    } else {
      for (const k of visibleSelectableKeys) next.add(k);
    }
    updateSelection(next);
  };

  const handleToggleRowSelection = (rKey, shiftKey = false) => {
    const next = new Set(selectedSet);
    if (shiftKey && lastClickedKeyRef.current && visibleSelectableKeys.includes(lastClickedKeyRef.current)) {
      const startIdx = visibleSelectableKeys.indexOf(lastClickedKeyRef.current);
      const endIdx = visibleSelectableKeys.indexOf(rKey);
      if (startIdx >= 0 && endIdx >= 0) {
        const lo = Math.min(startIdx, endIdx);
        const hi = Math.max(startIdx, endIdx);
        const shouldSelect = !selectedSet.has(rKey);
        for (let i = lo; i <= hi; i += 1) {
          if (shouldSelect) next.add(visibleSelectableKeys[i]);
          else next.delete(visibleSelectableKeys[i]);
        }
        updateSelection(next);
        lastClickedKeyRef.current = rKey;
        return;
      }
    }
    if (next.has(rKey)) next.delete(rKey);
    else next.add(rKey);
    lastClickedKeyRef.current = rKey;
    updateSelection(next);
  };

  const handleToggleGroupSelection = (gRows) => {
    const keys = gRows
      .filter((r) => selectableCheck(r).allowed)
      .map((r, i) => getKey(r, i));
    const allIn = keys.length > 0 && keys.every((k) => selectedSet.has(k));
    const next = new Set(selectedSet);
    for (const k of keys) {
      if (allIn) next.delete(k);
      else next.add(k);
    }
    updateSelection(next);
  };

  const handleHeaderSort = (col, event) => {
    if (!col.sortable) return;
    const isShift = Boolean(event?.shiftKey);
    let next;
    if (isShift) {
      const idx = activeSortKeys.findIndex((s) => s.key === col.key);
      if (idx >= 0) {
        if (activeSortKeys[idx].dir === 'asc') {
          next = activeSortKeys.map((s, i) => (i === idx ? { ...s, dir: 'desc' } : s));
        } else {
          next = activeSortKeys.filter((_, i) => i !== idx);
        }
      } else if (activeSortKeys.length < 3) {
        next = [...activeSortKeys, { key: col.key, dir: 'asc' }];
      } else {
        next = activeSortKeys;
      }
    } else if (activeSortKeys.length === 1 && activeSortKeys[0].key === col.key) {
      if (activeSortKeys[0].dir === 'asc') {
        next = [{ key: col.key, dir: 'desc' }];
      } else {
        const sameAsDefault =
          defaultSortKeys.length === 1 &&
          defaultSortKeys[0].key === col.key &&
          defaultSortKeys[0].dir === 'desc';
        next = sameAsDefault ? [] : defaultSortKeys;
      }
    } else {
      next = [{ key: col.key, dir: 'asc' }];
    }

    setSortKeys(next);
    const matched = next.find((s) => s.key === col.key);
    if (matched) {
      setAnnouncement(
        `Sorted by ${col.label}, ${matched.dir === 'asc' ? 'ascending' : 'descending'}`
      );
    } else {
      setAnnouncement(`Sort cleared on ${col.label}`);
    }
  };

  const toggleExpandRow = (rKey) => {
    setExpandedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(rKey)) next.delete(rKey);
      else next.add(rKey);
      return next;
    });
  };

  const expandAll = () => {
    if (expandable) {
      const next = new Set();
      sortedRows.forEach((row, idx) => {
        if (!expandable.isExpandable || expandable.isExpandable(row)) {
          next.add(getKey(row, idx));
        }
      });
      setExpandedKeys(next);
    }
    if (groupBy && groupBy.collapsible !== false) {
      setPersistedState((prev) => ({ ...prev, collapsedGroups: [] }));
    }
  };

  const collapseAll = () => {
    if (expandable) setExpandedKeys(new Set());
    if (groupBy && groupBy.collapsible !== false && groups) {
      setPersistedState((prev) => ({
        ...prev,
        collapsedGroups: groups.map((g) => g.key),
      }));
    }
  };

  const effectiveCopyable = copyable !== undefined ? Boolean(copyable) : Boolean(copyAccessor);
  const effectiveExportable = exportable !== undefined ? Boolean(exportable) : Boolean(exportFilename);

  const handleCopyFiltered = async () => {
    if (outputRows.length === 0) return;
    const firstCol = visibleColumns.find((c) => c.copyable !== false) || visibleColumns[0];
    const lines = outputRows
      .map((row) => {
        if (copyAccessor) return String(copyAccessor(row) ?? '');
        if (!firstCol) return '';
        return getColumnCopyText(firstCol, row);
      })
      .filter(Boolean);
    if (lines.length === 0) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(lines.join('\n'));
      }
      setCopied(true);
    } catch {
      // Clipboard may be unavailable
    }
  };

  const handleExport = (format = 'csv') => {
    if (outputRows.length === 0) return;
    // The group is only shown in the header rows, so an export needs it as a column.
    const exportCols = [
      ...(groupBy?.exportColumn ? [groupBy.exportColumn] : []),
      ...visibleColumns.filter((c) => c.exportable !== false),
    ];
    const base = stripExportExt(exportFilename || tableId || safeNoun.many);
    const stamped = `${base}-${todayIsoDate()}`;
    if (format === 'json') {
      downloadJson(exportCols, outputRows, `${stamped}.json`);
    } else {
      downloadCsv(exportCols, outputRows, `${stamped}.csv`);
    }
  };

  const hasActiveFilters = Boolean(query.trim() || hasExternalFilters || filterConfig?.hasActiveFilters);
  const handleClearFilters = () => {
    resetPersistedState(['query']);
    onClearExternalFilters?.();
  };

  const footerMeta = useMemo(() => {
    const filteredCount = filteredRows.length;
    const totalCount = allRows.length;
    if (hasActiveFilters) {
      const filtered = `${formatCount(filteredCount)} filtered ${filteredCount === 1 ? 'row' : 'rows'}`;
      return effectiveExportable ? `Exports the ${filtered} with the visible columns` : filtered;
    }
    const nounLabel = totalCount === 1 ? safeNoun.one : safeNoun.many;
    const totalCols = normalizedColumns.length;
    const shownCols = visibleColumns.length;
    if (totalCols > 0 && shownCols < totalCols) {
      return `${formatCount(totalCount)} ${nounLabel} \u00b7 ${shownCols} of ${totalCols} columns shown`;
    }
    return `${formatCount(totalCount)} ${nounLabel}`;
  }, [hasActiveFilters, effectiveExportable, filteredRows.length, allRows.length, safeNoun.one, safeNoun.many, normalizedColumns.length, visibleColumns.length]);

  useEffect(() => {
    if (typeof onFooterMetaChange === 'function') {
      onFooterMetaChange(footerMeta);
    }
  }, [onFooterMetaChange, footerMeta]);

  const hideableCols = useMemo(
    () => normalizedColumns.filter((c) => c.hideable),
    [normalizedColumns]
  );

  const showColumnsMenu =
    columnsMenu !== undefined
      ? Boolean(columnsMenu)
      : hideableCols.length > 0 && (normalizedColumns.length > columnCap || (normalizedColumns.length > 3 && Boolean(filterConfig)));

  const effectiveSelectedCount = selectable ? selectedSet.size : selectedCount;
  const hiddenSelectedCount = useMemo(() => {
    if (!selectable || selectedSet.size === 0) return 0;
    const visibleSet = new Set(sortedRows.map((r, i) => getKey(r, i)));
    let hidden = 0;
    for (const k of selectedSet) {
      if (!visibleSet.has(k)) hidden += 1;
    }
    return hidden;
  }, [selectable, selectedSet, sortedRows, getKey]);

  const selectedRowsArray = useMemo(() => {
    if (!selectable || selectedSet.size === 0) return [];
    const list = [];
    for (const k of selectedSet) {
      if (rowKeyToRow.has(k)) list.push(rowKeyToRow.get(k));
    }
    return list;
  }, [selectable, selectedSet, rowKeyToRow]);

  const resolvedBulkActions = useMemo(() => {
    if (typeof bulkActions === 'function') {
      return bulkActions(selectedRowsArray, () => updateSelection(new Set()));
    }
    return bulkActions;
  }, [bulkActions, selectedRowsArray, updateSelection]);

  const showFilterBar =
    filter !== false &&
    Boolean(
      filterConfig ||
        searchEnabled ||
        effectiveCopyable ||
        effectiveExportable ||
        showColumnsMenu ||
        facets.length > 0 ||
        chips.length > 0 ||
        extraActions ||
        effectiveSelectedCount > 0
    );

  const columnsMenuModel = useMemo(() => {
    if (!showColumnsMenu) return null;
    return {
      totalCount: normalizedColumns.length,
      visibleCount: visibleColumns.length,
      items: hideableCols.map((c) => ({
        key: c.key,
        label: c.label,
        visible: !hiddenSet.has(c.key),
      })),
      onToggle: toggleColumnVisibility,
      onReset: resetColumns,
      density: density === 'user' ? isCompact : null,
      onDensity: density === 'user' ? setCompactPref : null,
      expandAll: expandable || (groupBy && groupBy.collapsible !== false) ? expandAll : null,
      collapseAll: expandable || (groupBy && groupBy.collapsible !== false) ? collapseAll : null,
    };
  }, [
    showColumnsMenu,
    normalizedColumns.length,
    visibleColumns.length,
    hideableCols,
    hiddenSet,
    toggleColumnVisibility,
    resetColumns,
    density,
    isCompact,
    setCompactPref,
    expandable,
    groupBy,
  ]);

  const getIdentifier = useCallback(
    (row) => {
      const firstCol = visibleColumns[0] || normalizedColumns[0];
      if (!firstCol) return '';
      return getColumnCopyText(firstCol, row) || String(row?.id ?? '');
    },
    [visibleColumns, normalizedColumns]
  );

  const activeRowIndex = useMemo(() => {
    if (currentActiveKey === null || currentActiveKey === undefined) return -1;
    return sortedRows.findIndex((r, i) => getKey(r, i) === String(currentActiveKey));
  }, [currentActiveKey, sortedRows, getKey]);

  const activeRow = activeRowIndex >= 0 ? sortedRows[activeRowIndex] : null;

  const moveFocusToIndex = useCallback(
    (idx, { syncDrawer = false } = {}) => {
      if (idx < 0 || idx >= sortedRows.length) return;
      const k = getKey(sortedRows[idx], idx);
      setFocusedRowKey(k);
      if (syncDrawer && detail && currentActiveKey !== null && currentActiveKey !== undefined) {
        setActiveKey(k);
      }
      if (vtableRef.current) {
        vtableRef.current.scrollToIndex(idx, 'smart');
      } else {
        const el = rowRefs.current.get(k);
        el?.focus?.();
      }
    },
    [sortedRows, getKey, detail, currentActiveKey, setActiveKey]
  );

  const handleRowKeyDown = (event, row, idx, rKey) => {
    const tag = event.target?.tagName;
    if (tag === 'INPUT' || tag === 'BUTTON' || tag === 'A' || tag === 'SELECT' || tag === 'TEXTAREA') {
      if (event.key === 'Escape') {
        if (detail && activeRow) {
          event.preventDefault();
          event.stopPropagation();
          setActiveKey(null);
        }
      }
      return;
    }

    if (event.key === 'ArrowDown') {
      event.preventDefault();
      moveFocusToIndex(Math.min(sortedRows.length - 1, idx + 1), { syncDrawer: true });
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      moveFocusToIndex(Math.max(0, idx - 1), { syncDrawer: true });
    } else if (event.key === 'Home') {
      event.preventDefault();
      moveFocusToIndex(0, { syncDrawer: true });
    } else if (event.key === 'End') {
      event.preventDefault();
      moveFocusToIndex(sortedRows.length - 1, { syncDrawer: true });
    } else if (event.key === 'Enter') {
      event.preventDefault();
      if (detail) setActiveKey(rKey);
      else if (onRowClick) onRowClick(row);
      else if (expandable && (!expandable.isExpandable || expandable.isExpandable(row))) {
        toggleExpandRow(rKey);
      }
    } else if (event.key === ' ' && selectable) {
      event.preventDefault();
      if (selectableCheck(row).allowed) handleToggleRowSelection(rKey, event.shiftKey);
    } else if (event.key === 'Escape') {
      if (detail && activeRow) {
        event.preventDefault();
        event.stopPropagation();
        setActiveKey(null);
      } else if (selectable && selectedSet.size > 0) {
        event.preventDefault();
        event.stopPropagation();
        updateSelection(new Set());
      }
    }
  };

  const handleRowClickInternal = (row, rKey) => {
    if (detail) {
      setActiveKey(rKey);
      return;
    }
    if (onRowClick) {
      onRowClick(row);
      return;
    }
    if (selectable && selectableCheck(row).allowed) {
      handleToggleRowSelection(rKey, false);
    }
  };

  const renderCellContent = (col, row, idx, rKey) => {
    if (col.render) {
      return col.render(row, {
        index: idx,
        selected: selectedSet.has(rKey),
        expanded: expandedKeys.has(rKey),
        query,
      });
    }
    const raw = getColumnRawValue(col, row);
    if (col.typeDef) {
      return col.typeDef.render(raw, row, { index: idx, query });
    }
    if (raw === null || raw === undefined || raw === '') {
      return <span className="af-cell-muted">-</span>;
    }
    return raw;
  };

  const renderSortButton = (col) => {
    const sortIndex = activeSortKeys.findIndex((s) => s.key === col.key);
    const sortEntry = sortIndex >= 0 ? activeSortKeys[sortIndex] : null;
    const isSorted = Boolean(sortEntry);
    return (
      <button
        type="button"
        className="af-sort"
        data-active={isSorted ? 'true' : 'false'}
        aria-description="Sortable"
        title={col.headerTitle || undefined}
        onClick={(e) => handleHeaderSort(col, e)}
      >
        <span>{col.label}</span>
        {isSorted && sortIndex > 0 && (
          <span className="af-sort-idx" aria-label={`Sort priority ${sortIndex + 1}`}>
            {sortIndex + 1}
          </span>
        )}
        {isSorted && (
          <i
            className={`bi af-sort-caret ${sortEntry.dir === 'asc' ? 'bi-caret-up-fill' : 'bi-caret-down-fill'}`}
            aria-hidden="true"
          />
        )}
      </button>
    );
  };

  const getAriaSort = (col) => {
    if (!col.sortable) return undefined;
    const entry = activeSortKeys.find((s) => s.key === col.key);
    if (!entry) return 'none';
    return entry.dir === 'asc' ? 'ascending' : 'descending';
  };

  const totalColSpan =
    visibleColumns.length +
    (selectable ? 1 : 0) +
    (expandable ? 1 : 0) +
    (rowActions ? 1 : 0);

  // Build virtualized rows & columns when rows exceed virtualizeAbove (3.1.9)
  const useVirtual = status === 'ready' && sortedRows.length > virtualizeAbove;

  const virtualRows = useMemo(() => {
    if (!useVirtual) return [];
    if (!groups) return sortedRows;
    const list = [];
    for (const g of groups) {
      list.push({
        __afGroupHeader: true,
        __afGroupKey: g.key,
        render: () => {
          const gKeys = g.rows.filter((r) => selectableCheck(r).allowed).map((r, i) => getKey(r, i));
          const gSelected = gKeys.filter((k) => selectedSet.has(k)).length;
          return (
            <div className="af-group-head-inner">
              {selectable && groupBy.checkbox !== false && (
                <input
                  type="checkbox"
                  className="form-check-input af-table-check"
                  aria-label={`Select group ${g.key}`}
                  checked={gKeys.length > 0 && gSelected === gKeys.length}
                  onChange={() => handleToggleGroupSelection(g.rows)}
                />
              )}
              {groupBy.collapsible !== false && (
                <button
                  type="button"
                  className="af-group-toggle"
                  aria-expanded={!g.collapsed}
                  onClick={() => toggleGroupCollapsed(g.key)}
                >
                  <i className={`bi ${g.collapsed ? 'bi-chevron-right' : 'bi-chevron-down'}`} aria-hidden="true" />
                </button>
              )}
              <span className="af-group-label">
                {groupBy.label ? groupBy.label(g.key, g.rows) : g.key}
              </span>
            </div>
          );
        },
      });
      if (!g.collapsed) list.push(...g.rows);
    }
    return list;
  }, [useVirtual, groups, sortedRows, selectable, selectableCheck, getKey, selectedSet, groupBy, toggleGroupCollapsed]);

  const virtualColumns = useMemo(() => {
    if (!useVirtual) return [];
    const cols = [];
    if (selectable) {
      cols.push({ key: '__select', label: '', fixedWidth: '44px', sortable: false });
    }
    if (expandable) {
      cols.push({ key: '__expand', label: '', fixedWidth: '44px', sortable: false });
    }
    for (const col of visibleColumns) {
      cols.push({
        ...col,
        ariaSort: getAriaSort(col),
      });
    }
    if (rowActions) {
      cols.push({ key: '__actions', label: 'Actions', fixedWidth: '48px', sortable: false });
    }
    return cols;
  }, [useVirtual, selectable, expandable, visibleColumns, rowActions, activeSortKeys]);

  const resolvedEmpty = {
    title: empty?.title ?? emptyTitle ?? `No ${safeNoun.many} yet`,
    description: empty?.description ?? empty?.body ?? emptyDescription ?? '',
    action: empty?.action ?? null,
  };

  const resolvedFilteredDescription =
    filteredEmptyDescription ??
    (query.trim() && allRows.length > 0
      ? `${formatCount(allRows.length)} ${safeNoun.many} are hidden by "${query.trim()}".`
      : 'Try adjusting or clearing your filter criteria.');

  // Filters that live in the dialog leave no rows at all here; that is not an empty result either.
  const isFilteredEmpty = status === 'ready' && filteredRows.length === 0
    && (allRows.length > 0 || hasExternalFilters || Boolean(filterConfig?.hasActiveFilters));
  const isEmpty = status === 'ready' && allRows.length === 0 && !isFilteredEmpty;
  const isInteractiveRow = Boolean(detail || onRowClick || selectable || expandable);

  const effectivePlaceholder =
    filterConfig?.placeholder ||
    searchPlaceholder ||
    `Filter ${safeNoun.many}\u2026 (-term to exclude)`;

  const copyBtnLabel =
    copyLabel !== undefined
      ? copyLabel
      : `Copy ${formatCount(outputRows.length)}`;

  const renderDataRowNative = (row, idx) => {
    const rKey = getKey(row, idx);
    const isSelected = selectable && selectedSet.has(rKey);
    const isActive = Boolean(detail && currentActiveKey !== null && String(currentActiveKey) === rKey);
    const isExpanded = Boolean(expandable && expandedKeys.has(rKey));
    const isNew = Boolean(newRowKeys && newRowKeys.has(rKey));
    const canExpand = Boolean(expandable && (!expandable.isExpandable || expandable.isExpandable(row)));
    const selState = selectable ? selectableCheck(row) : { allowed: false, reason: null };
    const identifier = getIdentifier(row);
    const expandPanelId = `${tableRegionId}-exp-${idx}`;
    const hasPendingConfirm = pendingRowConfirm && pendingRowConfirm.key === rKey;

    const rowClasses = [
      isInteractiveRow ? 'is-interactive' : '',
      isSelected ? 'is-selected' : '',
      isActive ? 'is-active' : '',
      isNew ? 'is-new' : '',
    ]
      .filter(Boolean)
      .join(' ');

    return (
      <React.Fragment key={rKey}>
        <tr
          ref={(el) => {
            if (el) rowRefs.current.set(rKey, el);
            else rowRefs.current.delete(rKey);
          }}
          className={rowClasses || undefined}
          tabIndex={isInteractiveRow ? (focusedRowKey === rKey || (!focusedRowKey && idx === 0) ? 0 : -1) : undefined}
          aria-current={isActive ? 'true' : undefined}
          onClick={isInteractiveRow ? () => handleRowClickInternal(row, rKey) : undefined}
          onKeyDown={isInteractiveRow ? (e) => handleRowKeyDown(e, row, idx, rKey) : undefined}
        >
          {selectable && (
            <td className="af-table-col-check" onClick={(e) => e.stopPropagation()}>
              {!selState.allowed && renderLockedCheck ? (
                renderLockedCheck(row, selState.reason)
              ) : (
                <input
                  type="checkbox"
                  className="form-check-input af-table-check"
                  aria-label={rowCheckboxLabel ? rowCheckboxLabel(row) : `Select ${identifier || `${safeNoun.one} ${idx + 1}`}`}
                  disabled={!selState.allowed}
                  title={selState.reason || undefined}
                  checked={isSelected}
                  onChange={(e) => handleToggleRowSelection(rKey, e.nativeEvent?.shiftKey)}
                />
              )}
            </td>
          )}

          {expandable && (
            <td className="af-table-col-expand" onClick={(e) => e.stopPropagation()}>
              {canExpand && (
                <Button
                  tier="ghost"
                  size="sm"
                  icon={isExpanded ? 'bi-chevron-down' : 'bi-chevron-right'}
                  className="af-expand-btn"
                  aria-expanded={isExpanded}
                  aria-controls={expandPanelId}
                  aria-label={expandable.label ? expandable.label(row) : `Show details for ${identifier}`}
                  onClick={() => toggleExpandRow(rKey)}
                />
              )}
            </td>
          )}

          {visibleColumns.map((col, colIdx) => {
            const cellCls = [
              col.align === 'end' ? 'is-end' : '',
              col.mono ? 'af-mono' : '',
              col.tabular ? 'af-tabular' : '',
              col.wrap ? 'is-wrap' : '',
              col.sticky === 'start' ? 'is-sticky-start' : '',
              col.cellClassName || '',
            ]
              .filter(Boolean)
              .join(' ');
            const extraCellProps = typeof col.cellProps === 'function' ? col.cellProps(row) : undefined;
            return (
              <td key={col.key} className={cellCls || undefined} {...extraCellProps}>
                <span className="af-cell-content">
                  {renderCellContent(col, row, idx, rKey)}
                  {colIdx === 0 && isNew && <span className="af-badge af-new-badge">New</span>}
                </span>
              </td>
            );
          })}

          {rowActions && (
            <td className="af-table-col-actions" onClick={(e) => e.stopPropagation()}>
              <RowKebabMenu
                row={row}
                identifier={identifier}
                rowActions={rowActions}
                onRequestConfirm={(action) => setPendingRowConfirm({ key: rKey, row, action })}
              />
            </td>
          )}
        </tr>

        {isExpanded && expandable && (
          <tr id={expandPanelId} className="af-table-expand-row">
            <td colSpan={totalColSpan}>
              <div className="af-table-expand-body">{expandable.render(row)}</div>
            </td>
          </tr>
        )}

        {hasPendingConfirm && (
          <tr className="af-table-confirm-row">
            <td colSpan={totalColSpan}>
              <InlineConfirm
                open
                title={pendingRowConfirm.action.confirm.title}
                body={pendingRowConfirm.action.confirm.body}
                facts={pendingRowConfirm.action.confirm.facts}
                confirmLabel={pendingRowConfirm.action.confirm.confirmLabel || pendingRowConfirm.action.label}
                cancelLabel={pendingRowConfirm.action.confirm.cancelLabel || 'Cancel'}
                tone={pendingRowConfirm.action.confirm.tone || undefined}
                onCancel={() => setPendingRowConfirm(null)}
                onConfirm={() => {
                  const targetAction = pendingRowConfirm.action;
                  const targetRow = pendingRowConfirm.row;
                  setPendingRowConfirm(null);
                  targetAction.onSelect?.(targetRow);
                }}
              />
            </td>
          </tr>
        )}
      </React.Fragment>
    );
  };

  const renderDrawer = () => {
    if (!detail || !activeRow) return null;
    const rendered = typeof detail.render === 'function' ? detail.render(activeRow, {
      onClose: () => setActiveKey(null),
      onPrevious: activeRowIndex > 0 ? () => moveFocusToIndex(activeRowIndex - 1, { syncDrawer: true }) : null,
      onNext: activeRowIndex < sortedRows.length - 1 ? () => moveFocusToIndex(activeRowIndex + 1, { syncDrawer: true }) : null,
    }) : null;

    if (React.isValidElement(rendered)) {
      return rendered;
    }

    const drawerProps = rendered && typeof rendered === 'object' ? rendered : {};
    return (
      <DetailDrawer
        open
        onClose={() => setActiveKey(null)}
        width={detail.width || '28rem'}
        ariaLabel={detail.ariaLabel || `${safeNoun.one} details`}
        title={drawerProps.title ?? (typeof detail.title === 'function' ? detail.title(activeRow) : detail.title) ?? getIdentifier(activeRow)}
        tone={drawerProps.tone}
        actions={drawerProps.actions}
        facts={drawerProps.facts}
        sections={drawerProps.sections}
        allFields={drawerProps.allFields}
        footer={drawerProps.footer}
        onPrevious={activeRowIndex > 0 ? () => moveFocusToIndex(activeRowIndex - 1, { syncDrawer: true }) : null}
        onNext={activeRowIndex < sortedRows.length - 1 ? () => moveFocusToIndex(activeRowIndex + 1, { syncDrawer: true }) : null}
      />
    );
  };

  const renderTableBody = () => {
    if (notApplicable) {
      return (
        <div className="af-empty-frame">
          <EmptyState
            title={notApplicable.title}
            description={notApplicable.description}
            action={notApplicable.action}
          />
        </div>
      );
    }

    if (status === 'error') {
      return (
        <div className="af-empty-frame">
          <ErrorBanner error={error || `We couldn't load these ${safeNoun.many}.`} onRetry={onRetry} />
        </div>
      );
    }

    if (isEmpty) {
      return (
        <div className="af-empty-frame">
          <EmptyState
            title={resolvedEmpty.title}
            description={resolvedEmpty.description}
            action={resolvedEmpty.action}
          />
        </div>
      );
    }

    if (isFilteredEmpty) {
      return (
        <div className="af-empty-frame">
          <EmptyState
            title={filteredEmptyTitle}
            description={resolvedFilteredDescription}
            action={
              hasActiveFilters ? (
                <Button tier="secondary" size="sm" onClick={handleClearFilters}>
                  Clear filters
                </Button>
              ) : null
            }
          />
        </div>
      );
    }

    if (useVirtual) {
      return (
        <div className={`af-table-wrap${stale ? ' is-stale' : ''}`} data-testid={tbodyTestId || undefined}>
          <VirtualizedTable
            ref={vtableRef}
            columns={virtualColumns}
            rows={virtualRows}
            height={maxHeight || '62vh'}
            estimatedRowHeight={isCompact ? 36 : 40}
            compact={isCompact}
            ariaLabel={caption || `${safeNoun.many} table`}
            getRowKey={(row, idx) => (row && row.__afGroupHeader ? `grp:${row.__afGroupKey}` : getKey(row, idx))}
            renderHeaderCell={(col) => {
              if (col.key === '__select') {
                return (
                  <input
                    ref={headerCheckboxRef}
                    type="checkbox"
                    className="form-check-input af-table-check"
                    aria-label={`Select all ${safeNoun.many} shown`}
                    checked={allVisibleSelected}
                    onChange={handleToggleAllVisible}
                  />
                );
              }
              if (col.key === '__expand') return null;
              if (col.key === '__actions') return <span className="visually-hidden">Actions</span>;
              return col.sortable ? renderSortButton(col) : col.label;
            }}
            getRowProps={(row, idx) => {
              const rKey = getKey(row, idx);
              const isSelected = selectable && selectedSet.has(rKey);
              const isActive = Boolean(detail && currentActiveKey !== null && String(currentActiveKey) === rKey);
              const isNew = Boolean(newRowKeys && newRowKeys.has(rKey));
              return {
                className: [
                  isInteractiveRow ? 'is-interactive' : '',
                  isSelected ? 'is-selected' : '',
                  isActive ? 'is-active' : '',
                  isNew ? 'is-new' : '',
                ]
                  .filter(Boolean)
                  .join(' '),
                tabIndex: isInteractiveRow ? (focusedRowKey === rKey || (!focusedRowKey && idx === 0) ? 0 : -1) : undefined,
                'aria-current': isActive ? 'true' : undefined,
                onClick: isInteractiveRow ? () => handleRowClickInternal(row, rKey) : undefined,
                onKeyDown: isInteractiveRow ? (e) => handleRowKeyDown(e, row, idx, rKey) : undefined,
              };
            }}
            renderCell={(row, colKey, idx) => {
              const rKey = getKey(row, idx);
              const identifier = getIdentifier(row);
              if (colKey === '__select') {
                const selState = selectableCheck(row);
                if (!selState.allowed && renderLockedCheck) {
                  return renderLockedCheck(row, selState.reason);
                }
                return (
                  <input
                    type="checkbox"
                    className="form-check-input af-table-check"
                    aria-label={rowCheckboxLabel ? rowCheckboxLabel(row) : `Select ${identifier || `${safeNoun.one} ${idx + 1}`}`}
                    disabled={!selState.allowed}
                    title={selState.reason || undefined}
                    checked={selectedSet.has(rKey)}
                    onClick={(e) => e.stopPropagation()}
                    onChange={(e) => handleToggleRowSelection(rKey, e.nativeEvent?.shiftKey)}
                  />
                );
              }
              if (colKey === '__expand') {
                const canExpand = !expandable.isExpandable || expandable.isExpandable(row);
                if (!canExpand) return null;
                const isExpanded = expandedKeys.has(rKey);
                return (
                  <Button
                    tier="ghost"
                    size="sm"
                    icon={isExpanded ? 'bi-chevron-down' : 'bi-chevron-right'}
                    className="af-expand-btn"
                    aria-expanded={isExpanded}
                    aria-label={expandable.label ? expandable.label(row) : `Show details for ${identifier}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleExpandRow(rKey);
                    }}
                  />
                );
              }
              if (colKey === '__actions') {
                return (
                  <RowKebabMenu
                    row={row}
                    identifier={identifier}
                    rowActions={rowActions}
                    onRequestConfirm={(action) => setPendingRowConfirm({ key: rKey, row, action })}
                  />
                );
              }
              const col = visibleColumns.find((c) => c.key === colKey);
              if (!col) return null;
              return renderCellContent(col, row, idx, rKey);
            }}
            renderRowExtra={(row, idx) => {
              const rKey = getKey(row, idx);
              const isExpanded = Boolean(expandable && expandedKeys.has(rKey));
              const hasConfirm = pendingRowConfirm && pendingRowConfirm.key === rKey;
              if (!isExpanded && !hasConfirm) return null;
              return (
                <>
                  {isExpanded && (
                    <div className="af-table-expand-body">{expandable.render(row)}</div>
                  )}
                  {hasConfirm && (
                    <div className="af-table-confirm-wrap">
                      <InlineConfirm
                        open
                        title={pendingRowConfirm.action.confirm.title}
                        body={pendingRowConfirm.action.confirm.body}
                        facts={pendingRowConfirm.action.confirm.facts}
                        confirmLabel={pendingRowConfirm.action.confirm.confirmLabel || pendingRowConfirm.action.label}
                        cancelLabel={pendingRowConfirm.action.confirm.cancelLabel || 'Cancel'}
                        tone={pendingRowConfirm.action.confirm.tone || undefined}
                        onCancel={() => setPendingRowConfirm(null)}
                        onConfirm={() => {
                          const targetAction = pendingRowConfirm.action;
                          const targetRow = pendingRowConfirm.row;
                          setPendingRowConfirm(null);
                          targetAction.onSelect?.(targetRow);
                        }}
                      />
                    </div>
                  )}
                </>
              );
            }}
          />
        </div>
      );
    }

    return (
      <>
        <div
          className={`af-table-wrap${stale ? ' is-stale' : ''}`}
          style={maxHeight ? { maxHeight } : undefined}
          tabIndex={0}
          role="region"
          aria-labelledby={caption ? captionId : undefined}
          aria-label={caption ? undefined : `${safeNoun.many} table`}
        >
          <table className={`af-table${isCompact ? ' is-compact' : ''}`}>
            {caption && (
              <caption id={captionId} className="visually-hidden">
                {caption}
              </caption>
            )}
            <thead>
              <tr>
                {selectable && (
                  <th scope="col" className="af-table-col-check">
                    <input
                      ref={headerCheckboxRef}
                      type="checkbox"
                      className="form-check-input af-table-check"
                      aria-label={`Select all ${safeNoun.many} shown`}
                      checked={allVisibleSelected}
                      onChange={handleToggleAllVisible}
                    />
                  </th>
                )}
                {expandable && <th scope="col" className="af-table-col-expand" aria-label="Expand" />}
                {visibleColumns.map((col) => {
                  const thCls = [
                    col.align === 'end' ? 'is-end' : '',
                    col.sticky === 'start' ? 'is-sticky-start' : '',
                    col.headerClassName || '',
                  ]
                    .filter(Boolean)
                    .join(' ');
                  return (
                    <th
                      key={col.key}
                      scope="col"
                      aria-sort={getAriaSort(col)}
                      style={{
                        ...(col.width ? { width: col.width } : {}),
                        ...(col.minWidth ? { minWidth: col.minWidth } : {}),
                      }}
                      className={thCls || undefined}
                      title={!col.sortable && col.headerTitle ? col.headerTitle : undefined}
                    >
                      {col.sortable ? renderSortButton(col) : col.label}
                    </th>
                  );
                })}
                {rowActions && (
                  <th scope="col" className="af-table-col-actions">
                    <span className="visually-hidden">Actions</span>
                  </th>
                )}
              </tr>
            </thead>
            <tbody data-testid={tbodyTestId || undefined}>
              {status === 'loading'
                ? Array.from({ length: 5 }, (_, rowIdx) => (
                    <tr key={`skel-${rowIdx}`} className="af-table-skel-row" aria-hidden="true">
                      {selectable && <td className="af-table-col-check"><span className="af-skel af-skel-sm" /></td>}
                      {expandable && <td className="af-table-col-expand" />}
                      {visibleColumns.map((col, colIdx) => (
                        <td key={col.key}>
                          <span
                            className={`af-skel ${colIdx % 2 === 0 ? 'af-skel-wide' : 'af-skel-mid'}`}
                          />
                        </td>
                      ))}
                      {rowActions && <td className="af-table-col-actions" />}
                    </tr>
                  ))
                : groups
                  ? groups.map((g) => {
                      const gKeys = g.rows
                        .filter((r) => selectableCheck(r).allowed)
                        .map((r, i) => getKey(r, i));
                      const gSelected = gKeys.filter((k) => selectedSet.has(k)).length;
                      return (
                        <React.Fragment key={`group:${g.key}`}>
                          <tr className="af-table-group-row">
                            <td colSpan={totalColSpan}>
                              <div className="af-group-head-inner">
                                {selectable && groupBy.checkbox !== false && (
                                  <input
                                    type="checkbox"
                                    className="form-check-input af-table-check"
                                    aria-label={`Select group ${g.key}`}
                                    checked={gKeys.length > 0 && gSelected === gKeys.length}
                                    onChange={() => handleToggleGroupSelection(g.rows)}
                                  />
                                )}
                                {groupBy.collapsible !== false && (
                                  <button
                                    type="button"
                                    className="af-group-toggle"
                                    aria-expanded={!g.collapsed}
                                    onClick={() => toggleGroupCollapsed(g.key)}
                                  >
                                    <i
                                      className={`bi ${g.collapsed ? 'bi-chevron-right' : 'bi-chevron-down'}`}
                                      aria-hidden="true"
                                    />
                                  </button>
                                )}
                                <span className="af-group-label">
                                  {groupBy.label ? groupBy.label(g.key, g.rows) : g.key}
                                </span>
                              </div>
                            </td>
                          </tr>
                          {!g.collapsed && g.rows.map((row, idx) => renderDataRowNative(row, idx))}
                        </React.Fragment>
                      );
                    })
                  : sortedRows.map((row, idx) => renderDataRowNative(row, idx))}
            </tbody>
          </table>
        </div>
        {status === 'loading' && (
          <div className="af-table-loading-status" role="status" aria-live="polite">
            {loadingLabel || `Loading ${safeNoun.many}\u2026`}
          </div>
        )}
      </>
    );
  };

  const renderPagination = () => {
    if (!pagination) return null;
    const { page = 1, pageSize = 100, total = 0, onPrevious, onNext } = pagination;
    const from = total === 0 ? 0 : (page - 1) * pageSize + 1;
    const to = Math.min(total, page * pageSize);
    return (
      <div className="af-table-pagination">
        <Button
          tier="secondary"
          size="sm"
          disabled={page <= 1 || !onPrevious}
          onClick={onPrevious}
        >
          Previous page
        </Button>
        <span className="af-table-pagination-meta af-tabular">
          {formatCount(from)} to {formatCount(to)} of {formatCount(total)} {safeNoun.many}
        </span>
        <Button
          tier="secondary"
          size="sm"
          disabled={to >= total || !onNext}
          onClick={onNext}
        >
          Next page
        </Button>
      </div>
    );
  };

  const tableArea = (
    <div className="af-table-main">
      {runStrip}
      {partial && (
        <Callout tone="warning" compact className="af-table-banner">
          {typeof partial === 'string' ? partial : partial.message}
        </Callout>
      )}
      {truncation && (
        <Callout tone="warning" compact className="af-table-banner">
          {truncation.message ||
            `Loaded the newest ${formatCount(truncation.loaded)} of ${formatCount(truncation.total)} ${safeNoun.many}. Filters apply to the loaded rows.`}
        </Callout>
      )}
      {renderPagination()}
      {renderTableBody()}
    </div>
  );

  return (
    <div className={`af-datatable ${className}`.trim()}>
      {showFilterBar && (
        <FilterBar
          preset={filterConfig?.preset || (facets.length > 0 || filterConfig?.facets?.length > 0 ? 'faceted' : 'simple')}
          noun={safeNoun}
          query={filterConfig?.query !== undefined ? filterConfig.query : query}
          onQueryChange={
            filterConfig?.onQueryChange !== undefined
              ? filterConfig.onQueryChange
              : (searchEnabled ? setQuery : null)
          }
          placeholder={effectivePlaceholder}
          total={allRows.length}
          shown={outputRows.length}
          facets={filterConfig?.facets ?? facets}
          chips={filterConfig?.chips ?? chips}
          severity={filterConfig?.severity}
          verdict={filterConfig?.verdict}
          createAction={filterConfig?.createAction}
          sortOptions={filterConfig?.sortOptions}
          sortValue={filterConfig?.sortValue}
          onSortChange={filterConfig?.onSortChange}
          queryLanguage={filterConfig?.queryLanguage}
          hasActiveFilters={Boolean(hasActiveFilters || filterConfig?.hasActiveFilters)}
          onClearFilters={handleClearFilters}
          onCopy={effectiveCopyable ? handleCopyFiltered : null}
          copyLabel={copyBtnLabel}
          copyCount={outputRows.length}
          copied={copied}
          exportFormats={effectiveExportable ? exportFormats : null}
          onExport={effectiveExportable ? handleExport : null}
          columns={columnsMenuModel}
          extraActions={typeof extraActions === 'function' ? extraActions(outputRows) : extraActions}
          selection={
            effectiveSelectedCount > 0
              ? {
                  count: effectiveSelectedCount,
                  hiddenCount: hiddenSelectedCount,
                  actions: resolvedBulkActions,
                  onClear: selectable ? () => updateSelection(new Set()) : null,
                }
              : null
          }
        />
      )}

      <div className="visually-hidden" role="status" aria-live="polite">
        {announcement}
      </div>

      {detail && activeRow ? (
        <div className="af-split">
          {tableArea}
          {renderDrawer()}
        </div>
      ) : (
        tableArea
      )}
    </div>
  );
}

export default DataTable;
