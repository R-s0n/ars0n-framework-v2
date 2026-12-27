import React, { useMemo, useState } from 'react';
import DataTable from './DataTable';
import OverflowMenu from './OverflowMenu';
import { formatCount, matchesQuery } from '../../utils/formatters';

function hostFromRow(row) {
  if (!row || typeof row !== 'object') return 'Other';
  if (row.host) return String(row.host);
  if (row.domain) return String(row.domain);
  if (row.url) {
    try {
      return new URL(row.url).hostname || 'Other';
    } catch {
      return 'Other';
    }
  }
  return 'Other';
}

function defaultSearchText(row, columns) {
  return columns
    .map((col) => {
      if (typeof col.searchValue === 'function') return String(col.searchValue(row) ?? '');
      if (typeof col.accessor === 'function') {
        const v = col.accessor(row);
        return Array.isArray(v) ? v.join(' ') : String(v ?? '');
      }
      return String(row?.[col.key] ?? '');
    })
    .join('\u001f');
}

/**
 * DataTable preconfigured for choosing scan targets inside A4 sheets (BUILD-SPEC 3.1.15).
 */
function PickerTable({
  tableId = null,
  noun = { one: 'target', many: 'targets' },
  rows = [],
  columns = [],
  rowKey = (r, i) => r?.id ?? i,
  selection = null,
  onSelectionChange = null,
  scannedKey = null,
  lastScanValue = null,
  groupBy = null,
  groupByHost = false,
  searchPlaceholder = null,
  searchLabel = null,
  extraChips = null,
  extraToolbar = null,
  status = 'ready',
  error = null,
  onRetry = null,
  empty = null,
  maxHeight = '48vh',
  initialSort = null,
  isRowSelectable = null,
  renderLockedCheck = null,
  rowCheckboxLabel = null,
  tbodyTestId = null,
  onQueryChange = null,
  className = '',
}) {
  const [query, setQuery] = useState('');
  const [notScannedOnly, setNotScannedOnly] = useState(false);

  const safeNoun = useMemo(
    () => ({ one: noun?.one || 'target', many: noun?.many || 'targets' }),
    [noun]
  );

  const allRows = useMemo(() => (Array.isArray(rows) ? rows : []), [rows]);

  const selectedSet = useMemo(() => {
    if (selection instanceof Set) return selection;
    if (Array.isArray(selection)) return new Set(selection.map((k) => String(k)));
    return new Set();
  }, [selection]);

  const keyOf = (row, idx) => String(rowKey(row, idx));

  const isScanned = (row) => {
    if (typeof scannedKey === 'function') return Boolean(scannedKey(row));
    if (typeof lastScanValue === 'function') return Boolean(lastScanValue(row));
    return false;
  };

  const notScannedCount = useMemo(() => {
    if (!scannedKey && !lastScanValue) return 0;
    return allRows.filter((r) => !isScanned(r)).length;
  }, [allRows, scannedKey, lastScanValue]);

  const effectiveColumns = useMemo(() => {
    const base = Array.isArray(columns) ? [...columns] : [];
    if ((scannedKey || lastScanValue) && !base.some((c) => c.key === '__lastScan')) {
      if (typeof lastScanValue === 'function') {
        base.push({
          key: '__lastScan',
          label: 'Last scan',
          type: 'timestamp',
          accessor: (r) => lastScanValue(r) || null,
        });
      } else {
        base.push({
          key: '__lastScan',
          label: 'Last scan',
          type: 'text',
          accessor: (r) => (scannedKey(r) ? 'Scanned' : 'Never'),
          render: (r) => (
            <span style={{ color: scannedKey(r) ? 'var(--text-secondary)' : 'var(--text-tertiary)' }}>
              {scannedKey(r) ? 'Scanned' : 'Never'}
            </span>
          ),
        });
      }
    }
    return base;
  }, [columns, scannedKey, lastScanValue]);

  const filteredRows = useMemo(() => {
    const q = query.trim();
    return allRows.filter((row) => {
      if (notScannedOnly && (scannedKey || lastScanValue) && isScanned(row)) {
        return false;
      }
      if (q && !matchesQuery(defaultSearchText(row, effectiveColumns), q)) {
        return false;
      }
      return true;
    });
  }, [allRows, notScannedOnly, scannedKey, lastScanValue, query, effectiveColumns]);

  const resolvedGroupBy = useMemo(() => {
    if (groupBy) return groupBy;
    if (!groupByHost) return null;
    return {
      key: (row) => hostFromRow(row),
      label: (host, grpRows) => (
        <>
          <span className="af-mono">{host}</span>
          <span className="ms-2" style={{ color: 'var(--text-tertiary)' }}>
            {formatCount(grpRows.length)}
          </span>
        </>
      ),
    };
  }, [groupBy, groupByHost]);

  const selectableKeys = (list) => {
    const out = [];
    list.forEach((row, idx) => {
      if (isRowSelectable) {
        const res = isRowSelectable(row);
        if (typeof res === 'string' || !res) return;
      }
      out.push(keyOf(row, idx));
    });
    return out;
  };

  const selectMenuItems = useMemo(() => {
    // Selected keys with no row on screen: a filter hides them, or their row is gone.
    const shownKeys = new Set(filteredRows.map(keyOf));
    const notShown = [...selectedSet].filter((k) => !shownKeys.has(k));
    // Selected keys this table has no row for, such as those of another category's table. A search or
    // the Not scanned chip does not count: "none" and "not yet scanned" speak of the whole table.
    const tableKeys = new Set(allRows.map(keyOf));
    const elsewhere = [...selectedSet].filter((k) => !tableKeys.has(k));

    const items = [
      {
        id: 'select-all',
        label: `Select all ${formatCount(allRows.length)}`,
        disabled: allRows.length === 0,
        onClick: () => onSelectionChange?.(new Set([...selectedSet, ...selectableKeys(allRows)])),
      },
      {
        id: 'select-none',
        label: 'Select none',
        disabled: selectedSet.size === elsewhere.length,
        onClick: () => onSelectionChange?.(new Set(elsewhere)),
      },
    ];

    if (filteredRows.length !== allRows.length) {
      items.push({
        id: 'select-filtered',
        label: `Select the ${formatCount(filteredRows.length)} filtered`,
        disabled: filteredRows.length === 0,
        onClick: () => onSelectionChange?.(new Set([...selectedSet, ...selectableKeys(filteredRows)])),
      });
    }

    if (scannedKey || lastScanValue) {
      items.push({
        id: 'select-unscanned',
        label: `Select not yet scanned (${formatCount(notScannedCount)})`,
        disabled: notScannedCount === 0,
        onClick: () => {
          const unscanned = allRows.filter((r) => !isScanned(r));
          onSelectionChange?.(new Set([...elsewhere, ...selectableKeys(unscanned)]));
        },
      });
    }

    if (notShown.length > 0) {
      items.push({
        id: 'deselect-not-shown',
        label: `Deselect the ${formatCount(notShown.length)} not shown`,
        onClick: () => onSelectionChange?.(new Set([...selectedSet].filter((k) => shownKeys.has(k)))),
      });
    }

    return items;
  }, [allRows, filteredRows, selectedSet, scannedKey, lastScanValue, notScannedCount, onSelectionChange]);

  const hasFilters = Boolean(query.trim() || notScannedOnly);

  return (
    <div className={`af-picker-wrap ${className}`.trim()}>
      <div className="af-picker-bar" role="region" aria-label={`Select ${safeNoun.many}`}>
        <span className="af-picker-count af-tabular" aria-live="polite">
          <strong>{formatCount(selectedSet.size)}</strong> of {formatCount(allRows.length)} selected
        </span>

        <OverflowMenu
          size="sm"
          align="left"
          label="Select"
          items={selectMenuItems}
          renderTrigger={(triggerProps) => (
            <button
              {...triggerProps}
              type="button"
              className="af-ui-btn af-ui-btn--secondary af-ui-btn--sm"
            >
              <span>Select</span>
              <i className="bi bi-chevron-down" aria-hidden="true" />
            </button>
          )}
        />

        <div className="af-filter-search-box">
          <i className="bi bi-search af-filter-search-icon" aria-hidden="true" />
          <input
            type="search"
            className="af-filter-search-input"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              onQueryChange?.(e.target.value);
            }}
            placeholder={searchPlaceholder || `Filter ${safeNoun.many}\u2026 (-term to exclude)`}
            aria-label={searchLabel || `Filter ${safeNoun.many}`}
          />
        </div>

        {(scannedKey || lastScanValue) && (
          <button
            type="button"
            className="af-chip"
            aria-pressed={notScannedOnly}
            onClick={() => setNotScannedOnly((v) => !v)}
          >
            <span>Not scanned</span>
            <span className="af-chip-n">{formatCount(notScannedCount)}</span>
          </button>
        )}

        {extraChips}
        {extraToolbar}

        {hasFilters && (
          <button
            type="button"
            className="af-ui-btn af-ui-btn--link af-ui-btn--sm"
            onClick={() => {
              setQuery('');
              setNotScannedOnly(false);
            }}
          >
            Clear filters
          </button>
        )}

        <span className="af-picker-total af-tabular">
          {formatCount(filteredRows.length)}{' '}
          {filteredRows.length === 1 ? safeNoun.one : safeNoun.many}
        </span>
      </div>

      <DataTable
        tableId={tableId}
        noun={safeNoun}
        rows={filteredRows}
        columns={effectiveColumns}
        rowKey={rowKey}
        filter={false}
        selectable
        selectedKeys={selectedSet}
        onSelectionChange={onSelectionChange}
        isRowSelectable={isRowSelectable}
        renderLockedCheck={renderLockedCheck}
        rowCheckboxLabel={rowCheckboxLabel}
        tbodyTestId={tbodyTestId}
        groupBy={resolvedGroupBy}
        columnCap={Infinity}
        columnsMenu={false}
        initialSort={initialSort}
        status={status}
        error={error}
        onRetry={onRetry}
        empty={empty}
        maxHeight={maxHeight}
      />
    </div>
  );
}

export default PickerTable;
