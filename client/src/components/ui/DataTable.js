import React, { useMemo, useState, useEffect } from 'react';
import { Table } from 'react-bootstrap';
import { EmptyState } from './StateBlocks';
import FilterBar from './FilterBar';
import { compareValues, matchesQuery, downloadCsv } from '../../utils/formatters';

function DataTable({
  columns = [],
  rows = [],
  rowKey = (r, i) => r.id ?? i,
  searchable = false,
  searchPlaceholder = 'Filter results... (use -term to exclude)',
  copyable = false,
  copyAccessor = null,
  copyLabel = 'Copy Filtered',
  exportable = false,
  exportFilename = 'results.csv',
  facets = [],
  chips = [],
  hasExternalFilters = false,
  onClearExternalFilters = null,
  extraActions = null,
  selectedCount = 0,
  bulkActions = null,
  initialSort = null,
  maxHeight = '62vh',
  emptyTitle = 'No results',
  emptyDescription = '',
  filteredEmptyTitle = 'No matching rows',
  filteredEmptyDescription = 'Try adjusting or clearing your filter criteria.',
  onRowClick = null,
  className = '',
}) {
  const [query, setQuery] = useState('');
  const [sort, setSort] = useState(initialSort);
  const [copied, setCopied] = useState(false);
  const [announcement, setAnnouncement] = useState('');

  useEffect(() => {
    if (!copied) return undefined;
    const t = setTimeout(() => setCopied(false), 1800);
    return () => clearTimeout(t);
  }, [copied]);

  const toggleSort = (col) => {
    setSort((prev) => {
      const nextDir = prev && prev.key === col.key && prev.dir === 'asc' ? 'desc' : 'asc';
      setAnnouncement(`Sorted by ${col.label} ${nextDir === 'asc' ? 'ascending' : 'descending'}`);
      return { key: col.key, dir: nextDir };
    });
  };

  const allRows = useMemo(() => (Array.isArray(rows) ? rows : []), [rows]);

  const visibleRows = useMemo(() => {
    let list = allRows;
    const q = query.trim();
    if (searchable && q) {
      list = list.filter((row) => {
        const combined = columns
          .map((col) => {
            if (col.searchValue) return col.searchValue(row);
            const val = col.accessor ? col.accessor(row) : row[col.key];
            return val !== null && val !== undefined ? String(val) : '';
          })
          .join(' ');
        return matchesQuery(combined, q);
      });
    }
    if (sort && sort.key) {
      const col = columns.find((c) => c.key === sort.key);
      if (col) {
        list = [...list].sort((a, b) => {
          const av = col.sortValue
            ? col.sortValue(a)
            : (col.accessor ? col.accessor(a) : a[col.key]);
          const bv = col.sortValue
            ? col.sortValue(b)
            : (col.accessor ? col.accessor(b) : b[col.key]);
          const cmp = compareValues(av, bv);
          return sort.dir === 'asc' ? cmp : -cmp;
        });
      }
    }
    return list;
  }, [allRows, query, searchable, columns, sort]);

  const handleCopyFiltered = async () => {
    if (visibleRows.length === 0) return;
    const firstCol = columns.find((c) => c.copyable !== false) || columns[0];
    const lines = visibleRows
      .map((row) => {
        if (copyAccessor) return copyAccessor(row);
        if (!firstCol) return '';
        const val = firstCol.exportValue
          ? firstCol.exportValue(row)
          : (firstCol.accessor ? firstCol.accessor(row) : row[firstCol.key]);
        return val !== null && val !== undefined ? String(val) : '';
      })
      .filter(Boolean);
    if (lines.length === 0) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(lines.join('\n'));
      }
      setCopied(true);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  const handleExportCsv = () => {
    if (visibleRows.length === 0) return;
    const exportCols = columns.filter((c) => c.exportable !== false);
    downloadCsv(exportCols, visibleRows, exportFilename);
  };

  const hasActiveFilters = Boolean(query.trim() || hasExternalFilters);
  const handleClearFilters = () => {
    setQuery('');
    if (onClearExternalFilters) onClearExternalFilters();
  };

  const showFilterBar = Boolean(
    searchable ||
    copyable ||
    exportable ||
    facets.length > 0 ||
    chips.length > 0 ||
    extraActions ||
    selectedCount > 0
  );

  const isFilteredEmpty = allRows.length > 0 && visibleRows.length === 0;

  return (
    <div className={className}>
      {showFilterBar && (
        <FilterBar
          searchValue={query}
          onSearchChange={searchable ? setQuery : null}
          searchPlaceholder={searchPlaceholder}
          totalCount={allRows.length}
          filteredCount={visibleRows.length}
          facets={facets}
          chips={chips}
          hasActiveFilters={hasActiveFilters}
          onClearFilters={handleClearFilters}
          onCopy={copyable ? handleCopyFiltered : null}
          copyLabel={copyLabel}
          copied={copied}
          onExportCsv={exportable ? handleExportCsv : null}
          extraActions={extraActions}
          selectedCount={selectedCount}
          bulkActions={bulkActions}
        />
      )}

      <div className="visually-hidden" role="status" aria-live="polite">
        {announcement}
      </div>

      {visibleRows.length === 0 ? (
        <EmptyState
          title={isFilteredEmpty ? filteredEmptyTitle : emptyTitle}
          description={isFilteredEmpty ? filteredEmptyDescription : emptyDescription}
        />
      ) : (
        <div
          className="af-table-wrap table-responsive"
          style={maxHeight ? { maxHeight } : undefined}
        >
          <Table hover variant="dark" size="sm" className="align-middle mb-0">
            <thead>
              <tr>
                {columns.map((col) => {
                  const isSorted = sort?.key === col.key;
                  const ariaSort = col.sortable
                    ? (isSorted ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none')
                    : undefined;
                  return (
                    <th
                      key={col.key}
                      scope="col"
                      aria-sort={ariaSort}
                      style={col.width ? { width: col.width } : undefined}
                      className={col.headerClassName || undefined}
                    >
                      {col.sortable ? (
                        <button
                          type="button"
                          className="af-sort-btn"
                          data-active={isSorted ? 'true' : 'false'}
                          onClick={() => toggleSort(col)}
                        >
                          <span>{col.label}</span>
                          <i
                            className={`bi af-sort-icon ${
                              isSorted
                                ? (sort.dir === 'asc' ? 'bi-caret-up-fill' : 'bi-caret-down-fill')
                                : 'bi-arrow-down-up'
                            }`}
                            aria-hidden="true"
                          />
                        </button>
                      ) : (
                        col.label
                      )}
                    </th>
                  );
                })}
              </tr>
            </thead>
            <tbody>
              {visibleRows.map((row, idx) => (
                <tr
                  key={rowKey(row, idx)}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                  style={onRowClick ? { cursor: 'pointer' } : undefined}
                >
                  {columns.map((col) => (
                    <td key={col.key} className={col.cellClassName}>
                      {col.render
                        ? col.render(row, idx)
                        : (col.accessor ? col.accessor(row) : row[col.key])}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}
    </div>
  );
}

export default DataTable;
