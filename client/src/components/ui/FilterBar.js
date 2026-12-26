import React, { useMemo } from 'react';
import Button from './Button';
import OverflowMenu from './OverflowMenu';
import { formatCount } from '../../utils/formatters';

function formatOptionLabel(opt) {
  if (opt.count !== undefined && opt.count !== null) {
    return `${opt.label} (${formatCount(opt.count)})`;
  }
  return opt.label;
}

/**
 * FilterBar (Area 3a baseline; full 4 presets + MoreFiltersMenu land in Area 3b).
 * Maintains full backwards compatibility with legacy props while supporting DataTable v2 count copy,
 * Export CSV/JSON menu, Columns menu, and non-red bulk bar.
 */
function FilterBar({
  noun = { one: 'row', many: 'rows' },
  query = undefined,
  onQueryChange = null,
  searchValue = '',
  onSearchChange = null,
  placeholder = undefined,
  searchPlaceholder = 'Filter results\u2026 (-term to exclude)',
  total = undefined,
  shown = undefined,
  totalCount = null,
  filteredCount = null,
  facets = [],
  chips = [],
  sortOptions = [],
  sortValue = '',
  onSortChange = null,
  hasActiveFilters = false,
  onClearFilters = null,
  onCopy = null,
  copyLabel = undefined,
  copyCount = undefined,
  copied = false,
  exportFormats = null,
  onExport = null,
  onExportCsv = null,
  exportLabel = 'Export',
  columns = null,
  extraActions = null,
  selection = null,
  selectedCount = 0,
  bulkActions = null,
  className = '',
}) {
  const effectiveQuery = query !== undefined ? query : searchValue;
  const effectiveOnQuery = onQueryChange || onSearchChange;
  const effectivePlaceholder = placeholder || searchPlaceholder;

  const resolvedTotal = total !== undefined ? total : totalCount;
  const resolvedShown =
    shown !== undefined
      ? shown
      : (filteredCount !== null && filteredCount !== undefined ? filteredCount : resolvedTotal);
  const showCounter = resolvedTotal !== null && resolvedTotal !== undefined;
  const isFiltered = showCounter && (hasActiveFilters || resolvedShown !== resolvedTotal);

  const effectiveCopyCount = copyCount !== undefined ? copyCount : resolvedShown;
  const resolvedCopyLabel =
    copied
      ? (copyLabel && !/^Copy\b/.test(copyLabel) ? 'Copied' : `Copied ${formatCount(effectiveCopyCount ?? 0)}`)
      : (copyLabel || `Copy ${formatCount(effectiveCopyCount ?? 0)}`);

  const exportMenuItems = useMemo(() => {
    if (!onExport || !Array.isArray(exportFormats) || exportFormats.length === 0) return [];
    const items = [];
    if (exportFormats.includes('csv')) {
      items.push({
        id: 'export-csv',
        label: 'Export CSV',
        icon: 'bi-filetype-csv',
        onClick: () => onExport('csv'),
      });
    }
    if (exportFormats.includes('json')) {
      items.push({
        id: 'export-json',
        label: 'Export JSON',
        icon: 'bi-filetype-json',
        onClick: () => onExport('json'),
      });
    }
    return items;
  }, [onExport, exportFormats]);

  const columnsMenuItems = useMemo(() => {
    if (!columns) return [];
    const items = [
      {
        type: 'caption',
        label: `Columns \u00b7 ${formatCount(columns.visibleCount)} of ${formatCount(columns.totalCount)} shown`,
      },
      ...(columns.items || []).map((col) => ({
        id: `col-${col.key}`,
        type: 'checkbox',
        label: col.label,
        checked: Boolean(col.visible),
        onClick: () => columns.onToggle?.(col.key),
      })),
    ];

    const footerActions = [];
    if (columns.onReset) {
      footerActions.push({
        id: 'cols-reset',
        label: 'Reset columns',
        icon: 'bi-arrow-counterclockwise',
        onClick: () => columns.onReset(),
      });
    }
    if (columns.onDensity && columns.density !== null && columns.density !== undefined) {
      footerActions.push({
        id: 'cols-density',
        type: 'checkbox',
        label: 'Compact rows',
        checked: Boolean(columns.density),
        onClick: () => columns.onDensity(!columns.density),
      });
    }
    if (columns.expandAll) {
      footerActions.push({
        id: 'cols-expand-all',
        label: 'Expand all',
        onClick: () => columns.expandAll(),
      });
    }
    if (columns.collapseAll) {
      footerActions.push({
        id: 'cols-collapse-all',
        label: 'Collapse all',
        onClick: () => columns.collapseAll(),
      });
    }
    if (footerActions.length > 0) {
      items.push({ type: 'separator' }, ...footerActions);
    }
    return items;
  }, [columns]);

  const effectiveSelCount = selection ? selection.count : selectedCount;
  const effectiveSelHidden = selection ? selection.hiddenCount : 0;
  const effectiveBulkActions = selection ? selection.actions : bulkActions;
  const effectiveClearSelection = selection ? selection.onClear : null;

  return (
    <div className={`af-filter-shell ${className}`.trim()}>
      <div className="af-filter-row" role="region" aria-label="Table filters">
        {effectiveOnQuery && (
          <div className="af-filter-search-box">
            <i className="bi bi-search af-filter-search-icon" aria-hidden="true" />
            <input
              type="search"
              className="af-filter-search-input"
              placeholder={effectivePlaceholder}
              aria-label={effectivePlaceholder}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={effectiveQuery}
              onChange={(e) => effectiveOnQuery(e.target.value)}
            />
          </div>
        )}

        {facets.map((facet) => (
          <select
            key={facet.key}
            className="af-filter-select"
            aria-label={facet.label}
            value={facet.value}
            onChange={(e) => facet.onChange(e.target.value)}
          >
            {(facet.options || []).map((opt) => (
              <option key={String(opt.value)} value={opt.value}>
                {formatOptionLabel(opt)}
              </option>
            ))}
          </select>
        ))}

        {sortOptions.length > 0 && onSortChange && (
          <select
            className="af-filter-select"
            aria-label="Sort results"
            value={sortValue}
            onChange={(e) => onSortChange(e.target.value)}
          >
            {sortOptions.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        )}

        {chips.length > 0 && (
          <div className="af-filter-chips">
            {chips.map((chip) => {
              const pressed = chip.pressed !== undefined ? Boolean(chip.pressed) : Boolean(chip.active);
              const handleClick = chip.onToggle || chip.onClick;
              return (
                <button
                  key={chip.key}
                  type="button"
                  className={`af-chip ${pressed ? 'is-active' : ''}`.trim()}
                  aria-pressed={pressed}
                  onClick={handleClick}
                >
                  <span>{chip.label}</span>
                  {chip.count !== undefined && chip.count !== null && (
                    <span className="af-num af-cell-muted">{formatCount(chip.count)}</span>
                  )}
                </button>
              );
            })}
          </div>
        )}

        <div className="af-filter-right">
          {showCounter && (
            <span className="af-filter-meta-count" aria-live="polite">
              {isFiltered ? (
                <>
                  <strong>{formatCount(resolvedShown)}</strong> of {formatCount(resolvedTotal)}
                </>
              ) : (
                `${formatCount(resolvedTotal)} ${resolvedTotal === 1 ? (noun?.one || 'row') : (noun?.many || 'rows')}`
              )}
            </span>
          )}

          {hasActiveFilters && onClearFilters && (
            <Button tier="link" size="sm" onClick={onClearFilters}>
              Clear filters
            </Button>
          )}

          {onCopy && (
            <Button
              tier="secondary"
              size="sm"
              icon={copied ? 'bi-check2' : 'bi-clipboard'}
              disabled={resolvedShown === 0}
              title={resolvedShown === 0 ? 'Nothing to copy' : undefined}
              onClick={onCopy}
            >
              {resolvedCopyLabel}
            </Button>
          )}

          {exportMenuItems.length > 0 ? (
            <OverflowMenu
              size="sm"
              align="right"
              label={exportLabel}
              items={exportMenuItems}
              renderTrigger={(triggerProps) => (
                <Button
                  {...triggerProps}
                  tier="secondary"
                  size="sm"
                  icon="bi-download"
                  disabled={resolvedShown === 0}
                >
                  {exportLabel}
                  <i className="bi bi-chevron-down" aria-hidden="true" />
                </Button>
              )}
            />
          ) : (
            onExportCsv && (
              <Button
                tier="secondary"
                size="sm"
                icon="bi-download"
                disabled={resolvedShown === 0}
                onClick={onExportCsv}
              >
                {exportLabel}
              </Button>
            )
          )}

          {columnsMenuItems.length > 0 && (
            <OverflowMenu
              size="sm"
              align="right"
              label="Choose columns"
              items={columnsMenuItems}
              renderTrigger={(triggerProps) => (
                <Button
                  {...triggerProps}
                  tier="secondary"
                  size="sm"
                  icon="bi-layout-three-columns"
                  aria-label="Choose columns"
                  title="Choose columns"
                />
              )}
            />
          )}

          {extraActions}
        </div>
      </div>

      {effectiveSelCount > 0 && (effectiveBulkActions || effectiveClearSelection) && (
        <div className="af-bulk-row" role="region" aria-label="Bulk selection actions">
          <span className="af-bulk-count">
            {formatCount(effectiveSelCount)} selected
            {effectiveSelHidden > 0 && (
              <span className="af-bulk-hidden">
                {' '}({formatCount(effectiveSelHidden)} hidden by filters)
              </span>
            )}
          </span>
          {effectiveBulkActions && (
            <div className="af-bulk-actions">{effectiveBulkActions}</div>
          )}
          {effectiveClearSelection && (
            <Button
              tier="link"
              size="sm"
              className="af-bulk-clear"
              onClick={effectiveClearSelection}
            >
              Clear selection
            </Button>
          )}
        </div>
      )}
    </div>
  );
}

export default FilterBar;
