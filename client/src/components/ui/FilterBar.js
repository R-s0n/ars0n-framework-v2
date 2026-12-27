import React, { useEffect, useId, useMemo, useRef, useState } from 'react';
import Button from './Button';
import Callout from './Callout';
import OverflowMenu from './OverflowMenu';
import SegmentedControl from './SegmentedControl';
import { SeverityBadge } from './SeverityBadge';
import MoreFiltersMenu, { clearFacetValue, isFacetActive } from './MoreFiltersMenu';
import QueryLanguageHelp, { QUERY_PRESETS } from '../QueryLanguageHelp';
import { formatCount } from '../../utils/formatters';

const SEVERITY_LEVELS = ['critical', 'high', 'medium', 'low', 'info'];

function formatOptionLabel(opt) {
  if (opt.count !== undefined && opt.count !== null) {
    return `${opt.label} (${formatCount(opt.count)})`;
  }
  return opt.label;
}

function isChipSelectedInFacet(facet, opt) {
  if (opt.pressed !== undefined) return Boolean(opt.pressed);
  if (opt.active !== undefined) return Boolean(opt.active);
  if (facet.value instanceof Set) return facet.value.has(opt.value);
  if (Array.isArray(facet.value)) return facet.value.includes(opt.value);
  return String(facet.value ?? '') === String(opt.value);
}

function toggleChipInFacet(facet, opt) {
  if (opt.onToggle || opt.onClick) {
    (opt.onToggle || opt.onClick)();
    return;
  }
  if (facet.value instanceof Set) {
    const next = new Set(facet.value);
    if (next.has(opt.value)) next.delete(opt.value);
    else next.add(opt.value);
    facet.onChange?.(next);
    return;
  }
  if (Array.isArray(facet.value)) {
    const exists = facet.value.includes(opt.value);
    const next = exists
      ? facet.value.filter((v) => v !== opt.value)
      : [...facet.value, opt.value];
    facet.onChange?.(next);
    return;
  }
  const nextVal = String(facet.value) === String(opt.value) ? '' : opt.value;
  facet.onChange?.(nextVal);
}

/**
 * Unified FilterBar across all 4 presets: simple, faceted, triage, query (BUILD-SPEC 3.5).
 * Enforces inline facet caps (max 2 select facets and 1 chip group; overflow -> MoreFiltersMenu),
 * verdict control scaling (SegmentedControl up to 4 options, select at 5+), bulk bar cap at 4 buttons,
 * and container-query wrapping.
 */
function FilterBar({
  preset = 'simple',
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
  createAction = null,
  facets = [],
  chips = [],
  severity = null,
  verdict = null,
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
  queryLanguage = null,
  className = '',
}) {
  const [queryHelpOpen, setQueryHelpOpen] = useState(false);
  const queryHelpRef = useRef(null);
  const queryHelpBtnRef = useRef(null);
  const queryHelpId = useId();
  const debounceTimerRef = useRef(null);

  useEffect(() => {
    if (!queryHelpOpen) return undefined;
    const handlePointerDown = (e) => {
      if (queryHelpRef.current && !queryHelpRef.current.contains(e.target)) {
        setQueryHelpOpen(false);
      }
    };
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        setQueryHelpOpen(false);
        requestAnimationFrame(() => queryHelpBtnRef.current?.focus?.());
      }
    };
    document.addEventListener('pointerdown', handlePointerDown);
    document.addEventListener('mousedown', handlePointerDown);
    // In the capture phase, because a window around it closes on an Escape that reaches the page.
    document.addEventListener('keydown', handleKeyDown, true);
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown);
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown, true);
    };
  }, [queryHelpOpen]);

  useEffect(() => {
    return () => {
      if (debounceTimerRef.current) clearTimeout(debounceTimerRef.current);
    };
  }, []);

  const effectiveQuery = query !== undefined ? query : searchValue;
  const effectiveOnQuery = onQueryChange || onSearchChange;
  const effectivePlaceholder = placeholder || searchPlaceholder;

  const resolvedTotal = total !== undefined ? total : totalCount;
  const resolvedShown =
    shown !== undefined
      ? shown
      : (filteredCount !== null && filteredCount !== undefined ? filteredCount : resolvedTotal);
  const showCounter = resolvedTotal !== null && resolvedTotal !== undefined;

  // Partition facets into inline (max 2 selects, max 1 chip group) and overflow (MoreFiltersMenu) (3.5.6)
  const verdictUsesSelect = Boolean(verdict && Array.isArray(verdict.options) && verdict.options.length >= 5);
  const maxInlineSelects = preset === 'triage' && verdictUsesSelect ? 1 : 2;
  const hasTopLevelChips = Boolean((preset === 'triage' && severity) || (Array.isArray(chips) && chips.length > 0));
  const maxInlineChipGroups = hasTopLevelChips ? 0 : 1;

  const { inlineSelects, inlineChipGroups, overflowFacets } = useMemo(() => {
    const sel = [];
    const chipGrps = [];
    const overflow = [];
    for (const facet of Array.isArray(facets) ? facets : []) {
      if (!facet) continue;
      const kind = facet.kind || 'select';
      if (kind === 'select') {
        if (sel.length < maxInlineSelects) sel.push(facet);
        else overflow.push(facet);
      } else if (kind === 'chips') {
        const optionCount = Array.isArray(facet.options) ? facet.options.length : 0;
        if (chipGrps.length < maxInlineChipGroups && optionCount <= 6) {
          chipGrps.push(facet);
        } else {
          overflow.push(facet);
        }
      } else {
        overflow.push(facet);
      }
    }
    return { inlineSelects: sel, inlineChipGroups: chipGrps, overflowFacets: overflow };
  }, [facets, maxInlineSelects, maxInlineChipGroups]);

  const anyFacetActive = useMemo(
    () => (Array.isArray(facets) ? facets.some(isFacetActive) : false),
    [facets]
  );

  const anySeverityActive = Boolean(
    severity &&
      severity.selected &&
      (severity.selected instanceof Set
        ? severity.selected.size > 0
        : Array.isArray(severity.selected) && severity.selected.length > 0)
  );

  const effectiveHasActiveFilters = Boolean(
    hasActiveFilters ||
      anyFacetActive ||
      anySeverityActive ||
      (effectiveQuery && String(effectiveQuery).trim().length > 0)
  );

  const isFiltered = showCounter && (effectiveHasActiveFilters || resolvedShown !== resolvedTotal);

  const handleClearAll = () => {
    if (effectiveOnQuery && effectiveQuery) effectiveOnQuery('');
    for (const f of Array.isArray(facets) ? facets : []) {
      if (isFacetActive(f)) clearFacetValue(f);
    }
    onClearFilters?.();
  };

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

  // Bulk bar model with 4-button cap (3.5.3, 3.1.18)
  const effectiveSelCount = selection ? selection.count : selectedCount;
  const effectiveSelHidden = selection ? selection.hiddenCount : 0;
  const effectiveBulkActions = selection ? selection.actions : bulkActions;
  const effectiveBulkItems = selection && Array.isArray(selection.items) ? selection.items : null;
  const effectiveClearSelection = selection ? selection.onClear : null;

  const renderBulkItems = () => {
    if (effectiveBulkItems && effectiveBulkItems.length > 0) {
      const regular = effectiveBulkItems.filter((it) => it && it.tone !== 'danger');
      const danger = effectiveBulkItems.filter((it) => it && it.tone === 'danger');
      const ordered = [...regular, ...danger];
      const shownBtns = ordered.slice(0, 4);
      const overflowBtns = ordered.slice(4);
      return (
        <div className="af-bulk-actions">
          {shownBtns.map((item) => (
            <Button
              key={item.key || item.label}
              tier="secondary"
              size="sm"
              icon={item.icon}
              disabled={Boolean(item.disabled)}
              onClick={item.onClick}
            >
              {item.label}
            </Button>
          ))}
          {overflowBtns.length > 0 && (
            <OverflowMenu
              size="sm"
              align="right"
              label="More actions"
              items={overflowBtns.map((item) => ({
                id: item.key || item.label,
                label: item.label,
                icon: item.icon,
                tone: item.tone,
                disabled: Boolean(item.disabled),
                onClick: item.onClick,
              }))}
            />
          )}
        </div>
      );
    }
    if (effectiveBulkActions) {
      return <div className="af-bulk-actions">{effectiveBulkActions}</div>;
    }
    return null;
  };

  const renderCountNode = () => {
    if (!showCounter) return null;
    return (
      <span className="af-filter-meta-count" aria-live="polite">
        {isFiltered ? (
          <>
            <strong>{formatCount(resolvedShown)}</strong> of {formatCount(resolvedTotal)}
          </>
        ) : (
          `${formatCount(resolvedTotal)} ${resolvedTotal === 1 ? (noun?.one || 'row') : (noun?.many || 'rows')}`
        )}
      </span>
    );
  };

  // Query preset (3.5.5)
  if (preset === 'query' && queryLanguage) {
    const qVal = queryLanguage.value ?? '';
    const presetsList = Array.isArray(queryLanguage.presets) ? queryLanguage.presets : QUERY_PRESETS;

    const handleQueryInputChange = (nextVal) => {
      queryLanguage.onChange?.(nextVal);
      if (queryLanguage.onSubmit) {
        if (debounceTimerRef.current) clearTimeout(debounceTimerRef.current);
        debounceTimerRef.current = setTimeout(() => {
          queryLanguage.onSubmit(nextVal);
        }, 300);
      }
    };

    const handleQueryKeyDown = (e) => {
      if (e.key === 'Enter' && !e.nativeEvent?.isComposing) {
        e.preventDefault();
        if (debounceTimerRef.current) clearTimeout(debounceTimerRef.current);
        queryLanguage.onSubmit?.(qVal);
      }
    };

    const applyPresetOrExample = (q) => {
      if (debounceTimerRef.current) clearTimeout(debounceTimerRef.current);
      queryLanguage.onChange?.(q);
      queryLanguage.onSubmit?.(q);
      setQueryHelpOpen(false);
    };

    return (
      <div className={`af-filter-shell ${className}`.trim()}>
        <div className="af-filter-row" role="region" aria-label="Query filter">
          <div className="af-filter-search-box is-query">
            <i className="bi bi-funnel af-filter-search-icon" aria-hidden="true" />
            <input
              type="search"
              className="af-filter-search-input is-mono"
              placeholder={effectivePlaceholder || 'method = POST AND status >= 400'}
              aria-label="Filter with query language"
              aria-invalid={queryLanguage.error ? 'true' : undefined}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              value={qVal}
              onChange={(e) => handleQueryInputChange(e.target.value)}
              onKeyDown={handleQueryKeyDown}
            />
          </div>

          <div ref={queryHelpRef} className="af-popover-anchor">
            <Button
              ref={queryHelpBtnRef}
              tier="secondary"
              size="sm"
              aria-haspopup="dialog"
              aria-expanded={queryHelpOpen}
              aria-controls={queryHelpOpen ? queryHelpId : undefined}
              onClick={() => setQueryHelpOpen((prev) => !prev)}
            >
              Query help
            </Button>
            {queryHelpOpen && (
              <div
                id={queryHelpId}
                role="dialog"
                aria-label="Query language help"
                className="af-query-help-panel"
              >
                <QueryLanguageHelp
                  variant="popover"
                  onExample={applyPresetOrExample}
                  extra={queryLanguage.helpExtra}
                />
              </div>
            )}
          </div>

          {qVal.trim().length > 0 && (
            <Button
              tier="link"
              size="sm"
              onClick={() => applyPresetOrExample('')}
            >
              Clear
            </Button>
          )}

          <div className="af-filter-right">
            {renderCountNode()}
            {extraActions}
          </div>
        </div>

        {queryLanguage.error && (
          <div className="af-filter-query-error" role="alert">
            {queryLanguage.error}
          </div>
        )}

        {presetsList.length > 0 && (
          <div className="af-filter-presets" role="group" aria-label="Query presets">
            <span className="af-filter-presets-label">Presets</span>
            {presetsList.map((p) => {
              const pressed = qVal.trim() === p.query.trim();
              return (
                <button
                  key={p.key}
                  type="button"
                  className={`af-chip ${pressed ? 'is-active' : ''}`.trim()}
                  aria-pressed={pressed}
                  onClick={() => applyPresetOrExample(pressed ? '' : p.query)}
                >
                  {p.label}
                </button>
              );
            })}
          </div>
        )}

        {queryLanguage.truncated && (
          <Callout tone="warning" compact>
            {queryLanguage.truncated.message ||
              `Showing the newest ${formatCount(queryLanguage.truncated.limit || queryLanguage.truncated.shown)} matches. Narrow the query to see older requests.`}
          </Callout>
        )}

        {effectiveSelCount > 0 && (effectiveBulkItems || effectiveBulkActions || effectiveClearSelection) && (
          <div className="af-bulk-row" role="region" aria-label="Bulk selection actions">
            <span className="af-bulk-count">
              {formatCount(effectiveSelCount)} selected
              {effectiveSelHidden > 0 && (
                <span className="af-bulk-hidden">
                  {' '}({formatCount(effectiveSelHidden)} hidden by filters)
                </span>
              )}
            </span>
            {renderBulkItems()}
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

  const isSeveritySelected = (level) => {
    if (!severity?.selected) return false;
    if (severity.selected instanceof Set) return severity.selected.has(level);
    if (Array.isArray(severity.selected)) return severity.selected.includes(level);
    return Boolean(severity.selected[level]);
  };

  return (
    <div className={`af-filter-shell ${className}`.trim()}>
      {preset === 'triage' && (severity || verdict) && (
        <div className="af-filter-triage-top" role="region" aria-label="Severity and verdict filters">
          {severity && (
            <div className="af-filter-chips" role="group" aria-label="Severity">
              {SEVERITY_LEVELS.map((level) => {
                const count = Number(severity.counts?.[level] ?? 0);
                return (
                  <SeverityBadge
                    key={level}
                    severity={level}
                    count={count}
                    as="chip"
                    pressed={isSeveritySelected(level)}
                    onToggle={severity.onToggle}
                    className={count === 0 ? 'af-sev-zero' : ''}
                  />
                );
              })}
            </div>
          )}

          {verdict && Array.isArray(verdict.options) && verdict.options.length > 0 && (
            <div className="af-filter-triage-verdict">
              {verdict.options.length <= 4 ? (
                <SegmentedControl
                  ariaLabel={verdict.label || 'Verdict'}
                  options={verdict.options}
                  value={verdict.value}
                  onChange={verdict.onChange}
                />
              ) : (
                <select
                  className="af-filter-select"
                  aria-label={verdict.label || 'Verdict'}
                  value={verdict.value}
                  onChange={(e) => verdict.onChange?.(e.target.value)}
                >
                  {verdict.options.map((opt) => (
                    <option key={String(opt.value)} value={opt.value}>
                      {formatOptionLabel(opt)}
                    </option>
                  ))}
                </select>
              )}
            </div>
          )}
        </div>
      )}

      <div className="af-filter-row" role="region" aria-label="Table filters">
        {createAction}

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

        {inlineSelects.map((facet) => (
          <select
            key={facet.key}
            className="af-filter-select"
            aria-label={facet.label}
            value={facet.value ?? ''}
            onChange={(e) => facet.onChange?.(e.target.value)}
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

        {inlineChipGroups.map((facet) => (
          <div key={facet.key} className="af-filter-chips" role="group" aria-label={facet.label}>
            {(facet.options || []).map((opt) => {
              const pressed = isChipSelectedInFacet(facet, opt);
              return (
                <button
                  key={String(opt.key ?? opt.value)}
                  type="button"
                  className={`af-chip ${pressed ? 'is-active' : ''}`.trim()}
                  aria-pressed={pressed}
                  onClick={() => toggleChipInFacet(facet, opt)}
                >
                  <span>{opt.label}</span>
                  {opt.count !== undefined && opt.count !== null && (
                    <span className="af-num af-cell-muted">{formatCount(opt.count)}</span>
                  )}
                </button>
              );
            })}
          </div>
        ))}

        {overflowFacets.length > 0 && <MoreFiltersMenu facets={overflowFacets} />}

        <div className="af-filter-right">
          {renderCountNode()}

          {effectiveHasActiveFilters && (onClearFilters || anyFacetActive || effectiveOnQuery) && (
            <Button tier="link" size="sm" onClick={handleClearAll}>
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

      {effectiveSelCount > 0 && (effectiveBulkItems || effectiveBulkActions || effectiveClearSelection) && (
        <div className="af-bulk-row" role="region" aria-label="Bulk selection actions">
          <span className="af-bulk-count">
            {formatCount(effectiveSelCount)} selected
            {effectiveSelHidden > 0 && (
              <span className="af-bulk-hidden">
                {' '}({formatCount(effectiveSelHidden)} hidden by filters)
              </span>
            )}
          </span>
          {renderBulkItems()}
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
