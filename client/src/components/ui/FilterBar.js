import React from 'react';
import { Form, InputGroup, Button } from 'react-bootstrap';
import { formatCount } from '../../utils/formatters';

function FilterBar({
  searchValue = '',
  onSearchChange = null,
  searchPlaceholder = 'Filter results... (use -term to exclude)',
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
  copyLabel = 'Copy Filtered',
  copied = false,
  onExportCsv = null,
  exportLabel = 'Export CSV',
  extraActions = null,
  selectedCount = 0,
  bulkActions = null,
  className = '',
}) {
  const showCounter = totalCount !== null && totalCount !== undefined;
  const shown = filteredCount !== null && filteredCount !== undefined ? filteredCount : totalCount;

  return (
    <div className={className}>
      <div className="af-filter-bar" role="region" aria-label="Table filters">
        {onSearchChange && (
          <InputGroup size="sm" className="af-filter-search">
            <InputGroup.Text>
              <i className="bi bi-search" aria-hidden="true" />
            </InputGroup.Text>
            <Form.Control
              type="search"
              placeholder={searchPlaceholder}
              aria-label={searchPlaceholder}
              value={searchValue}
              onChange={(e) => onSearchChange(e.target.value)}
            />
          </InputGroup>
        )}

        {facets.map((facet) => (
          <Form.Select
            key={facet.key}
            size="sm"
            aria-label={facet.label}
            value={facet.value}
            onChange={(e) => facet.onChange(e.target.value)}
            style={{ width: 'auto', minWidth: facet.minWidth || '130px' }}
          >
            {facet.options.map((opt) => (
              <option key={String(opt.value)} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </Form.Select>
        ))}

        {sortOptions.length > 0 && onSortChange && (
          <Form.Select
            size="sm"
            aria-label="Sort results"
            value={sortValue}
            onChange={(e) => onSortChange(e.target.value)}
            style={{ width: 'auto', minWidth: '148px' }}
          >
            {sortOptions.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </Form.Select>
        )}

        {chips.length > 0 && (
          <div className="af-filter-chips">
            {chips.map((chip) => (
              <button
                key={chip.key}
                type="button"
                className={`af-chip ${chip.active ? 'is-active' : ''}`.trim()}
                aria-pressed={Boolean(chip.active)}
                onClick={chip.onClick}
              >
                <span>{chip.label}</span>
                {chip.count !== undefined && chip.count !== null && (
                  <span className="af-num text-secondary">{formatCount(chip.count)}</span>
                )}
              </button>
            ))}
          </div>
        )}

        <div className="d-flex align-items-center gap-2 ms-auto flex-wrap">
          {showCounter && (
            <span className="af-filter-count" aria-live="polite">
              Showing {formatCount(shown)} of {formatCount(totalCount)}
            </span>
          )}

          {hasActiveFilters && onClearFilters && (
            <Button
              variant="secondary"
              size="sm"
              className="af-btn-ghost"
              onClick={onClearFilters}
            >
              Clear filters
            </Button>
          )}

          {onCopy && (
            <Button
              variant="secondary"
              size="sm"
              className="af-btn-secondary"
              onClick={onCopy}
              disabled={shown === 0}
            >
              <i className={`bi ${copied ? 'bi-check2' : 'bi-clipboard'} me-1`} aria-hidden="true" />
              {copied ? 'Copied' : copyLabel}
            </Button>
          )}

          {onExportCsv && (
            <Button
              variant="secondary"
              size="sm"
              className="af-btn-secondary"
              onClick={onExportCsv}
              disabled={shown === 0}
            >
              <i className="bi bi-download me-1" aria-hidden="true" />
              {exportLabel}
            </Button>
          )}

          {extraActions}
        </div>
      </div>

      {selectedCount > 0 && bulkActions && (
        <div className="af-bulk-bar" role="region" aria-label="Bulk selection actions">
          <span className="fw-semibold af-num">
            {formatCount(selectedCount)} selected
          </span>
          <div className="d-flex align-items-center gap-2 flex-wrap">
            {bulkActions}
          </div>
        </div>
      )}
    </div>
  );
}

export default FilterBar;
