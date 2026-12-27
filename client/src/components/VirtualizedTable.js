import React, { forwardRef } from 'react';
import VirtualizedList from './VirtualizedList';

/**
 * VirtualizedTable - tabular virtualization on top of VirtualizedList (G1.5, BUILD-SPEC 3.1.9).
 *
 * Because react-window rows are absolutely positioned, an HTML table cannot be virtualized
 * directly. This renders a sticky ARIA rowgroup header above a virtualized body of ARIA rows
 * using the exact design-token classes of DataTable. Used only by DataTable.
 */

function colStyle(col) {
  if (col.fixedWidth) {
    return {
      flex: `0 0 ${col.fixedWidth}`,
      width: col.fixedWidth,
      minWidth: col.fixedWidth,
    };
  }
  return {
    flex: col.flex != null ? col.flex : (col.width ? `0 0 ${col.width}` : '1 1 0'),
    width: col.width,
    minWidth: col.minWidth != null ? col.minWidth : 96,
  };
}

const VirtualizedTable = forwardRef(function VirtualizedTable(
  {
    columns = [],
    rows = [],
    renderCell,
    renderHeaderCell = null,
    onSort,
    renderSortIcon,
    getRowKey,
    getRowProps = null,
    renderRowExtra = null,
    height = '62vh',
    estimatedRowHeight = 40,
    compact = false,
    ariaLabel = undefined,
    headerClassName = '',
    className = '',
    style,
  },
  ref
) {
  return (
    <div
      role="table"
      aria-label={ariaLabel}
      aria-rowcount={rows.length + 1}
      className={`af-vtable${compact ? ' is-compact' : ''} ${className}`.trim()}
      style={style}
    >
      <div role="rowgroup" className={`af-vtable-head ${headerClassName}`.trim()}>
        <div role="row" aria-rowindex={1} className="af-vtable-head-row">
          {columns.map((col) => {
            const alignEnd = col.align === 'end' || col.align === 'right';
            return (
              <div
                key={col.key}
                role="columnheader"
                aria-sort={col.ariaSort}
                className={`af-vtable-th${alignEnd ? ' is-end' : ''}${col.headerClassName ? ` ${col.headerClassName}` : ''}`}
                style={colStyle(col)}
              >
                {renderHeaderCell ? (
                  renderHeaderCell(col)
                ) : col.sortable && onSort ? (
                  <button
                    type="button"
                    className="af-sort"
                    onClick={(e) => onSort(col.key, e)}
                  >
                    <span>{col.label}</span>
                    {renderSortIcon ? renderSortIcon(col.key) : null}
                  </button>
                ) : (
                  col.label
                )}
              </div>
            );
          })}
        </div>
      </div>

      <div role="rowgroup" className="af-vtable-body">
        <VirtualizedList
          ref={ref}
          items={rows}
          height={height}
          estimatedItemSize={estimatedRowHeight}
          itemKey={getRowKey}
          renderItem={(row, index) => {
            if (row && row.__afGroupHeader) {
              return (
                <div
                  role="row"
                  aria-rowindex={index + 2}
                  className="af-vtable-group-row"
                >
                  <div role="cell" className="af-vtable-group-cell">
                    {row.render()}
                  </div>
                </div>
              );
            }
            const rowProps = getRowProps ? getRowProps(row, index) : {};
            const extra = renderRowExtra ? renderRowExtra(row, index) : null;
            return (
              <div className="af-vtable-item">
                <div
                  role="row"
                  aria-rowindex={index + 2}
                  {...rowProps}
                  className={`af-vtable-row${rowProps.className ? ` ${rowProps.className}` : ''}`}
                >
                  {columns.map((col) => {
                    const alignEnd = col.align === 'end' || col.align === 'right';
                    return (
                      <div
                        key={col.key}
                        role="cell"
                        className={`af-vtable-cell${alignEnd ? ' is-end' : ''}${col.cellClassName ? ` ${col.cellClassName}` : ''}`}
                        style={colStyle(col)}
                      >
                        {renderCell(row, col.key, index)}
                      </div>
                    );
                  })}
                </div>
                {extra}
              </div>
            );
          }}
        />
      </div>
    </div>
  );
});

export default VirtualizedTable;
