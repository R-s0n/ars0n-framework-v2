import React, { useMemo, useState } from 'react';
import { Table, Form, InputGroup } from 'react-bootstrap';
import { EmptyState } from './StateBlocks';

function DataTable({
  columns = [],
  rows = [],
  rowKey = (r, i) => r.id ?? i,
  searchable = false,
  searchPlaceholder = 'Filter rows...',
  initialSort = null,
  emptyTitle = 'No results',
  emptyDescription = '',
  onRowClick = null,
  className = '',
}) {
  const [query, setQuery] = useState('');
  const [sort, setSort] = useState(initialSort);

  const toggleSort = (key) => {
    setSort((prev) => {
      if (prev && prev.key === key) {
        return { key, dir: prev.dir === 'asc' ? 'desc' : 'asc' };
      }
      return { key, dir: 'asc' };
    });
  };

  const visibleRows = useMemo(() => {
    let list = Array.isArray(rows) ? rows : [];
    const q = query.trim().toLowerCase();
    if (searchable && q) {
      list = list.filter((row) =>
        columns.some((col) => {
          const val = col.accessor ? col.accessor(row) : row[col.key];
          return val !== null && val !== undefined && String(val).toLowerCase().includes(q);
        })
      );
    }
    if (sort && sort.key) {
      const col = columns.find((c) => c.key === sort.key);
      if (col) {
        list = [...list].sort((a, b) => {
          const av = col.sortValue ? col.sortValue(a) : (col.accessor ? col.accessor(a) : a[col.key]);
          const bv = col.sortValue ? col.sortValue(b) : (col.accessor ? col.accessor(b) : b[col.key]);
          if (av === bv) return 0;
          if (av === null || av === undefined) return 1;
          if (bv === null || bv === undefined) return -1;
          const cmp = typeof av === 'number' && typeof bv === 'number'
            ? av - bv
            : String(av).localeCompare(String(bv), undefined, { numeric: true });
          return sort.dir === 'asc' ? cmp : -cmp;
        });
      }
    }
    return list;
  }, [rows, query, searchable, columns, sort]);

  return (
    <div className={className}>
      {searchable && (
        <InputGroup size="sm" className="mb-2" style={{ maxWidth: '360px' }}>
          <InputGroup.Text className="bg-dark border-secondary text-white-50">
            <i className="bi bi-search" aria-hidden="true" />
          </InputGroup.Text>
          <Form.Control
            type="search"
            className="custom-input"
            placeholder={searchPlaceholder}
            aria-label={searchPlaceholder}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </InputGroup>
      )}
      {visibleRows.length === 0 ? (
        <EmptyState title={emptyTitle} description={emptyDescription} />
      ) : (
        <div className="table-responsive">
          <Table striped hover variant="dark" size="sm" className="align-middle mb-0">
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
                      className={col.sortable ? 'sortable-header' : ''}
                      style={col.sortable ? { cursor: 'pointer', userSelect: 'none' } : undefined}
                      onClick={col.sortable ? () => toggleSort(col.key) : undefined}
                    >
                      {col.label}
                      {col.sortable && isSorted && (
                        <i
                          className={`bi ms-1 ${sort.dir === 'asc' ? 'bi-caret-up-fill' : 'bi-caret-down-fill'}`}
                          aria-hidden="true"
                        />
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
                      {col.render ? col.render(row) : (col.accessor ? col.accessor(row) : row[col.key])}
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
