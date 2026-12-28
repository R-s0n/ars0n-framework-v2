import React, { useMemo } from 'react';
import { DataTable } from '../components/ui';
import { formatCount } from '../utils/formatters';

export function parseArchiveHostRows(scan) {
  let rows = [];
  try {
    const raw = scan?.target_results;
    if (raw) rows = typeof raw === 'string' ? JSON.parse(raw) : raw;
  } catch {
    rows = [];
  }
  if (!Array.isArray(rows)) return [];
  return rows.map((r, i) => ({
    id: `${r.host || 'host'}-${i}`,
    host: r.host || '',
    hostType: r.is_direct ? 'Direct' : 'Adjacent',
    status: r.status || 'completed',
    urls: Number(r.urls || 0),
    elapsed: r.elapsed || '',
    details: r.error || r.note || '',
  }));
}

export const ArchiveHostSummary = ({ scan }) => {
  const rows = useMemo(() => parseArchiveHostRows(scan), [scan]);

  const columns = useMemo(
    () => [
      { key: 'host', label: 'Host', type: 'host' },
      { key: 'hostType', label: 'Host type', type: 'tags', width: '110px' },
      { key: 'status', label: 'Status', type: 'state', width: '120px' },
      { key: 'urls', label: 'URLs', type: 'count', width: '90px' },
      { key: 'elapsed', label: 'Duration', type: 'text', mono: true, width: '100px' },
      { key: 'details', label: 'Details', type: 'text', wrap: true },
    ],
    []
  );

  if (rows.length === 0) return null;

  const errorCount = rows.filter((r) => String(r.status).toLowerCase() === 'error').length;

  return (
    <details className="af-collapsible mb-3" open={errorCount > 0 || undefined}>
      <summary className="af-collapsible-summary">
        <span>Hosts queried ({formatCount(rows.length)})</span>
        {errorCount > 0 && (
          <span className="af-tag ms-2">
            {formatCount(errorCount)} {errorCount === 1 ? 'error' : 'errors'}
          </span>
        )}
      </summary>
      <div className="mt-2">
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.id}
          filter={false}
          columnsMenu={false}
          columnCap={Infinity}
          copyable={false}
          exportable={false}
          maxHeight="260px"
          caption="Hosts queried during this run"
        />
      </div>
    </details>
  );
};

export default ArchiveHostSummary;
