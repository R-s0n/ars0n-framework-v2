import React, { useMemo } from 'react';
import { AppModal, DataTable, StatusPill, EmptyState, ErrorBanner } from '../components/ui';
import { formatCount, formatDuration, formatEmpty } from '../utils/formatters';

function parseGitHubDomains(result) {
  if (!result || result === '' || result === 'undefined' || result === 'null') return [];
  try {
    const parsed = JSON.parse(result);
    if (Array.isArray(parsed)) {
      return parsed.map((d) => (typeof d === 'string' ? d : d?.domain || String(d)));
    }
    if (Array.isArray(parsed?.domains)) {
      return parsed.domains.map((d) => (typeof d === 'string' ? d : d?.domain || String(d)));
    }
    return [];
  } catch {
    return [];
  }
}

export const GitHubReconResultsModal = ({
  show,
  handleClose,
  scan,
}) => {
  const rows = useMemo(
    () => parseGitHubDomains(scan?.result).map((domain, idx) => ({ id: idx + 1, domain })),
    [scan]
  );

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'domain', label: 'Domain', sortable: true, cellClassName: 'af-mono' },
  ], []);

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="GitHub Recon Results"
      subtitle={scan?.company_name ? `Company: ${scan.company_name}` : null}
      badge={<span className="af-tag af-num">{formatCount(rows.length)} domains</span>}
      size="xl"
      showDefaultClose
    >
      {scan ? (
        <>
          <div className="af-metric-grid mb-3">
            <div className="af-metric-cell">
              <div className="af-metric-val" style={{ fontSize: '1rem' }}><StatusPill status={scan.status} /></div>
              <div className="af-metric-label">Status</div>
            </div>
            <div className="af-metric-cell">
              <div className={`af-metric-val ${rows.length > 0 ? '' : 'is-zero'}`}>{formatCount(rows.length)}</div>
              <div className="af-metric-label">Domains Found</div>
            </div>
            <div className="af-metric-cell">
              <div className="af-metric-val" style={{ fontSize: '1.05rem' }}>{formatDuration(scan.execution_time)}</div>
              <div className="af-metric-label">Execution Time</div>
            </div>
            <div className="af-metric-cell">
              <div className="af-metric-val" style={{ fontSize: '0.88rem' }}>
                {scan.created_at ? new Date(scan.created_at).toLocaleString() : '-'}
              </div>
              <div className="af-metric-label">Created At</div>
            </div>
          </div>

          {scan.error && <ErrorBanner error={scan.error} />}

          <DataTable
            columns={columns}
            rows={rows}
            searchable
            searchPlaceholder="Filter domains... (use -term to exclude)"
            copyable
            copyAccessor={(r) => r.domain}
            exportable
            exportFilename="github-recon-domains.csv"
            initialSort={{ key: 'domain', dir: 'asc' }}
            emptyTitle="No domains found"
            emptyDescription="No domains were extracted from public GitHub results."
          />

          {scan.stdout && (
            <details className="mt-3">
              <summary className="small fw-semibold" style={{ color: 'var(--af-text-secondary)', cursor: 'pointer' }}>
                Raw Tool Output
              </summary>
              <pre
                className="p-3 mt-2 rounded small af-mono"
                style={{
                  maxHeight: '220px',
                  overflow: 'auto',
                  backgroundColor: 'var(--af-surface-sunken)',
                  border: '1px solid var(--af-border-hairline)',
                }}
              >
                {scan.stdout}
              </pre>
            </details>
          )}
        </>
      ) : (
        <EmptyState
          title="No scan data available"
          description="Run a GitHub Recon scan to discover domains mentioned in public repositories."
        />
      )}
    </AppModal>
  );
};

export const GitHubReconHistoryModal = ({
  show,
  handleClose,
  scans = [],
}) => {
  const rows = useMemo(() => {
    const list = Array.isArray(scans) ? scans : [];
    return list.map((scan, idx) => ({
      ...scan,
      id: scan.scan_id ?? idx,
      domainCount: parseGitHubDomains(scan.result).length,
    }));
  }, [scans]);

  const columns = useMemo(() => [
    { key: 'company_name', label: 'Company Name', sortable: true, accessor: (r) => formatEmpty(r.company_name) },
    {
      key: 'status',
      label: 'Status',
      sortable: true,
      width: '140px',
      render: (r) => <StatusPill status={r.status} />,
    },
    {
      key: 'domainCount',
      label: 'Domains',
      sortable: true,
      width: '110px',
      cellClassName: 'af-mono',
      render: (r) => formatCount(r.domainCount),
    },
    {
      key: 'execution_time',
      label: 'Execution Time',
      sortable: true,
      width: '140px',
      accessor: (r) => formatDuration(r.execution_time),
      cellClassName: 'af-mono text-secondary',
    },
    {
      key: 'created_at',
      label: 'Created At',
      sortable: true,
      sortValue: (r) => (r.created_at ? new Date(r.created_at).getTime() : 0),
      render: (r) => (r.created_at ? new Date(r.created_at).toLocaleString() : '-'),
      cellClassName: 'af-mono text-secondary',
    },
    { key: 'scan_id', label: 'Scan ID', sortable: true, accessor: (r) => formatEmpty(r.scan_id), cellClassName: 'af-mono small text-secondary' },
  ], []);

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="GitHub Recon Scan History"
      badge={<span className="af-tag af-num">{formatCount(rows.length)}</span>}
      size="xl"
      showDefaultClose
    >
      <DataTable
        columns={columns}
        rows={rows}
        searchable
        searchPlaceholder="Filter GitHub Recon history..."
        exportable
        exportFilename="github-recon-history.csv"
        initialSort={{ key: 'created_at', dir: 'desc' }}
        emptyTitle="No scan history available"
        emptyDescription="Run a GitHub Recon scan to see scan history here."
      />
    </AppModal>
  );
};
