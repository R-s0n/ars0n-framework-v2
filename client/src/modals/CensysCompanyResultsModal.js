import React, { useMemo } from 'react';
import { AppModal, DataTable, StatusPill, EmptyState, ErrorBanner } from '../components/ui';
import { formatCount, formatDuration, formatEmpty } from '../utils/formatters';

export const CensysCompanyResultsModal = ({
  show,
  handleClose,
  scan,
}) => {
  const rows = useMemo(() => {
    if (!scan?.result) return [];
    try {
      const parsed = JSON.parse(scan.result);
      const domains = Array.isArray(parsed?.domains) ? parsed.domains : [];
      return domains.map((domain, idx) => ({ id: idx + 1, domain }));
    } catch {
      return [];
    }
  }, [scan]);

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'domain', label: 'Domain', sortable: true, cellClassName: 'af-mono' },
  ], []);

  const friendlyError = scan?.error
    ? (scan.error.includes('401') || scan.error.includes('Unauthorized')
      ? 'Censys API authentication failed. Check your Censys API credentials in API Keys settings.'
      : scan.error)
    : null;

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="Censys Company Results"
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

          {friendlyError && <ErrorBanner error={friendlyError} />}

          <DataTable
            columns={columns}
            rows={rows}
            searchable
            searchPlaceholder="Filter domains... (use -term to exclude)"
            copyable
            copyAccessor={(r) => r.domain}
            exportable
            exportFilename="censys-company-domains.csv"
            initialSort={{ key: 'domain', dir: 'asc' }}
            emptyTitle="No domains found"
            emptyDescription="No domains were discovered for this company."
          />
        </>
      ) : (
        <EmptyState
          title="No scan results available"
          description="Run a Censys Company scan to populate results."
        />
      )}
    </AppModal>
  );
};

export const CensysCompanyHistoryModal = ({
  show,
  handleClose,
  scans = [],
}) => {
  const rows = useMemo(() => {
    const list = Array.isArray(scans) ? scans : [];
    return list.map((scan, idx) => {
      let count = 0;
      if (scan?.result) {
        try {
          count = JSON.parse(scan.result)?.domains?.length || 0;
        } catch {
          count = 0;
        }
      }
      return { ...scan, id: scan.scan_id ?? idx, domainCount: count };
    });
  }, [scans]);

  const columns = useMemo(() => [
    { key: 'company_name', label: 'Company Name', sortable: true, accessor: (r) => formatEmpty(r.company_name) },
    {
      key: 'status',
      label: 'Status',
      sortable: true,
      width: '150px',
      render: (r) => (
        <StatusPill
          status={r.status}
          label={r.status === 'error' && (r.error?.includes('401') || r.error?.includes('Unauthorized')) ? 'Auth Error' : undefined}
        />
      ),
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
      title="Censys Company Scan History"
      badge={<span className="af-tag af-num">{formatCount(rows.length)}</span>}
      size="xl"
      showDefaultClose
    >
      <DataTable
        columns={columns}
        rows={rows}
        searchable
        searchPlaceholder="Filter Censys scan history..."
        exportable
        exportFilename="censys-company-history.csv"
        initialSort={{ key: 'created_at', dir: 'desc' }}
        emptyTitle="No scan history available"
        emptyDescription="Run a Censys Company scan to see scan history here."
      />
    </AppModal>
  );
};
