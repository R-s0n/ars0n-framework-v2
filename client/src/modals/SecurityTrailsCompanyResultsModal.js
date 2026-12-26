import React, { useMemo } from 'react';
import { AppModal, DataTable, RunHistorySheet, StatusPill, EmptyState, ErrorBanner } from '../components/ui';
import { formatCount, formatDuration, formatEmpty } from '../utils/formatters';

export const SecurityTrailsCompanyResultsModal = ({
  show,
  handleClose,
  scan,
}) => {
  const rows = useMemo(() => {
    if (!scan?.result) return [];
    try {
      const parsed = JSON.parse(scan.result);
      const domains = Array.isArray(parsed?.domains) ? parsed.domains : [];
      return domains.map((domain, idx) => ({
        id: idx + 1,
        hostname: typeof domain === 'string' ? domain : domain.hostname || '-',
        hostProvider: Array.isArray(domain?.host_provider) ? domain.host_provider.join(', ') : '-',
        createdDate: domain?.whois?.created_date || null,
        expiresDate: domain?.whois?.expires_date || null,
        registrar: domain?.whois?.registrar || '-',
      }));
    } catch {
      return [];
    }
  }, [scan]);

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '64px', cellClassName: 'af-mono text-secondary' },
    { key: 'hostname', label: 'Domain', sortable: true, cellClassName: 'af-mono' },
    { key: 'hostProvider', label: 'Host Provider', sortable: true, accessor: (r) => formatEmpty(r.hostProvider) },
    {
      key: 'createdDate',
      label: 'Created',
      sortable: true,
      sortValue: (r) => (r.createdDate ? new Date(r.createdDate).getTime() : 0),
      render: (r) => (r.createdDate ? new Date(r.createdDate).toLocaleDateString() : '-'),
      cellClassName: 'af-mono text-secondary',
    },
    {
      key: 'expiresDate',
      label: 'Expires',
      sortable: true,
      sortValue: (r) => (r.expiresDate ? new Date(r.expiresDate).getTime() : 0),
      render: (r) => (r.expiresDate ? new Date(r.expiresDate).toLocaleDateString() : '-'),
      cellClassName: 'af-mono text-secondary',
    },
    { key: 'registrar', label: 'Registrar', sortable: true, accessor: (r) => formatEmpty(r.registrar) },
  ], []);

  const friendlyError = scan?.error
    ? (scan.error.includes('rate limit exceeded')
      ? 'SecurityTrails API rate limit exceeded. Try again later or check your API plan.'
      : scan.error)
    : null;

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="SecurityTrails Company Results"
      subtitle={scan?.company_name ? `Company: ${scan.company_name}` : null}
      badge={<span className="af-tag af-num">{formatCount(rows.length)} domains</span>}
      wide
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
            searchPlaceholder="Filter domains, providers, or registrars... (use -term to exclude)"
            copyable
            copyAccessor={(r) => r.hostname}
            exportable
            exportFilename="securitytrails-company-domains.csv"
            initialSort={{ key: 'hostname', dir: 'asc' }}
            emptyTitle="No domains found"
            emptyDescription="No domains were discovered for this company."
          />
        </>
      ) : (
        <EmptyState
          title="No scan results available"
          description="Run a SecurityTrails Company scan to populate results."
        />
      )}
    </AppModal>
  );
};

export const SecurityTrailsCompanyHistoryModal = ({
  show,
  handleClose,
  scans = [],
  scopeTarget = '',
}) => {
  const targetPrefix = scopeTarget ? `${scopeTarget} \u00b7 ` : '';
  return (
    <RunHistorySheet
      show={show}
      onHide={handleClose}
      title="SecurityTrails history"
      lead={`${targetPrefix}Root domains (API sources) \u00b7 select a run to see it`}
      runs={scans}
      foundLabel="Domains"
      foundValue={(scan) => {
        if (!scan?.result) return 0;
        try {
          return JSON.parse(scan.result)?.domains?.length || 0;
        } catch {
          return 0;
        }
      }}
      tableId="securitytrails-company-history"
      emptyTitle="No SecurityTrails runs yet"
      emptyDescription="Run a SecurityTrails scan to see run history here."
    />
  );
};
