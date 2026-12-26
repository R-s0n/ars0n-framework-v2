import React, { useMemo } from 'react';
import { AppModal, DataTable, RunHistorySheet, StatusPill, EmptyState, ErrorBanner } from '../components/ui';
import { formatCount, formatDuration, formatEmpty } from '../utils/formatters';

export const ShodanCompanyResultsModal = ({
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
    ? (scan.error.includes('rate limit') || scan.error.includes('429')
      ? 'Shodan API rate limit exceeded. Try again later or check your Shodan plan.'
      : scan.error.includes('API key')
        ? 'Shodan API key issue detected. Verify your API key in Settings.'
        : scan.error)
    : null;

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="Shodan Company Results"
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
            exportFilename="shodan-company-domains.csv"
            initialSort={{ key: 'domain', dir: 'asc' }}
            emptyTitle="No domains found"
            emptyDescription="No domains were discovered for this company."
          />
        </>
      ) : (
        <EmptyState
          title="No scan results available"
          description="Run a Shodan Company scan to populate results."
        />
      )}
    </AppModal>
  );
};

export const ShodanCompanyHistoryModal = ({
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
      title="Shodan CLI / API history"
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
      tableId="shodan-company-history"
      emptyTitle="No Shodan CLI / API runs yet"
      emptyDescription="Run a Shodan CLI / API scan to see run history here."
    />
  );
};
