import React, { useMemo } from 'react';
import { AppModal, DataTable, RunHistorySheet, StatusPill, EmptyState, ErrorBanner } from '../components/ui';
import { formatCount, formatDuration, formatEmpty } from '../utils/formatters';

export const CTLCompanyResultsModal = ({
  showCTLCompanyResultsModal,
  handleCloseCTLCompanyResultsModal,
  ctlCompanyResults,
}) => {
  const rows = useMemo(() => {
    if (!ctlCompanyResults?.result) return [];
    return ctlCompanyResults.result
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .map((domain, idx) => ({ id: idx + 1, domain }));
  }, [ctlCompanyResults]);

  const columns = useMemo(() => [
    { key: 'id', label: '#', sortable: true, width: '68px', cellClassName: 'af-mono text-secondary' },
    { key: 'domain', label: 'Domain', sortable: true, cellClassName: 'af-mono' },
  ], []);

  return (
    <AppModal
      show={showCTLCompanyResultsModal}
      onHide={handleCloseCTLCompanyResultsModal}
      title="CTL Company Results"
      subtitle={ctlCompanyResults?.company_name ? `Company: ${ctlCompanyResults.company_name}` : null}
      badge={<span className="af-tag af-num">{formatCount(rows.length)} domains</span>}
      size="xl"
      showDefaultClose
    >
      {ctlCompanyResults ? (
        <>
          <div className="af-metric-grid mb-3">
            <div className="af-metric-cell">
              <div className="af-metric-val" style={{ fontSize: '1rem' }}>
                <StatusPill status={ctlCompanyResults.status} />
              </div>
              <div className="af-metric-label">Status</div>
            </div>
            <div className="af-metric-cell">
              <div className={`af-metric-val ${rows.length > 0 ? '' : 'is-zero'}`}>
                {formatCount(rows.length)}
              </div>
              <div className="af-metric-label">Domains Found</div>
            </div>
            <div className="af-metric-cell">
              <div className="af-metric-val" style={{ fontSize: '1.05rem' }}>
                {formatDuration(ctlCompanyResults.execution_time)}
              </div>
              <div className="af-metric-label">Execution Time</div>
            </div>
            <div className="af-metric-cell">
              <div className="af-metric-val" style={{ fontSize: '0.88rem' }}>
                {ctlCompanyResults.created_at ? new Date(ctlCompanyResults.created_at).toLocaleString() : '-'}
              </div>
              <div className="af-metric-label">Created At</div>
            </div>
          </div>

          {ctlCompanyResults.status === 'error' && ctlCompanyResults.error && (
            <ErrorBanner error={ctlCompanyResults.error} />
          )}

          <DataTable
            columns={columns}
            rows={rows}
            searchable
            searchPlaceholder="Filter domains... (use -term to exclude)"
            copyable
            copyAccessor={(r) => r.domain}
            exportable
            exportFilename="ctl-company-domains.csv"
            initialSort={{ key: 'domain', dir: 'asc' }}
            emptyTitle="No domains found"
            emptyDescription="The scan completed without discovering additional root domains."
          />
        </>
      ) : (
        <EmptyState
          title="No scan results available"
          description="Run a CTL Company scan to discover domains from Certificate Transparency logs."
        />
      )}
    </AppModal>
  );
};

export const CTLCompanyHistoryModal = ({
  showCTLCompanyHistoryModal,
  handleCloseCTLCompanyHistoryModal,
  ctlCompanyScans = [],
  scopeTarget = '',
}) => {
  const targetPrefix = scopeTarget ? `${scopeTarget} \u00b7 ` : '';
  return (
    <RunHistorySheet
      show={showCTLCompanyHistoryModal}
      onHide={handleCloseCTLCompanyHistoryModal}
      title="CTL history"
      lead={`${targetPrefix}Root domains (open sources) \u00b7 select a run to see it`}
      runs={ctlCompanyScans}
      foundLabel="Domains"
      foundValue={(scan) => (scan?.result ? String(scan.result).split('\n').filter((l) => l.trim()).length : 0)}
      tableId="ctl-company-history"
      emptyTitle="No CTL runs yet"
      emptyDescription="Run a CTL scan to see run history here."
    />
  );
};
