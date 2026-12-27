import React, { useMemo, useState } from 'react';
import {
  AppModal,
  DataTable,
  EmptyState,
  ErrorBanner,
  RunHistorySheet,
  OlderRunNote,
  StatusPill,
  standardRowActions,
} from '../components/ui';
import { formatCount, formatDuration, formatTimestamp } from '../utils/formatters';

export const CTLCompanyResultsModal = ({
  showCTLCompanyResultsModal,
  handleCloseCTLCompanyResultsModal,
  ctlCompanyResults,
}) => {
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(() => {
    if (!ctlCompanyResults?.result) return [];
    return ctlCompanyResults.result
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .map((domain, idx) => ({ id: `${domain}-${idx}`, domain }));
  }, [ctlCompanyResults]);

  const columns = useMemo(
    () => [{ key: 'domain', label: 'Domain', type: 'host' }],
    []
  );

  const leadParts = [];
  if (ctlCompanyResults?.company_name) leadParts.push(ctlCompanyResults.company_name);
  leadParts.push('Root domains (open sources)');
  if (ctlCompanyResults?.created_at) {
    leadParts.push(`started ${formatTimestamp(ctlCompanyResults.created_at)}`);
  }

  return (
    <AppModal
      show={showCTLCompanyResultsModal}
      onHide={handleCloseCTLCompanyResultsModal}
      title="CTL results"
      lead={leadParts.join(' \u00b7 ')}
      badge={ctlCompanyResults ? <StatusPill status={ctlCompanyResults.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={ctlCompanyResults ? footerMeta : null}
    >
      <OlderRunNote run={ctlCompanyResults} />
      {ctlCompanyResults ? (
        <>
          <div className="af-metric-grid mb-3">
            <div className="af-metric-cell">
              <div className="af-metric-val">
                <StatusPill status={ctlCompanyResults.status} />
              </div>
              <div className="af-metric-label">Status</div>
            </div>
            <div className="af-metric-cell">
              <div className={`af-metric-val ${rows.length > 0 ? '' : 'is-zero'}`}>
                {formatCount(rows.length)}
              </div>
              <div className="af-metric-label">Domains</div>
            </div>
            <div className="af-metric-cell">
              <div className="af-metric-val">
                {formatDuration(ctlCompanyResults.execution_time)}
              </div>
              <div className="af-metric-label">Duration</div>
            </div>
            <div className="af-metric-cell">
              <div className="af-metric-val">
                {formatTimestamp(ctlCompanyResults.created_at)}
              </div>
              <div className="af-metric-label">Started</div>
            </div>
          </div>

          {ctlCompanyResults.status === 'error' && ctlCompanyResults.error && (
            <ErrorBanner error={ctlCompanyResults.error} />
          )}

          <DataTable
            tableId="ctl-company-domains"
            noun={{ one: 'domain', many: 'domains' }}
            columns={columns}
            rows={rows}
            rowKey={(r) => r.id}
            filter={{ preset: 'simple', placeholder: 'Filter domains... (-term to exclude)' }}
            rowActions={standardRowActions({ copy: (r) => r.domain })}
            copyAccessor={(r) => r.domain}
            exportFilename="ctl-company-domains"
            initialSort={{ key: 'domain', dir: 'asc' }}
            onFooterMetaChange={setFooterMeta}
            empty={{
              title: 'No domains yet',
              description: 'Run CTL to query crt.sh Certificate Transparency logs for root domains.',
            }}
          />
        </>
      ) : (
        <EmptyState
          title="No domains yet"
          description="Run CTL to discover domains from crt.sh Certificate Transparency logs."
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
      foundValue={(scan) =>
        scan?.result ? String(scan.result).split('\n').filter((l) => l.trim()).length : 0
      }
      tableId="ctl-company-history"
      emptyTitle="No CTL runs yet"
      emptyDescription="Run a CTL scan to see run history here."
    />
  );
};
