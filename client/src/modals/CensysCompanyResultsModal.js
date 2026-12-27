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

export const CensysCompanyResultsModal = ({ show, handleClose, scan }) => {
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(() => {
    if (!scan?.result) return [];
    try {
      const parsed = JSON.parse(scan.result);
      const domains = Array.isArray(parsed?.domains) ? parsed.domains : [];
      return domains.map((domain, idx) => ({ id: `${domain}-${idx}`, domain }));
    } catch {
      return [];
    }
  }, [scan]);

  const columns = useMemo(
    () => [{ key: 'domain', label: 'Domain', type: 'host' }],
    []
  );

  const friendlyError = scan?.error
    ? scan.error.includes('401') || scan.error.includes('Unauthorized')
      ? 'Censys API authentication failed. Check your Censys credentials in Settings.'
      : scan.error
    : null;

  const leadParts = [];
  if (scan?.company_name) leadParts.push(scan.company_name);
  if (scan?.created_at) leadParts.push(`started ${formatTimestamp(scan.created_at)}`);

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="Censys results"
      lead={leadParts.join(' \u00b7 ') || null}
      badge={scan ? <StatusPill status={scan.status} /> : null}
      size="lg"
      surface="sheet"
      showDefaultClose
      footerMeta={scan ? footerMeta : null}
    >
      <OlderRunNote run={scan} />
      {scan ? (
        <>
          <div className="af-metric-grid mb-3">
            <div className="af-metric-cell">
              <div className="af-metric-val">
                <StatusPill status={scan.status} />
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
              <div className="af-metric-val">{formatDuration(scan.execution_time)}</div>
              <div className="af-metric-label">Duration</div>
            </div>
            <div className="af-metric-cell">
              <div className="af-metric-val">{formatTimestamp(scan.created_at)}</div>
              <div className="af-metric-label">Started</div>
            </div>
          </div>

          {friendlyError && <ErrorBanner error={friendlyError} />}

          <DataTable
            tableId="censys-company-domains"
            noun={{ one: 'domain', many: 'domains' }}
            columns={columns}
            rows={rows}
            rowKey={(r) => r.id}
            filter={{ preset: 'simple', placeholder: 'Filter domains... (-term to exclude)' }}
            rowActions={standardRowActions({ copy: (r) => r.domain })}
            copyAccessor={(r) => r.domain}
            exportFilename="censys-company-domains"
            initialSort={{ key: 'domain', dir: 'asc' }}
            onFooterMetaChange={setFooterMeta}
            empty={{
              title: 'No domains yet',
              description: 'Run a Censys scan to discover domains for this company.',
            }}
          />
        </>
      ) : (
        <EmptyState
          title="No domains yet"
          description="Run a Censys scan to populate results."
        />
      )}
    </AppModal>
  );
};

export const CensysCompanyHistoryModal = ({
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
      title="Censys history"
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
      tableId="censys-company-history"
      emptyTitle="No Censys runs yet"
      emptyDescription="Run a Censys scan to see run history here."
    />
  );
};
