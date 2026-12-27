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

export const SecurityTrailsCompanyResultsModal = ({ show, handleClose, scan }) => {
  const [footerMeta, setFooterMeta] = useState('');

  const rows = useMemo(() => {
    if (!scan?.result) return [];
    try {
      const parsed = JSON.parse(scan.result);
      const domains = Array.isArray(parsed?.domains) ? parsed.domains : [];
      return domains.map((domain, idx) => ({
        id: `${typeof domain === 'string' ? domain : domain?.hostname || ''}-${idx}`,
        hostname: typeof domain === 'string' ? domain : domain.hostname || '',
        hostProvider: Array.isArray(domain?.host_provider) ? domain.host_provider.join(', ') : '',
        createdDate: domain?.whois?.created_date || null,
        expiresDate: domain?.whois?.expires_date || null,
        registrar: domain?.whois?.registrar || '',
      }));
    } catch {
      return [];
    }
  }, [scan]);

  const columns = useMemo(
    () => [
      { key: 'hostname', label: 'Domain', type: 'host' },
      { key: 'hostProvider', label: 'Host provider', type: 'text' },
      { key: 'createdDate', label: 'Created', type: 'timestamp' },
      { key: 'expiresDate', label: 'Expires', type: 'timestamp' },
      { key: 'registrar', label: 'Registrar', type: 'text' },
    ],
    []
  );

  const friendlyError = scan?.error
    ? scan.error.includes('rate limit exceeded')
      ? 'SecurityTrails API rate limit exceeded. Try again later or check your API plan.'
      : scan.error
    : null;

  const leadParts = [];
  if (scan?.company_name) leadParts.push(scan.company_name);
  if (scan?.created_at) leadParts.push(`started ${formatTimestamp(scan.created_at)}`);

  return (
    <AppModal
      show={show}
      onHide={handleClose}
      title="SecurityTrails results"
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
            tableId="securitytrails-company-domains"
            noun={{ one: 'domain', many: 'domains' }}
            columns={columns}
            rows={rows}
            rowKey={(r) => r.id}
            filter={{
              preset: 'simple',
              placeholder: 'Filter domains, providers, or registrars... (-term to exclude)',
            }}
            rowActions={standardRowActions({ copy: (r) => r.hostname })}
            copyAccessor={(r) => r.hostname}
            exportFilename="securitytrails-company-domains"
            initialSort={{ key: 'hostname', dir: 'asc' }}
            onFooterMetaChange={setFooterMeta}
            empty={{
              title: 'No domains yet',
              description: 'Run a SecurityTrails scan to discover company domains.',
            }}
          />
        </>
      ) : (
        <EmptyState
          title="No domains yet"
          description="Run a SecurityTrails scan to populate results."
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
