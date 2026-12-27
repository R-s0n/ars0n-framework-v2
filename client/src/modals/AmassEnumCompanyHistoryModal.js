import React from 'react';
import { RunHistorySheet } from '../components/ui';
import { formatCount } from '../utils/formatters';

function getCloudDomainCount(scan) {
  if (!scan?.result) return 0;
  try {
    const parsed = JSON.parse(scan.result);
    return parsed.summary?.total_cloud_domains || parsed.cloud_domains?.length || 0;
  } catch {
    return 0;
  }
}

function getScannedDomains(scan) {
  if (!scan?.domains) return [];
  try {
    return Array.isArray(scan.domains) ? scan.domains : JSON.parse(scan.domains);
  } catch {
    return [];
  }
}

function getProviderBreakdown(scan) {
  if (!scan?.result) return { aws: 0, gcp: 0, azure: 0, other: 0 };
  try {
    const parsed = JSON.parse(scan.result);
    return {
      aws: parsed.summary?.aws_domains || 0,
      gcp: parsed.summary?.gcp_domains || 0,
      azure: parsed.summary?.azure_domains || 0,
      other: parsed.summary?.other_domains || 0,
    };
  } catch {
    return { aws: 0, gcp: 0, azure: 0, other: 0 };
  }
}

export const AmassEnumCompanyHistoryModal = ({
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
      title="Amass Enum history"
      lead={`${targetPrefix}Cloud assets (DNS) \u00b7 select a run to see it`}
      runs={scans}
      foundLabel="Cloud domains"
      foundValue={getCloudDomainCount}
      targetsValue={(scan) => getScannedDomains(scan).length}
      tableId="amass-enum-company-history"
      emptyTitle="No Amass Enum runs yet"
      emptyDescription="Run an Amass Enum scan to see run history here."
      expandable={{
        label: () => 'Show scanned domains and cloud provider counts',
        render: (scan) => {
          const domains = getScannedDomains(scan);
          const breakdown = getProviderBreakdown(scan);
          return (
            <div className="af-history-expand-grid">
              <div>
                <div className="af-drawer-sec-title">Provider breakdown</div>
                <div className="af-cell-tags">
                  <span className="af-badge">AWS {formatCount(breakdown.aws)}</span>
                  <span className="af-badge">GCP {formatCount(breakdown.gcp)}</span>
                  <span className="af-badge">Azure {formatCount(breakdown.azure)}</span>
                  <span className="af-badge">Other {formatCount(breakdown.other)}</span>
                </div>
              </div>
              <div>
                <div className="af-drawer-sec-title">
                  Root domains scanned ({formatCount(domains.length)})
                </div>
                {domains.length > 0 ? (
                  <ul className="af-drawer-url-list">
                    {domains.map((domain, idx) => (
                      <li key={`${domain}-${idx}`} className="af-mono">
                        {domain}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <span className="af-cell-muted">No domain list recorded</span>
                )}
              </div>
            </div>
          );
        },
      }}
    />
  );
};
