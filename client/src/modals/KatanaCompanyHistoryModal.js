import React from 'react';
import { RunHistorySheet } from '../components/ui';
import { formatCount } from '../utils/formatters';

function getCloudAssetsCount(scan) {
  if (!scan?.result) return 0;
  try {
    const parsed = JSON.parse(scan.result);
    return parsed.summary?.total_cloud_assets || parsed.cloud_assets?.length || 0;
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

function getServiceBreakdown(scan) {
  if (!scan?.result) return { aws: 0, gcp: 0, azure: 0, other: 0 };
  try {
    const parsed = JSON.parse(scan.result);
    return {
      aws: parsed.summary?.aws_assets || 0,
      gcp: parsed.summary?.gcp_assets || 0,
      azure: parsed.summary?.azure_assets || 0,
      other: parsed.summary?.other_assets || 0,
    };
  } catch {
    return { aws: 0, gcp: 0, azure: 0, other: 0 };
  }
}

export const KatanaCompanyHistoryModal = ({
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
      title="Katana history"
      lead={`${targetPrefix}Cloud assets (enumeration) \u00b7 select a run to see it`}
      runs={scans}
      foundLabel="Cloud assets"
      foundValue={getCloudAssetsCount}
      targetsValue={(scan) => getScannedDomains(scan).length}
      tableId="katana-company-history"
      emptyTitle="No Katana runs yet"
      emptyDescription="Run a Katana scan to see run history here."
      expandable={{
        label: () => 'Show scanned domains and cloud provider counts',
        render: (scan) => {
          const domains = getScannedDomains(scan);
          const breakdown = getServiceBreakdown(scan);
          return (
            <div className="af-history-expand-grid">
              <div>
                <div className="af-drawer-sec-title">Cloud discovery</div>
                <div className="af-cell-tags">
                  <span className="af-badge">AWS {formatCount(breakdown.aws)}</span>
                  <span className="af-badge">GCP {formatCount(breakdown.gcp)}</span>
                  <span className="af-badge">Azure {formatCount(breakdown.azure)}</span>
                  <span className="af-badge">Other {formatCount(breakdown.other)}</span>
                </div>
              </div>
              <div>
                <div className="af-drawer-sec-title">
                  Domains scanned ({formatCount(domains.length)})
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
