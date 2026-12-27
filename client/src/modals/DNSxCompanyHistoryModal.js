import React from 'react';
import { RunHistorySheet } from '../components/ui';
import { formatCount } from '../utils/formatters';

function getDNSRecordCount(scan) {
  if (!scan?.result || scan.result === 'null' || scan.result === '') return 0;
  try {
    const parsed = JSON.parse(scan.result);
    return Array.isArray(parsed) ? parsed.length : 0;
  } catch {
    return 0;
  }
}

function getScannedDomains(scan) {
  if (!scan?.domains) return [];
  if (Array.isArray(scan.domains)) return scan.domains;
  try {
    const parsed = JSON.parse(scan.domains);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function getRecordTypeBreakdown(scan) {
  if (!scan?.result || scan.result === 'null' || scan.result === '') return [];
  try {
    const parsed = JSON.parse(scan.result);
    if (!Array.isArray(parsed)) return [];
    const counts = {};
    for (const rec of parsed) {
      const type = rec?.record_type || 'Unknown';
      counts[type] = (counts[type] || 0) + 1;
    }
    return Object.entries(counts).sort(([a], [b]) => a.localeCompare(b));
  } catch {
    return [];
  }
}

export const DNSxCompanyHistoryModal = ({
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
      title="dnsx history"
      lead={`${targetPrefix}Cloud assets (DNS) \u00b7 select a run to see it`}
      runs={scans}
      foundLabel="DNS records"
      foundValue={getDNSRecordCount}
      targetsValue={(scan) => getScannedDomains(scan).length}
      tableId="dnsx-company-history"
      emptyTitle="No dnsx runs yet"
      emptyDescription="Run a dnsx scan to see run history here."
      expandable={{
        label: () => 'Show record types and scanned domains',
        render: (scan) => {
          const domains = getScannedDomains(scan);
          const breakdown = getRecordTypeBreakdown(scan);
          return (
            <div className="af-history-expand-grid">
              <div>
                <div className="af-drawer-sec-title">Record types</div>
                {breakdown.length > 0 ? (
                  <div className="af-cell-tags">
                    {breakdown.map(([type, count]) => (
                      <span key={type} className="af-badge">
                        {type} {formatCount(count)}
                      </span>
                    ))}
                  </div>
                ) : (
                  <span className="af-cell-muted">No records</span>
                )}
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
