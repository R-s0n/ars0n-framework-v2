import React from 'react';
import { RunHistorySheet } from '../components/ui';
import { formatCount } from '../utils/formatters';

// A stored result is {"dns_records": [...]}; older runs stored the bare list.
function getDNSRecords(scan) {
  if (!scan?.result) return [];
  try {
    const parsed = JSON.parse(scan.result);
    const records = Array.isArray(parsed) ? parsed : parsed?.dns_records;
    return Array.isArray(records) ? records : [];
  } catch {
    return [];
  }
}

const getDNSRecordCount = (scan) => getDNSRecords(scan).length;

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
  const counts = {};
  for (const rec of getDNSRecords(scan)) {
    const type = rec?.type || rec?.record_type || 'Unknown';
    counts[type] = (counts[type] || 0) + 1;
  }
  return Object.entries(counts).sort(([a], [b]) => a.localeCompare(b));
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
