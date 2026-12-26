import React from 'react';
import { RunHistorySheet } from '../components/ui';

/**
 * Wildcard Amass Enum run history (moved out of App.js inline modal; BUILD-SPEC 3.15.2 I1).
 * Fixes the legacy Date(scan.created_at) bug by reading the record's actual timestamp.
 */
export default function AmassHistoryModal({
  show,
  handleClose,
  scans = [],
  scopeTarget = '',
  getResultLength = null,
}) {
  const targetPrefix = scopeTarget ? `${scopeTarget} \u00b7 ` : '';
  return (
    <RunHistorySheet
      show={show}
      onHide={handleClose}
      title="Amass Enum history"
      lead={`${targetPrefix}Active enumeration \u00b7 select a run to see it`}
      runs={scans}
      foundLabel="Subdomains"
      foundValue={(scan) => {
        if (typeof getResultLength === 'function') {
          const n = Number(getResultLength(scan));
          return Number.isFinite(n) ? n : 0;
        }
        if (!scan?.result) return 0;
        return String(scan.result).split('\n').filter((l) => l.trim()).length;
      }}
      tableId="amass-enum-history"
      emptyTitle="No Amass Enum runs yet"
      emptyDescription="Run an Amass Enum scan to see run history here."
    />
  );
}
