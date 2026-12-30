import { useMemo } from 'react';
import { useSectionScanSummary } from '../scan/useScanState';

/**
 * How many tools of a lesson run, wait or failed, with the jobs that report through the workspace counted in.
 */
export default function useSectionSummary(section, wfKey, ws, { isTurnedOff = null, needsSetupKeys = null, chosenSetupKeys = null } = {}) {
  const extraBusyCount = useMemo(() => {
    let count = 0;
    for (const job of section?.jobs || []) {
      if (typeof job.busy !== 'function') continue;
      const targetSec = typeof job.sectionFor === 'function' ? job.sectionFor(ws) : section.id;
      if (targetSec === section.id && job.busy(ws)) count += 1;
    }
    return count;
  }, [section, ws]);

  return useSectionScanSummary(section ? `${wfKey}/${section.id}` : '', {
    extraBusyCount,
    isTurnedOff: isTurnedOff || ws?.isTurnedOff || null,
    needsSetupKeys: needsSetupKeys || ws?.needsSetupTools || null,
    chosenSetupKeys,
    leftOut: section?.offTools || null,
  });
}
