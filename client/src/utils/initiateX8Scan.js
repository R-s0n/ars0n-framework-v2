import { targetFetch } from './scanPolling';
import { notifyScanError } from './apiClient';
import { monitorActiveScan } from './monitorX8ScanStatus.js';

export const initiateX8Scan = async (
  activeTarget,
  setIsX8Scanning,
  setX8Scans,
  setMostRecentX8Scan,
  setMostRecentX8ScanStatus
) => {
  if (!activeTarget) {
    console.error('No active target provided for x8 scan');
    return;
  }

  setIsX8Scanning(true);

  try {
    const response = await targetFetch(
      `/api/x8/run`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope_target_id: activeTarget.id }),
      }
    );

    if (!response.ok) {
      throw new Error('Failed to initiate x8 scan');
    }

    const result = await response.json();
    const scanId = result.scan_id;

    console.log('[X8] x8 scan initiated with ID:', scanId);

    monitorActiveScan(
      scanId,
      setIsX8Scanning,
      setX8Scans,
      setMostRecentX8Scan,
      setMostRecentX8ScanStatus,
      activeTarget
    );

  } catch (error) {
    notifyScanError('X8 scan', error);
    console.error('[X8] Error initiating x8 scan:', error);
    setIsX8Scanning(false);
    return false;
  }
};

export default initiateX8Scan;
