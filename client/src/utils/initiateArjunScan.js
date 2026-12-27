import { targetFetch } from './scanPolling';
import { notifyScanError } from './apiClient';
import { monitorActiveScan } from './monitorArjunScanStatus.js';

export const initiateArjunScan = async (
  activeTarget,
  setIsArjunScanning,
  setArjunScans,
  setMostRecentArjunScan,
  setMostRecentArjunScanStatus
) => {
  if (!activeTarget) {
    console.error('No active target provided for Arjun scan');
    return;
  }

  setIsArjunScanning(true);

  try {
    const response = await targetFetch(
      `/api/arjun/run`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope_target_id: activeTarget.id }),
      }
    );

    if (!response.ok) {
      throw new Error('Failed to initiate Arjun scan');
    }

    const result = await response.json();
    const scanId = result.scan_id;

    console.log('[ARJUN] Arjun scan initiated with ID:', scanId);

    monitorActiveScan(
      scanId,
      setIsArjunScanning,
      setArjunScans,
      setMostRecentArjunScan,
      setMostRecentArjunScanStatus,
      activeTarget
    );

  } catch (error) {
    notifyScanError('Arjun scan', error);
    console.error('[ARJUN] Error initiating Arjun scan:', error);
    setIsArjunScanning(false);
    return false;
  }
};

export default initiateArjunScan;
