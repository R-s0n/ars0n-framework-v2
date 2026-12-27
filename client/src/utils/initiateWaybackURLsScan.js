import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';
import { monitorActiveScan } from './monitorWaybackURLsScanStatus.js';

export const initiateWaybackURLsScan = async (
  activeTarget, 
  setIsWaybackURLsScanning, 
  setWaybackURLsScans, 
  setMostRecentWaybackURLsScan, 
  setMostRecentWaybackURLsScanStatus
) => {
  if (!activeTarget) {
    console.error('No active target provided for WaybackURLs scan');
    return;
  }

  setIsWaybackURLsScanning(true);

  try {
    const response = await targetFetch(
      `/api/waybackurls/run`, 
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope_target_id: activeTarget.id, url: activeTarget.scope_target }),
      }
    );

    await throwIfRefused(response);

    const result = await response.json();
    const scanId = result.scan_id;

    console.log('[WAYBACKURLS] WaybackURLs scan initiated with ID:', scanId);

    monitorActiveScan(
      scanId,
      setIsWaybackURLsScanning,
      setWaybackURLsScans,
      setMostRecentWaybackURLsScan,
      setMostRecentWaybackURLsScanStatus,
      activeTarget
    );

  } catch (error) {
    notifyScanError('waybackurls', error, activeTarget?.id);
    console.error('[WAYBACKURLS] Error initiating WaybackURLs scan:', error);
    setIsWaybackURLsScanning(false);
    return false;
  }
};

export default initiateWaybackURLsScan;

