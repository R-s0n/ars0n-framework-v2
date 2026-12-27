import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';
import { monitorActiveScan } from './monitorGoSpiderURLScanStatus.js';

export const initiateGoSpiderURLScan = async (
  activeTarget, 
  setIsGoSpiderURLScanning, 
  setGoSpiderURLScans, 
  setMostRecentGoSpiderURLScan, 
  setMostRecentGoSpiderURLScanStatus
) => {
  if (!activeTarget) {
    console.error('No active target provided for GoSpider URL scan');
    return;
  }

  setIsGoSpiderURLScanning(true);

  try {
    const response = await targetFetch(
      `/api/gospider-url/run`, 
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope_target_id: activeTarget.id, url: activeTarget.scope_target }),
      }
    );

    await throwIfRefused(response);

    const result = await response.json();
    const scanId = result.scan_id;

    console.log('[GOSPIDER-URL] GoSpider URL scan initiated with ID:', scanId);

    monitorActiveScan(
      scanId,
      setIsGoSpiderURLScanning,
      setGoSpiderURLScans,
      setMostRecentGoSpiderURLScan,
      setMostRecentGoSpiderURLScanStatus,
      activeTarget
    );

  } catch (error) {
    notifyScanError('gospider-url', error, activeTarget?.id);
    console.error('[GOSPIDER-URL] Error initiating GoSpider URL scan:', error);
    setIsGoSpiderURLScanning(false);
    return false;
  }
};

export default initiateGoSpiderURLScan;
