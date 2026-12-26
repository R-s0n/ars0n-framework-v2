import { targetFetch } from './scanPolling';
import { notifyScanError } from './apiClient';
import { monitorActiveScan } from './monitorFFUFURLScanStatus.js';

export const initiateFFUFURLScan = async (
  activeTarget, 
  setIsFFUFURLScanning, 
  setFFUFURLScans, 
  setMostRecentFFUFURLScan, 
  setMostRecentFFUFURLScanStatus
) => {
  if (!activeTarget) {
    console.error('No active target provided for ffuf URL scan');
    return;
  }

  setIsFFUFURLScanning(true);

  try {
    const response = await targetFetch(
      `/api/ffuf-url/run`, 
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          scope_target_id: activeTarget.id,
          url: activeTarget.scope_target 
        }),
      }
    );

    if (!response.ok) {
      throw new Error('Failed to initiate ffuf URL scan');
    }

    const result = await response.json();
    const scanId = result.scan_id;

    console.log('[ffuf-url] ffuf URL scan initiated with ID:', scanId);

    monitorActiveScan(
      scanId,
      setIsFFUFURLScanning,
      setFFUFURLScans,
      setMostRecentFFUFURLScan,
      setMostRecentFFUFURLScanStatus,
      activeTarget
    );

  } catch (error) {
    notifyScanError('ffuf URL scan', error);
    console.error('[ffuf-url] Error initiating ffuf URL scan:', error);
    setIsFFUFURLScanning(false);
    return false;
  }
};

export default initiateFFUFURLScan;

