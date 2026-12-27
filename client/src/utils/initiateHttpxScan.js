import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';
const initiateHttpxScan = async (
  activeTarget,
  monitorHttpxScanStatus,
  setIsHttpxScanning,
  setHttpxScans,
  setMostRecentHttpxScanStatus,
  setMostRecentHttpxScan,
  autoScanSessionId,
  httpxConfig
) => {
  if (!activeTarget) return;

  let fqdn = activeTarget.scope_target;
  if (activeTarget.type === 'Wildcard' && fqdn.startsWith('*.')) {
    fqdn = fqdn.substring(2);
  }
  
  try {
    const body = { scope_target_id: activeTarget.id, fqdn };
    if (autoScanSessionId) body.auto_scan_session_id = autoScanSessionId;
    if (httpxConfig) body.config = httpxConfig;
    const response = await targetFetch(
      `/api/httpx/run`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
      }
    );

    await throwIfRefused(response);

    const data = await response.json();
    console.log(data);
    setIsHttpxScanning(true);

    if (monitorHttpxScanStatus) {
      monitorHttpxScanStatus(
        activeTarget,
        setHttpxScans,
        setMostRecentHttpxScan,
        setIsHttpxScanning,
        setMostRecentHttpxScanStatus
      );
    }

    return data;
  } catch (error) {
    notifyScanError('httpx', error, activeTarget?.id);
    console.error('Error initiating httpx scan:', error);
    setIsHttpxScanning(false);
    return false;
  }
}

export default initiateHttpxScan; 