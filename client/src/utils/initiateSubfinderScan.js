import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';
const initiateSubfinderScan = async (
  activeTarget,
  monitorSubfinderScanStatus,
  setIsSubfinderScanning,
  setSubfinderScans,
  setMostRecentSubfinderScanStatus,
  setMostRecentSubfinderScan,
  autoScanSessionId
) => {
  if (!activeTarget || !activeTarget.scope_target) {
    console.error('No active target or invalid target format');
    return;
  }

  const domain = activeTarget.scope_target.replace('*.', '');
  if (!domain) {
    console.error('Invalid domain');
    return;
  }

  try {
    const body = { scope_target_id: activeTarget.id, fqdn: domain };
    if (autoScanSessionId) body.auto_scan_session_id = autoScanSessionId;
    const response = await targetFetch(
      `/api/subfinder/run`,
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
    setIsSubfinderScanning(true);

    if (monitorSubfinderScanStatus) {
      monitorSubfinderScanStatus(
        activeTarget,
        setSubfinderScans,
        setMostRecentSubfinderScan,
        setIsSubfinderScanning,
        setMostRecentSubfinderScanStatus
      );
    }

    return data;
  } catch (error) {
    notifyScanError('subfinder', error, activeTarget?.id);
    console.error('Error initiating Subfinder scan:', error);
    setIsSubfinderScanning(false);
    return false;
  }
};

export default initiateSubfinderScan; 