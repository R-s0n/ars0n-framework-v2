import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';
const initiateGoSpiderScan = async (
  activeTarget,
  monitorGoSpiderScanStatus,
  setIsGoSpiderScanning,
  setGoSpiderScans,
  setMostRecentGoSpiderScanStatus,
  setMostRecentGoSpiderScan,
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
    setIsGoSpiderScanning(true);
    const body = { scope_target_id: activeTarget.id, fqdn: domain };
    if (autoScanSessionId) body.auto_scan_session_id = autoScanSessionId;
    const response = await targetFetch(
      `/api/gospider/run`,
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

    if (monitorGoSpiderScanStatus) {
      monitorGoSpiderScanStatus(
        activeTarget,
        setGoSpiderScans,
        setMostRecentGoSpiderScan,
        setIsGoSpiderScanning,
        setMostRecentGoSpiderScanStatus
      );
    };

    return data;
  } catch (error) {
    notifyScanError('gospider', error, activeTarget?.id);
    console.error('Error initiating GoSpider scan:', error);
    setIsGoSpiderScanning(false);
    return false;
  }
};

export default initiateGoSpiderScan; 