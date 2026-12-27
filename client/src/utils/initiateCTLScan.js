import { targetFetch } from './scanPolling';
import { notifyScanError } from './apiClient';
const initiateCTLScan = async (
  activeTarget,
  monitorCTLScanStatus,
  setIsCTLScanning,
  setCTLScans,
  setMostRecentCTLScanStatus,
  setMostRecentCTLScan,
  autoScanSessionId
) => {
  if (!activeTarget) return;

  const domain = activeTarget.scope_target.replace('*.', '');

  try {
    const body = { scope_target_id: activeTarget.id, fqdn: domain };
    if (autoScanSessionId) body.auto_scan_session_id = autoScanSessionId;
    const response = await targetFetch(
      `/api/ctl/run`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
      }
    );

    if (!response.ok) {
      throw new Error('Failed to initiate CTL scan');
    }

    const data = await response.json();
    setIsCTLScanning(true);

    if (monitorCTLScanStatus) {
      monitorCTLScanStatus(
        activeTarget,
        setCTLScans,
        setMostRecentCTLScan,
        setIsCTLScanning,
        setMostRecentCTLScanStatus
      );
    }

    return data;
  } catch (error) {
    notifyScanError('CTL scan', error);
    console.error('Error initiating CTL scan:', error);
    setIsCTLScanning(false);
    return false;
  }
};

export default initiateCTLScan; 