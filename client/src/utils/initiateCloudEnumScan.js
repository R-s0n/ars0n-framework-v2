import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';
const initiateCloudEnumScan = async (
  activeTarget,
  monitorCloudEnumScanStatus,
  setIsCloudEnumScanning,
  setCloudEnumScans,
  setMostRecentCloudEnumScanStatus,
  setMostRecentCloudEnumScan,
  autoScanSessionId
) => {
  if (!activeTarget) return;

  const companyName = activeTarget.scope_target;

  try {
    const body = { scope_target_id: activeTarget.id, company_name: companyName };
    if (autoScanSessionId) body.auto_scan_session_id = autoScanSessionId;
    
    const response = await targetFetch(
      `/api/cloud-enum/run`,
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
    setIsCloudEnumScanning(true);

    if (monitorCloudEnumScanStatus) {
      monitorCloudEnumScanStatus(
        activeTarget,
        setCloudEnumScans,
        setMostRecentCloudEnumScan,
        setIsCloudEnumScanning,
        setMostRecentCloudEnumScanStatus
      );
    }

    return data;
  } catch (error) {
    notifyScanError('cloud-enum', error, activeTarget?.id);
    console.error('[CLOUD-ENUM] Error initiating Cloud Enum scan:', error);
    setIsCloudEnumScanning(false);
    return false;
  }
};

export default initiateCloudEnumScan; 