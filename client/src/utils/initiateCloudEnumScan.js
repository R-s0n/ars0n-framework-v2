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
    console.log('[CLOUD-ENUM] Initiating Cloud Enum scan for:', companyName);
    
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
    console.log('[CLOUD-ENUM] Scan initiated with ID:', data.scan_id);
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