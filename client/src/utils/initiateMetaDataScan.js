import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';
const initiateMetaDataScan = async (
  activeTarget,
  monitorMetaDataScanStatus,
  setIsMetaDataScanning,
  setMetaDataScans,
  setMostRecentMetaDataScanStatus,
  setMostRecentMetaDataScan,
  autoScanSessionId
) => {
  if (!activeTarget) return;

  try {
    const body = { scope_target_id: activeTarget.id };
    if (autoScanSessionId) body.auto_scan_session_id = autoScanSessionId;
    const response = await targetFetch(
      `/api/metadata/run`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
      }
    );

    await throwIfRefused(response);

    setIsMetaDataScanning(true);
    
    if (monitorMetaDataScanStatus) {
      monitorMetaDataScanStatus(
        activeTarget,
        setMetaDataScans,
        setMostRecentMetaDataScan,
        setIsMetaDataScanning,
        setMostRecentMetaDataScanStatus
      );
    }
    
    return { success: true };
  } catch (error) {
    notifyScanError('metadata', error, activeTarget?.id);
    console.error('Error initiating Nuclei SSL scan:', error);
    setIsMetaDataScanning(false);
    return false;
  }
};

const initiateCompanyMetaDataScan = async (
  activeTarget,
  ipPortScanId,
  monitorCompanyMetaDataScanStatus,
  setIsCompanyMetaDataScanning,
  setCompanyMetaDataScans,
  setMostRecentCompanyMetaDataScanStatus,
  setMostRecentCompanyMetaDataScan
) => {
  if (!activeTarget || !ipPortScanId) return;

  try {
    const body = { 
      scope_target_id: activeTarget.id,
      ip_port_scan_id: ipPortScanId
    };
    
    const response = await targetFetch(
      `/api/metadata/run-company`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(body),
      }
    );

    await throwIfRefused(response);

    setIsCompanyMetaDataScanning(true);
    
    if (monitorCompanyMetaDataScanStatus) {
      monitorCompanyMetaDataScanStatus(
        activeTarget,
        ipPortScanId,
        setCompanyMetaDataScans,
        setMostRecentCompanyMetaDataScan,
        setIsCompanyMetaDataScanning,
        setMostRecentCompanyMetaDataScanStatus
      );
    }
    
    return { success: true };
  } catch (error) {
    notifyScanError('company-metadata', error, activeTarget?.id);
    console.error('Error initiating Company metadata scan:', error);
    setIsCompanyMetaDataScanning(false);
    return false;
  }
};

const cancelMetaDataScan = async (scanId) => {
  if (!scanId) {
    console.error('No scan ID provided for cancellation');
    return { success: false, error: 'No scan ID' };
  }

  try {
    const response = await targetFetch(`/api/metadata/${scanId}/cancel`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`Failed to cancel metadata scan: ${response.status} ${errorText}`);
    }

    return { success: true };
  } catch (error) {
    console.error('Error cancelling metadata scan:', error);
    return { success: false, error: error.message };
  }
};

export { initiateCompanyMetaDataScan, cancelMetaDataScan };
export default initiateMetaDataScan; 