import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';
const initiateCTLCompanyScan = async (
  activeTarget,
  monitorCTLCompanyScanStatus,
  setIsCTLCompanyScanning,
  setCTLCompanyScans,
  setMostRecentCTLCompanyScanStatus,
  setMostRecentCTLCompanyScan,
  autoScanSessionId
) => {
  if (!activeTarget) return;

  const companyName = activeTarget.scope_target;

  try {
    console.log('[CTL-COMPANY] Initiating CTL Company scan for:', companyName);
    
    const body = { scope_target_id: activeTarget.id, company_name: companyName };
    if (autoScanSessionId) body.auto_scan_session_id = autoScanSessionId;
    
    const response = await targetFetch(
      `/api/ctl-company/run`,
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
    console.log('[CTL-COMPANY] Scan initiated with ID:', data.scan_id);
    setIsCTLCompanyScanning(true);

    if (monitorCTLCompanyScanStatus) {
      monitorCTLCompanyScanStatus(
        activeTarget,
        setCTLCompanyScans,
        setMostRecentCTLCompanyScan,
        setIsCTLCompanyScanning,
        setMostRecentCTLCompanyScanStatus
      );
    }

    return data;
  } catch (error) {
    notifyScanError('ctl-company', error, activeTarget?.id);
    console.error('[CTL-COMPANY] Error initiating CTL Company scan:', error);
    setIsCTLCompanyScanning(false);
    return false;
  }
};

export default initiateCTLCompanyScan; 