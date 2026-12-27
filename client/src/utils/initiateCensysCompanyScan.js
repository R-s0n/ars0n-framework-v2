import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';
const initiateCensysCompanyScan = async (
  activeTarget,
  monitorCensysCompanyScanStatus,
  setIsCensysCompanyScanning,
  setCensysCompanyScans,
  setMostRecentCensysCompanyScanStatus,
  setMostRecentCensysCompanyScan,
  autoScanSessionId
) => {
  if (!activeTarget) return;

  const companyName = activeTarget.scope_target;

  try {
    console.log('[CENSYS-COMPANY] Initiating Censys Company scan for:', companyName);
    
    const body = { scope_target_id: activeTarget.id, company_name: companyName };
    if (autoScanSessionId) body.auto_scan_session_id = autoScanSessionId;
    
    const response = await targetFetch(
      `/api/censys-company/run`,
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
    console.log('[CENSYS-COMPANY] Scan initiated with ID:', data.scan_id);
    setIsCensysCompanyScanning(true);

    if (monitorCensysCompanyScanStatus) {
      monitorCensysCompanyScanStatus(
        activeTarget,
        setCensysCompanyScans,
        setMostRecentCensysCompanyScan,
        setIsCensysCompanyScanning,
        setMostRecentCensysCompanyScanStatus
      );
    }

    return data;
  } catch (error) {
    notifyScanError('censys-company', error, activeTarget?.id);
    console.error('[CENSYS-COMPANY] Error initiating Censys Company scan:', error);
    setIsCensysCompanyScanning(false);
    return false;
  }
};

export default initiateCensysCompanyScan; 