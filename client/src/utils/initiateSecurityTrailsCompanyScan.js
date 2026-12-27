import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';
const initiateSecurityTrailsCompanyScan = async (
  activeTarget,
  monitorSecurityTrailsCompanyScanStatus,
  setIsSecurityTrailsCompanyScanning,
  setSecurityTrailsCompanyScans,
  setMostRecentSecurityTrailsCompanyScanStatus,
  setMostRecentSecurityTrailsCompanyScan,
  autoScanSessionId
) => {
  if (!activeTarget) return;

  const companyName = activeTarget.scope_target;

  try {
    console.log('[SECURITYTRAILS-COMPANY] Initiating SecurityTrails Company scan for:', companyName);
    
    const body = { scope_target_id: activeTarget.id, company_name: companyName };
    if (autoScanSessionId) body.auto_scan_session_id = autoScanSessionId;
    
    const response = await targetFetch(
      `/api/securitytrails-company/run`,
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
    console.log('[SECURITYTRAILS-COMPANY] Scan initiated with ID:', data.scan_id);
    setIsSecurityTrailsCompanyScanning(true);

    if (monitorSecurityTrailsCompanyScanStatus) {
      monitorSecurityTrailsCompanyScanStatus(
        activeTarget,
        setSecurityTrailsCompanyScans,
        setMostRecentSecurityTrailsCompanyScan,
        setIsSecurityTrailsCompanyScanning,
        setMostRecentSecurityTrailsCompanyScanStatus
      );
    }

    return data;
  } catch (error) {
    notifyScanError('securitytrails-company', error, activeTarget?.id);
    console.error('[SECURITYTRAILS-COMPANY] Error initiating SecurityTrails Company scan:', error);
    setIsSecurityTrailsCompanyScanning(false);
    return false;
  }
};

export default initiateSecurityTrailsCompanyScan; 