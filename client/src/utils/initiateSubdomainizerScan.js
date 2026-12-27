import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';
const initiateSubdomainizerScan = async (
  activeTarget,
  monitorSubdomainizerScanStatus,
  setIsSubdomainizerScanning,
  setSubdomainizerScans,
  setMostRecentSubdomainizerScanStatus,
  setMostRecentSubdomainizerScan,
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
    setIsSubdomainizerScanning(true);
    const body = { scope_target_id: activeTarget.id, fqdn: domain };
    if (autoScanSessionId) body.auto_scan_session_id = autoScanSessionId;
    const response = await targetFetch(
      `/api/subdomainizer/run`,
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

    if (monitorSubdomainizerScanStatus) {
      monitorSubdomainizerScanStatus(
        activeTarget,
        setSubdomainizerScans,
        setMostRecentSubdomainizerScan,
        setIsSubdomainizerScanning,
        setMostRecentSubdomainizerScanStatus
      );
    };

    return data;
  } catch (error) {
    notifyScanError('subdomainizer', error, activeTarget?.id);
    console.error('Error initiating Subdomainizer scan:', error);
    setIsSubdomainizerScanning(false);
    return false;
  }
};

export default initiateSubdomainizerScan; 