import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';
export const initiateAmassScan = async (activeTarget, monitorScanStatus, setIsScanning, setAmassScans, setMostRecentAmassScanStatus, setDnsRecords, setSubdomains, setCloudDomains, setMostRecentAmassScan, autoScanSessionId) => {
    if (!activeTarget) return;
    let fqdn = activeTarget.scope_target;
    if (activeTarget.type === 'Wildcard') {
      fqdn = fqdn.replace(/^\*\./, '');
    }
  
    try {
      const body = { scope_target_id: activeTarget.id, fqdn };
      if (autoScanSessionId) body.auto_scan_session_id = autoScanSessionId;
      const response = await targetFetch(`/api/amass/run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
  
      await throwIfRefused(response);
  
      setIsScanning(true);
      monitorScanStatus && monitorScanStatus(activeTarget, setAmassScans, setMostRecentAmassScan, setIsScanning, setMostRecentAmassScanStatus, setDnsRecords, setSubdomains, setCloudDomains);
    } catch (error) {
      notifyScanError('amass', error, activeTarget?.id);
      console.error('Error initiating Amass scan:', error);
      return false;
    }
  };

  export default initiateAmassScan