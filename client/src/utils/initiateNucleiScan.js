import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';
const initiateNucleiScan = async (
  activeTarget,
  monitorNucleiScanStatus,
  setIsNucleiScanning,
  setNucleiScans,
  setMostRecentNucleiScanStatus,
  setMostRecentNucleiScan,
  setActiveNucleiScan
) => {
  if (!activeTarget || !activeTarget.id) {
    console.error('No active target specified for Nuclei scan');
    return;
  }

  setIsNucleiScanning(true);

  try {
    console.log(`Initiating Nuclei scan for ${activeTarget.scope_target}...`);

    const response = await targetFetch(
      `/api/scopetarget/${activeTarget.id}/scans/nuclei/start`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
      }
    );

    await throwIfRefused(response);

    const result = await response.json();
    console.log('Nuclei scan initiated:', result);

    if (result.scan_id) {
      // Start monitoring the scan status
      monitorNucleiScanStatus(
        result.scan_id,
        setIsNucleiScanning,
        setNucleiScans,
        setMostRecentNucleiScanStatus,
        setMostRecentNucleiScan,
        activeTarget.id,
        setActiveNucleiScan
      );
    }

  } catch (error) {
    notifyScanError('nuclei', error, activeTarget?.id);
    console.error('Error initiating Nuclei scan:', error);
    setIsNucleiScanning(false);
    return false;
  }
};

export default initiateNucleiScan; 