import { pollTimeout, targetFetch } from './scanPolling';
import { isLiveStatus } from './formatters';
const monitorCeWLScanStatus = async (
  activeTarget,
  setCeWLScans,
  setMostRecentCeWLScan,
  setIsCeWLScanning,
  setMostRecentCeWLScanStatus
) => {
  if (!activeTarget || !activeTarget.id) {
    setIsCeWLScanning(false);
    setMostRecentCeWLScan(null);
    setMostRecentCeWLScanStatus(null);
    return;
  }

  try {
    const response = await targetFetch(
      `/api/scopetarget/${activeTarget.id}/scans/cewl`
    );

    if (!response.ok) {
      throw new Error(`Failed to fetch CeWL scans: ${response.statusText}`);
    }

    const scansPayload = await response.json();
    // A Go handler that returns a nil slice encodes it as JSON null rather than [],
    // and reading .length off null threw a TypeError that killed this poll loop.
    const scans = Array.isArray(scansPayload) ? scansPayload : [];
    setCeWLScans(scans);

    if (scans && scans.length > 0) {
      const mostRecentScan = scans.reduce((latest, scan) => {
        const scanDate = new Date(scan.created_at);
        return scanDate > new Date(latest.created_at) ? scan : latest;
      }, scans[0]);

      setMostRecentCeWLScan(mostRecentScan);
      setMostRecentCeWLScanStatus(mostRecentScan.status);

      if (isLiveStatus(mostRecentScan.status, { pendingMeans: 'running' })) {
        setIsCeWLScanning(true);
        pollTimeout(() => {
          monitorCeWLScanStatus(
            activeTarget,
            setCeWLScans,
            setMostRecentCeWLScan,
            setIsCeWLScanning,
            setMostRecentCeWLScanStatus
          );
        }, 5000);
      } else {
        setIsCeWLScanning(false);
      }
    } else {
      setMostRecentCeWLScan(null);
      setMostRecentCeWLScanStatus(null);
      setIsCeWLScanning(false);
    }
  } catch (error) {
    console.error('Error monitoring CeWL scan status:', error);
    setIsCeWLScanning(false);
    setMostRecentCeWLScan(null);
    setMostRecentCeWLScanStatus(null);
  }
};

export default monitorCeWLScanStatus; 