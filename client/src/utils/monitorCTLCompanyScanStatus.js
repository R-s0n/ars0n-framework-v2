import { pollTimeout, targetFetch } from './scanPolling';
import { isLiveStatus } from './formatters';
const monitorCTLCompanyScanStatus = async (
  activeTarget,
  setCTLCompanyScans,
  setMostRecentCTLCompanyScan,
  setIsCTLCompanyScanning,
  setMostRecentCTLCompanyScanStatus
) => {
  if (!activeTarget) return;

  try {
    console.log('[CTL-COMPANY] Monitoring scan status for target:', activeTarget.id);
    
    const response = await targetFetch(
      `/api/scopetarget/${activeTarget.id}/scans/ctl-company`
    );

    if (!response.ok) {
      throw new Error('Failed to fetch CTL Company scans');
    }

    const scansPayload = await response.json();
    // A Go handler that returns a nil slice encodes it as JSON null rather than [],
    // and reading .length off null threw a TypeError that killed this poll loop.
    const scans = Array.isArray(scansPayload) ? scansPayload : [];
    if (!Array.isArray(scans)) {
      setCTLCompanyScans([]);
      setMostRecentCTLCompanyScan(null);
      setMostRecentCTLCompanyScanStatus(null);
      setIsCTLCompanyScanning(false);
      return;
    }

    console.log('[CTL-COMPANY] Retrieved', scans.length, 'scans');
    setCTLCompanyScans(scans);

    if (scans.length > 0) {
      const mostRecentScan = scans.reduce((latest, scan) => {
        const scanDate = new Date(scan.created_at);
        return scanDate > new Date(latest.created_at) ? scan : latest;
      }, scans[0]);

      console.log('[CTL-COMPANY] Most recent scan status:', mostRecentScan.status);
      setMostRecentCTLCompanyScan(mostRecentScan);
      setMostRecentCTLCompanyScanStatus(mostRecentScan.status);

      if (isLiveStatus(mostRecentScan.status, { pendingMeans: 'running' })) {
        setIsCTLCompanyScanning(true);
        pollTimeout(() => {
          monitorCTLCompanyScanStatus(
            activeTarget,
            setCTLCompanyScans,
            setMostRecentCTLCompanyScan,
            setIsCTLCompanyScanning,
            setMostRecentCTLCompanyScanStatus
          );
        }, 5000);
      } else {
        setIsCTLCompanyScanning(false);
      }
    } else {
      setMostRecentCTLCompanyScan(null);
      setMostRecentCTLCompanyScanStatus(null);
      setIsCTLCompanyScanning(false);
    }
  } catch (error) {
    console.error('[CTL-COMPANY] Error monitoring scan status:', error);
    setIsCTLCompanyScanning(false);
    setMostRecentCTLCompanyScan(null);
    setMostRecentCTLCompanyScanStatus(null);
    setCTLCompanyScans([]);
  }
};

export default monitorCTLCompanyScanStatus; 