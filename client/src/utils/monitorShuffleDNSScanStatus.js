import { pollTimeout, targetFetch } from './scanPolling';
import { isLiveStatus } from './formatters';
const monitorShuffleDNSScanStatus = async (
  activeTarget,
  setShuffleDNSScans,
  setMostRecentShuffleDNSScan,
  setIsShuffleDNSScanning,
  setMostRecentShuffleDNSScanStatus
) => {
  if (!activeTarget || !activeTarget.id) {
    setIsShuffleDNSScanning(false);
    setMostRecentShuffleDNSScan(null);
    setMostRecentShuffleDNSScanStatus(null);
    return;
  }

  try {
    const response = await targetFetch(
      `/api/scopetarget/${activeTarget.id}/scans/shuffledns`
    );

    if (!response.ok) {
      throw new Error(`Failed to fetch ShuffleDNS scans: ${response.statusText}`);
    }

    const scansPayload = await response.json();
    // A Go handler that returns a nil slice encodes it as JSON null rather than [],
    // and reading .length off null threw a TypeError that killed this poll loop.
    const scans = Array.isArray(scansPayload) ? scansPayload : [];
    setShuffleDNSScans(scans);

    if (scans && scans.length > 0) {
      const mostRecentScan = scans.reduce((latest, scan) => {
        const scanDate = new Date(scan.created_at);
        return scanDate > new Date(latest.created_at) ? scan : latest;
      }, scans[0]);

      setMostRecentShuffleDNSScan(mostRecentScan);
      setMostRecentShuffleDNSScanStatus(mostRecentScan.status);

      if (isLiveStatus(mostRecentScan.status, { pendingMeans: 'running' })) {
        setIsShuffleDNSScanning(true);
        pollTimeout(() => {
          monitorShuffleDNSScanStatus(
            activeTarget,
            setShuffleDNSScans,
            setMostRecentShuffleDNSScan,
            setIsShuffleDNSScanning,
            setMostRecentShuffleDNSScanStatus
          );
        }, 5000);
      } else {
        setIsShuffleDNSScanning(false);
      }
    } else {
      setMostRecentShuffleDNSScan(null);
      setMostRecentShuffleDNSScanStatus(null);
      setIsShuffleDNSScanning(false);
    }
  } catch (error) {
    console.error('Error monitoring ShuffleDNS scan status:', error);
    setIsShuffleDNSScanning(false);
    setMostRecentShuffleDNSScan(null);
    setMostRecentShuffleDNSScanStatus(null);
  }
};

export default monitorShuffleDNSScanStatus; 