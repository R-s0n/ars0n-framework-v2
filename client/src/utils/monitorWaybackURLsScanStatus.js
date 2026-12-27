import { pollTimeout, targetFetch } from './scanPolling';
const monitorWaybackURLsScanStatus = async (
  activeTarget,
  setWaybackURLsScans,
  setMostRecentWaybackURLsScan,
  setIsWaybackURLsScanning,
  setMostRecentWaybackURLsScanStatus
) => {
  if (!activeTarget) return;

  try {
    const response = await targetFetch(
      `/api/scopetarget/${activeTarget.id}/scans/waybackurls`
    );

    if (!response.ok) {
      throw new Error('Failed to fetch WaybackURLs scans');
    }

    const scansPayload = await response.json();
    // A Go handler that returns a nil slice encodes it as JSON null rather than [],
    // and reading .length off null threw a TypeError that killed this poll loop.
    const scans = Array.isArray(scansPayload) ? scansPayload : [];
    if (!Array.isArray(scans)) {
      setWaybackURLsScans([]);
      setMostRecentWaybackURLsScan(null);
      setMostRecentWaybackURLsScanStatus(null);
      setIsWaybackURLsScanning(false);
      return;
    }

    setWaybackURLsScans(scans);

    if (scans.length > 0) {
      const mostRecentScan = scans[0];
      setMostRecentWaybackURLsScan(mostRecentScan);
      setMostRecentWaybackURLsScanStatus(mostRecentScan.status);

      if (mostRecentScan.status === 'pending' || mostRecentScan.status === 'running') {
        setIsWaybackURLsScanning(true);
        monitorActiveScan(
          mostRecentScan.scan_id,
          setIsWaybackURLsScanning,
          setWaybackURLsScans,
          setMostRecentWaybackURLsScan,
          setMostRecentWaybackURLsScanStatus,
          activeTarget
        );
      } else {
        setIsWaybackURLsScanning(false);
      }
    } else {
      setMostRecentWaybackURLsScan(null);
      setMostRecentWaybackURLsScanStatus(null);
      setIsWaybackURLsScanning(false);
    }
  } catch (error) {
    console.error('[WAYBACKURLS] Error monitoring scan status:', error);
    setIsWaybackURLsScanning(false);
  }
};

export const monitorActiveScan = async (
  scanId, 
  setIsWaybackURLsScanning, 
  setWaybackURLsScans, 
  setMostRecentWaybackURLsScan, 
  setMostRecentWaybackURLsScanStatus,
  activeTarget = null
) => {
  const poll = async () => {
    try {
      const response = await targetFetch(
        `/api/waybackurls/status/${scanId}`
      );
      
      if (!response.ok) {
        throw new Error('Failed to fetch scan status');
      }
      
      const scanStatus = await response.json();
      setMostRecentWaybackURLsScan(scanStatus);
      setMostRecentWaybackURLsScanStatus(scanStatus.status);
      
      if (setWaybackURLsScans) {
        setWaybackURLsScans(prevScans => {
          const updatedScans = prevScans.map(scan => 
            scan.scan_id === scanId ? scanStatus : scan
          );
          
          if (!updatedScans.find(scan => scan.scan_id === scanId)) {
            updatedScans.unshift(scanStatus);
          }
          
          return updatedScans;
        });
      }
      
      if (scanStatus.status === 'pending' || scanStatus.status === 'running') {
        pollTimeout(poll, 1000);
      } else {
        setIsWaybackURLsScanning(false);
        return scanStatus;
      }
    } catch (error) {
      console.error('Error monitoring WaybackURLs scan:', error);
      pollTimeout(poll, 2000);
    }
  };
  
  poll();
};

export default monitorWaybackURLsScanStatus;

