import { pollTimeout, targetFetch } from './scanPolling';
export const monitorActiveScan = async (
  scanId,
  setIsGoSpiderURLScanning,
  setGoSpiderURLScans,
  setMostRecentGoSpiderURLScan,
  setMostRecentGoSpiderURLScanStatus,
  activeTarget
) => {
  const poll = (delay) =>
    pollTimeout(
      () =>
        monitorActiveScan(
          scanId,
          setIsGoSpiderURLScanning,
          setGoSpiderURLScans,
          setMostRecentGoSpiderURLScan,
          setMostRecentGoSpiderURLScanStatus,
          activeTarget
        ),
      delay
    );

  try {
    const response = await targetFetch(`/api/gospider-url/status/${scanId}`);
    if (!response.ok) {
      throw new Error('Failed to fetch GoSpider URL scan status');
    }

    const scanStatus = await response.json();
    console.log('[GOSPIDER-URL] Scan status:', scanStatus.status);
    setMostRecentGoSpiderURLScan(scanStatus);
    setMostRecentGoSpiderURLScanStatus(scanStatus.status);

    if (scanStatus.status === 'running' || scanStatus.status === 'pending') {
      poll(2000);
    } else {
      setIsGoSpiderURLScanning(false);
      await monitorGoSpiderURLScanStatus(
        activeTarget,
        setGoSpiderURLScans,
        setMostRecentGoSpiderURLScan,
        setIsGoSpiderURLScanning,
        setMostRecentGoSpiderURLScanStatus
      );
    }
  } catch (error) {
    console.error('[GOSPIDER-URL] Error monitoring active scan:', error);
    poll(5000);
  }
};

const monitorGoSpiderURLScanStatus = async (
  activeTarget,
  setGoSpiderURLScans,
  setMostRecentGoSpiderURLScan,
  setIsGoSpiderURLScanning,
  setMostRecentGoSpiderURLScanStatus
) => {
  if (!activeTarget || activeTarget.type !== 'URL') {
    return;
  }

  try {
    const response = await targetFetch(`/api/scopetarget/${activeTarget.id}/scans/gospider-url`);
    if (!response.ok) {
      throw new Error('Failed to fetch GoSpider URL scans');
    }

    const scansPayload = await response.json();
    // A Go handler that returns a nil slice encodes it as JSON null rather than [],
    // and reading .length off null threw a TypeError that killed this poll loop.
    const scans = Array.isArray(scansPayload) ? scansPayload : [];
    setGoSpiderURLScans(scans);

    if (scans.length > 0) {
      const mostRecentScan = scans[0];
      setMostRecentGoSpiderURLScan(mostRecentScan);
      setMostRecentGoSpiderURLScanStatus(mostRecentScan.status);

      if (mostRecentScan.status === 'running' || mostRecentScan.status === 'pending') {
        setIsGoSpiderURLScanning(true);
        pollTimeout(
          () =>
            monitorGoSpiderURLScanStatus(
              activeTarget,
              setGoSpiderURLScans,
              setMostRecentGoSpiderURLScan,
              setIsGoSpiderURLScanning,
              setMostRecentGoSpiderURLScanStatus
            ),
          2000
        );
      } else {
        setIsGoSpiderURLScanning(false);
      }
    } else {
      // No GoSpider scan for this target: clear the stale scan so the card count resets to 0 when
      // switching to a target that has not been crawled yet (otherwise it shows the prior target's count).
      setMostRecentGoSpiderURLScan(null);
      setMostRecentGoSpiderURLScanStatus(null);
      setIsGoSpiderURLScanning(false);
    }
  } catch (error) {
    console.error('Error monitoring GoSpider URL scan status:', error);
    setIsGoSpiderURLScanning(false);
  }
};

export default monitorGoSpiderURLScanStatus;
