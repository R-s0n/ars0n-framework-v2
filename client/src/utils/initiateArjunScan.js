import { pollTimeout, targetFetch } from './scanPolling';
import { notifyScanError } from './apiClient';
export const monitorActiveScan = async (
  scanId,
  setIsArjunScanning,
  setArjunScans,
  setMostRecentArjunScan,
  setMostRecentArjunScanStatus,
  activeTarget
) => {
  try {
    const response = await targetFetch(`/api/arjun/status/${scanId}`);
    if (!response.ok) {
      throw new Error('Failed to fetch Arjun scan status');
    }

    const scanStatus = await response.json();
    console.log('[ARJUN] Scan status:', scanStatus.status);

    // Pushed on every poll so the card can show progress while the scan runs. The status payload
    // carries scan_id, processed_endpoints, total_endpoints and parameters_found, which is
    // everything the card and the results modal read. Without this the card held whatever object it
    // had before the run, so total_endpoints was missing and the Scan button could only say
    // "Scanning..." for the whole run while x8, which does push, showed a real count. x8 already
    // had this; Arjun was simply never given it.
    setMostRecentArjunScan(scanStatus);
    setMostRecentArjunScanStatus(scanStatus.status);

    if (scanStatus.status === 'running' || scanStatus.status === 'pending') {
      pollTimeout(
        () =>
          monitorActiveScan(
            scanId,
            setIsArjunScanning,
            setArjunScans,
            setMostRecentArjunScan,
            setMostRecentArjunScanStatus,
            activeTarget
          ),
        2000
      );
    } else {
      // Anything that is not running or pending is terminal, and that includes 'partial', which the
      // backend returns when one pass of a scan failed while others succeeded. Listing the terminal
      // statuses instead left a partial scan matching no branch at all: polling stopped, the spinner
      // never cleared and the Scan button stayed disabled until a page reload. Same fix x8 already
      // carries.
      setIsArjunScanning(false);
      await monitorArjunScanStatus(
        activeTarget,
        setArjunScans,
        setMostRecentArjunScan,
        setIsArjunScanning,
        setMostRecentArjunScanStatus
      );
    }
  } catch (error) {
    notifyScanError('Arjun scan', error);
    console.error('[ARJUN] Error monitoring active scan:', error);
    setIsArjunScanning(false);
  }
};

const monitorArjunScanStatus = async (
  activeTarget,
  setArjunScans,
  setMostRecentArjunScan,
  setIsArjunScanning,
  setMostRecentArjunScanStatus
) => {
  if (!activeTarget || activeTarget.type !== 'URL') {
    return;
  }

  try {
    const response = await targetFetch(`/api/scopetarget/${activeTarget.id}/scans/arjun`);
    if (!response.ok) {
      throw new Error('Failed to fetch Arjun scans');
    }

    const scans = await response.json();
    setArjunScans(scans);

    if (scans.length > 0) {
      const mostRecentScan = scans[0];
      setMostRecentArjunScan(mostRecentScan);
      setMostRecentArjunScanStatus(mostRecentScan.status);

      if (mostRecentScan.status === 'running' || mostRecentScan.status === 'pending') {
        setIsArjunScanning(true);
        pollTimeout(
          () =>
            monitorArjunScanStatus(
              activeTarget,
              setArjunScans,
              setMostRecentArjunScan,
              setIsArjunScanning,
              setMostRecentArjunScanStatus
            ),
          2000
        );
      } else {
        setIsArjunScanning(false);
      }
    } else {
      setIsArjunScanning(false);
    }
  } catch (error) {
    console.error('Error monitoring Arjun scan status:', error);
    setIsArjunScanning(false);
  }
};

export const initiateArjunScan = async (
  activeTarget,
  setIsArjunScanning,
  setArjunScans,
  setMostRecentArjunScan,
  setMostRecentArjunScanStatus
) => {
  if (!activeTarget) {
    console.error('No active target provided for Arjun scan');
    return;
  }

  setIsArjunScanning(true);

  try {
    const response = await targetFetch(
      `/api/arjun/run`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scope_target_id: activeTarget.id }),
      }
    );

    if (!response.ok) {
      throw new Error('Failed to initiate Arjun scan');
    }

    const result = await response.json();
    const scanId = result.scan_id;

    console.log('[ARJUN] Arjun scan initiated with ID:', scanId);

    monitorActiveScan(
      scanId,
      setIsArjunScanning,
      setArjunScans,
      setMostRecentArjunScan,
      setMostRecentArjunScanStatus,
      activeTarget
    );

  } catch (error) {
    notifyScanError('Arjun scan', error);
    console.error('[ARJUN] Error initiating Arjun scan:', error);
    setIsArjunScanning(false);
    return false;
  }
};

export default initiateArjunScan;
