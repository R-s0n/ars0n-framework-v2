import { pollTimeout, targetFetch } from './scanPolling';
const monitorMetaDataScanStatus = async (
  activeTarget,
  setMetaDataScans,
  setMostRecentMetaDataScan,
  setIsMetaDataScanning,
  setMostRecentMetaDataScanStatus
) => {
  if (!activeTarget) return;

  try {
    const response = await targetFetch(
      `/api/scopetarget/${activeTarget.id}/scans/metadata`
    );

    if (!response.ok) {
      throw new Error('Failed to get Nuclei SSL scans');
    }

    const scansPayload = await response.json();
    // A Go handler that returns a nil slice encodes it as JSON null rather than [],
    // and reading .length off null threw a TypeError that killed this poll loop.
    const scans = Array.isArray(scansPayload) ? scansPayload : [];
    setMetaDataScans(scans);

    if (scans && scans.length > 0) {
      const mostRecentScan = scans[0];
      setMostRecentMetaDataScan(mostRecentScan);

      console.log('[DEBUG monitorMetaDataScanStatus] Current scan status:', mostRecentScan.status);
      console.log('[DEBUG monitorMetaDataScanStatus] Cancel requested:', mostRecentScan.cancel_requested);

      if (mostRecentScan.status === 'cancelled' || mostRecentScan.status === 'success' || mostRecentScan.status === 'failed' || mostRecentScan.status === 'error') {
        console.log('[DEBUG monitorMetaDataScanStatus] Scan completed with final status:', mostRecentScan.status);
        setMostRecentMetaDataScanStatus(mostRecentScan.status);
        setIsMetaDataScanning(false);
      } else if (mostRecentScan.cancel_requested && (mostRecentScan.status === 'pending' || mostRecentScan.status === 'running')) {
        console.log('[DEBUG monitorMetaDataScanStatus] Cancellation in progress, showing cancelling state...');
        setMostRecentMetaDataScanStatus('cancelling');
        pollTimeout(() => {
          monitorMetaDataScanStatus(
            activeTarget,
            setMetaDataScans,
            setMostRecentMetaDataScan,
            setIsMetaDataScanning,
            setMostRecentMetaDataScanStatus
          );
        }, 2000);
      } else if (mostRecentScan.status === 'pending' || mostRecentScan.status === 'running') {
        setMostRecentMetaDataScanStatus(mostRecentScan.status);
        pollTimeout(() => {
          monitorMetaDataScanStatus(
            activeTarget,
            setMetaDataScans,
            setMostRecentMetaDataScan,
            setIsMetaDataScanning,
            setMostRecentMetaDataScanStatus
          );
        }, 5000);
      } else {
        console.log('[DEBUG monitorMetaDataScanStatus] Unexpected status:', mostRecentScan.status);
        setMostRecentMetaDataScanStatus(mostRecentScan.status);
        setIsMetaDataScanning(false);
        // Fetch updated target URLs when scan completes. This feeds the Metadata modal, which
        // never reads the raw HTTP body and lazy-loads screenshots, so drop both blobs (G1.4).
        try {
          const urlsResponse = await targetFetch(
            `/api/api/scope-targets/${activeTarget.id}/target-urls?screenshot=false&response=false`
          );
          if (!urlsResponse.ok) {
            throw new Error('Failed to fetch target URLs');
          }
          const data = await urlsResponse.json();
          window.dispatchEvent(new CustomEvent('metadataScanComplete', { detail: data }));
        } catch (error) {
          console.error('Error fetching target URLs:', error);
        }
      }
    }
  } catch (error) {
    console.error('Error monitoring Nuclei SSL scan status:', error);
    setIsMetaDataScanning(false);
  }
};

const monitorCompanyMetaDataScanStatus = async (
  activeTarget,
  ipPortScanId,
  setCompanyMetaDataScans,
  setMostRecentCompanyMetaDataScan,
  setIsCompanyMetaDataScanning,
  setMostRecentCompanyMetaDataScanStatus
) => {
  if (!activeTarget || !ipPortScanId) return;

  try {
    const response = await targetFetch(
      `/api/ip-port-scan/${ipPortScanId}/metadata-scans`
    );

    if (!response.ok) {
      throw new Error('Failed to get Company metadata scans');
    }

    const scansPayload = await response.json();
    // A Go handler that returns a nil slice encodes it as JSON null rather than [],
    // and reading .length off null threw a TypeError that killed this poll loop.
    const scans = Array.isArray(scansPayload) ? scansPayload : [];
    setCompanyMetaDataScans(scans);

    if (scans && scans.length > 0) {
      const mostRecentScan = scans[0];
      setMostRecentCompanyMetaDataScan(mostRecentScan);
      setMostRecentCompanyMetaDataScanStatus(mostRecentScan.status);

      if (mostRecentScan.status === 'pending' || mostRecentScan.status === 'running') {
        pollTimeout(() => {
          monitorCompanyMetaDataScanStatus(
            activeTarget,
            ipPortScanId,
            setCompanyMetaDataScans,
            setMostRecentCompanyMetaDataScan,
            setIsCompanyMetaDataScanning,
            setMostRecentCompanyMetaDataScanStatus
          );
        }, 5000);
      } else {
        setIsCompanyMetaDataScanning(false);
        // Fetch updated metadata results when scan completes
        try {
          const metadataResponse = await targetFetch(
            `/api/ip-port-scan/${ipPortScanId}/metadata-results`
          );
          if (!metadataResponse.ok) {
            throw new Error('Failed to fetch metadata results');
          }
          const data = await metadataResponse.json();
          window.dispatchEvent(new CustomEvent('companyMetadataScanComplete', { 
            detail: { 
              ipPortScanId: ipPortScanId,
              metadata: data 
            } 
          }));
        } catch (error) {
          console.error('Error fetching metadata results:', error);
        }
      }
    }
  } catch (error) {
    console.error('Error monitoring Company metadata scan status:', error);
    setIsCompanyMetaDataScanning(false);
  }
};

export { monitorCompanyMetaDataScanStatus };
export default monitorMetaDataScanStatus; 