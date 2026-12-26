import { pollTimeout, targetFetch } from './scanPolling';
import { isLiveStatus } from './formatters';
const monitorScanStatus = async (
  activeTarget,
  setAmassScans,
  setMostRecentAmassScan,
  setIsScanning,
  setMostRecentAmassScanStatus,
  setDnsRecords,
  setSubdomains,
  setCloudDomains
) => {
  if (!activeTarget) {
    setAmassScans([]);
    setMostRecentAmassScan(null);
    setIsScanning(false);
    setMostRecentAmassScanStatus(null);
    setDnsRecords([]);
    setSubdomains([]);
    setCloudDomains([]);
    return;
  }

  try {
    const response = await targetFetch(
      `/api/scopetarget/${activeTarget.id}/scans/amass`
    );

    if (!response.ok) {
      throw new Error('Failed to fetch Amass scans');
    }

    const scansPayload = await response.json();
    // A Go handler that returns a nil slice encodes it as JSON null rather than [],
    // and reading .length off null threw a TypeError that killed this poll loop.
    const scans = Array.isArray(scansPayload) ? scansPayload : [];
    setAmassScans(scans || []);

    if (scans && scans.length > 0) {
      const mostRecentScan = scans.reduce((latest, scan) => {
        const scanDate = new Date(scan.created_at);
        return scanDate > new Date(latest.created_at) ? scan : latest;
      }, scans[0]);

      setMostRecentAmassScan(mostRecentScan);
      setMostRecentAmassScanStatus(mostRecentScan.status);

      if (isLiveStatus(mostRecentScan.status, { pendingMeans: 'running' })) {
        setIsScanning(true);
        pollTimeout(() => {
          monitorScanStatus(
            activeTarget,
            setAmassScans,
            setMostRecentAmassScan,
            setIsScanning,
            setMostRecentAmassScanStatus,
            setDnsRecords,
            setSubdomains,
            setCloudDomains
          );
        }, 5000);
      } else {
        setIsScanning(false);
        // Fetch additional data when scan is complete
        if (mostRecentScan.status === 'success') {
          try {
            const [dnsResponse, subdomainsResponse, cloudResponse] = await Promise.all([
              targetFetch(`/api/amass/${mostRecentScan.scan_id}/dns`),
              targetFetch(`/api/amass/${mostRecentScan.scan_id}/subdomain`),
              targetFetch(`/api/amass/${mostRecentScan.scan_id}/cloud`)
            ]);

            if (!dnsResponse.ok || !subdomainsResponse.ok || !cloudResponse.ok) {
              throw new Error('One or more additional data fetches failed');
            }

            const [dnsData, subdomainsData, cloudData] = await Promise.all([
              dnsResponse.json(),
              subdomainsResponse.json(),
              cloudResponse.json()
            ]);

            setDnsRecords(dnsData || []);
            setSubdomains(subdomainsData || []);
            setCloudDomains(cloudData || []);
          } catch (error) {
            console.error('Error fetching additional Amass data:', error);
            setDnsRecords([]);
            setSubdomains([]);
            setCloudDomains([]);
          }
        }
      }
    } else {
      setMostRecentAmassScan(null);
      setMostRecentAmassScanStatus(null);
      setIsScanning(false);
      setDnsRecords([]);
      setSubdomains([]);
      setCloudDomains([]);
    }
  } catch (error) {
    console.error('Error monitoring Amass scan status:', error);
    setAmassScans([]);
    setMostRecentAmassScan(null);
    setIsScanning(false);
    setMostRecentAmassScanStatus(null);
    setDnsRecords([]);
    setSubdomains([]);
    setCloudDomains([]);
  }
};

export default monitorScanStatus;
