import { cloudDomainList } from './amassCloudDomains';
import { isLiveScan, watchScans } from './scanMonitors';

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
  if (!activeTarget) return;

  await watchScans(
    {
      target: activeTarget,
      slug: 'amass',
      onNewest: async (get, scan) => {
        if (!scan) {
          setDnsRecords([]);
          setSubdomains([]);
          setCloudDomains([]);
        } else if (!isLiveScan(scan)) {
          // A cancelled run keeps what it found until then.
          const [dns, subdomains, cloud] = await Promise.all(
            ['dns', 'subdomain', 'cloud'].map((part) => get(`/api/amass/${scan.scan_id}/${part}`))
          );
          setDnsRecords(dns || []);
          setSubdomains(subdomains || []);
          setCloudDomains(cloudDomainList(cloud));
        }
      },
    },
    {
      setScans: setAmassScans,
      setScan: setMostRecentAmassScan,
      setIsScanning,
      setStatus: setMostRecentAmassScanStatus,
    }
  );
};

export default monitorScanStatus;
