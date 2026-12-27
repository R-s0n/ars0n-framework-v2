import { watchScans } from './scanMonitors';

const monitorAmassIntelScanStatus = async (
  activeTarget,
  setAmassIntelScans,
  setMostRecentAmassIntelScan,
  setIsAmassIntelScanning,
  setMostRecentAmassIntelScanStatus,
  setNetworkRanges
) => {
  if (!activeTarget?.id) return;

  await watchScans(
    {
      target: activeTarget,
      slug: 'amass-intel',
      onNewest: async (get, scan) => {
        const ranges = scan ? await get(`/api/amass-intel/${scan.scan_id}/networks`) : [];
        setNetworkRanges(Array.isArray(ranges) ? ranges : []);
      },
    },
    {
      setScans: setAmassIntelScans,
      setScan: setMostRecentAmassIntelScan,
      setIsScanning: setIsAmassIntelScanning,
      setStatus: setMostRecentAmassIntelScanStatus,
    }
  );
};

export default monitorAmassIntelScanStatus;
