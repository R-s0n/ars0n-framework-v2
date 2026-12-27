import { watchScans } from './scanMonitors';

const monitorMetabigorCompanyScanStatus = async (
  activeTarget,
  setMetabigorCompanyScans,
  setMostRecentMetabigorCompanyScan,
  setIsMetabigorCompanyScanning,
  setMostRecentMetabigorCompanyScanStatus,
  setNetworkRanges
) => {
  if (!activeTarget?.id) return;

  await watchScans(
    {
      target: activeTarget,
      slug: 'metabigor-company',
      onNewest: async (get, scan) => {
        const ranges = scan ? await get(`/api/metabigor-company/${scan.scan_id}/networks`) : [];
        setNetworkRanges(Array.isArray(ranges) ? ranges : []);
      },
    },
    {
      setScans: setMetabigorCompanyScans,
      setScan: setMostRecentMetabigorCompanyScan,
      setIsScanning: setIsMetabigorCompanyScanning,
      setStatus: setMostRecentMetabigorCompanyScanStatus,
    }
  );
};

export default monitorMetabigorCompanyScanStatus;
