import { isLiveScan, rowsOfRun, watchScans } from './scanMonitors';

const watch = (activeTarget, scanId, setCloudDomains, setters) => watchScans(
  {
    target: activeTarget,
    slug: 'amass-enum-company',
    scanId,
    statusUrl: (id) => `/api/amass-enum-company/status/${id}`,
    delay: 1000,
    onNewest: async (get, scan) => {
      if (!setCloudDomains || isLiveScan(scan)) return;
      setCloudDomains(rowsOfRun(scan, scan && (await get(`/api/amass-enum-company/${scan.scan_id}/cloud-domains`))));
    },
  },
  setters
);

export const monitorAmassEnumCompanyScans = async (
  activeTarget,
  setScans,
  setScan,
  setIsScanning,
  setStatus,
  setCloudDomains = null
) => {
  if (!activeTarget) return;
  await watch(activeTarget, null, setCloudDomains, { setScans, setScan, setIsScanning, setStatus });
};

const monitorAmassEnumCompanyScanStatus = (
  scanId,
  setIsScanning,
  setScans,
  setScan,
  setStatus,
  setCloudDomains = null,
  activeTarget = null
) => {
  watch(activeTarget, scanId, setCloudDomains, { setScans, setScan, setIsScanning, setStatus });
};

export default monitorAmassEnumCompanyScanStatus;
