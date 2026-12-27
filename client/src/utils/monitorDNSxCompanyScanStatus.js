import { isLiveScan, watchScans } from './scanMonitors';

const watch = (activeTarget, scanId, setDNSRecords, setters) => watchScans(
  {
    target: activeTarget,
    slug: 'dnsx-company',
    scanId,
    statusUrl: (id) => `/api/dnsx-company/status/${id}`,
    delay: 2000,
    onNewest: async (get, scan) => {
      if (!setDNSRecords || isLiveScan(scan)) return;
      setDNSRecords(scan ? (await get(`/api/dnsx-company/${scan.scan_id}/dns-records`)) || [] : []);
    },
  },
  setters
);

export const monitorDNSxCompanyScans = async (
  activeTarget,
  setScans,
  setScan,
  setIsScanning,
  setStatus,
  setDNSRecords = null
) => {
  if (!activeTarget) return;
  await watch(activeTarget, null, setDNSRecords, { setScans, setScan, setIsScanning, setStatus });
};

export const monitorDNSxCompanyScanStatus = (
  scanId,
  setIsScanning,
  setScans,
  setScan,
  setStatus,
  setDNSRecords = null,
  activeTarget = null
) => {
  watch(activeTarget, scanId, setDNSRecords, { setScans, setScan, setIsScanning, setStatus });
};

export default monitorDNSxCompanyScanStatus;
