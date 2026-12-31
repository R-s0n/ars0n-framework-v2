import { isLiveScan, rowsOfRun, watchScans } from './scanMonitors';

const watch = (activeTarget, scanId, setCloudAssets, setters) => watchScans(
  {
    target: activeTarget,
    slug: 'katana-company',
    scanId,
    statusUrl: (id) => `/api/katana-company/status/${id}`,
    delay: 1000,
    onNewest: async (get, scan) => {
      if (!setCloudAssets) return;
      if (!scan) {
        setCloudAssets([]);
      } else if (!isLiveScan(scan)) {
        // Collected over all runs of the target, not only the newest one.
        setCloudAssets(rowsOfRun(scan, await get(`/api/katana-company/target/${activeTarget.id}/cloud-assets`)));
      }
    },
  },
  setters
);

const monitorKatanaCompanyScanStatus = async (
  activeTarget,
  setScans,
  setScan,
  setIsScanning,
  setStatus,
  setCloudAssets = null
) => {
  if (!activeTarget) return;
  await watch(activeTarget, null, setCloudAssets, { setScans, setScan, setIsScanning, setStatus });
};

export const monitorActiveScan = (
  scanId,
  setIsScanning,
  setScans,
  setScan,
  setStatus,
  setCloudAssets = null,
  activeTarget = null
) => {
  watch(activeTarget, scanId, setCloudAssets, { setScans, setScan, setIsScanning, setStatus });
};

export default monitorKatanaCompanyScanStatus;
