import { watchScans } from './scanMonitors';

const watch = (target, scanId, setActiveNucleiScan, setters) => watchScans(
  {
    target,
    slug: 'nuclei',
    scanId,
    statusUrl: (id) => `/api/nuclei-scan/${id}/status`,
    delay: 3000,
    onNewest: (_get, scan) => setActiveNucleiScan?.(scan),
  },
  setters
);

export const monitorNucleiScans = async (
  activeTarget,
  setScans,
  setScan,
  setIsScanning,
  setStatus,
  setActiveNucleiScan
) => {
  if (!activeTarget?.id) return;
  await watch(activeTarget, null, setActiveNucleiScan, { setScans, setScan, setIsScanning, setStatus });
};

const monitorNucleiScanStatus = (
  scanId,
  setIsScanning,
  setScans,
  setStatus,
  setScan,
  scopeTargetId,
  setActiveNucleiScan
) => {
  watch({ id: scopeTargetId }, scanId, setActiveNucleiScan, { setScans, setScan, setIsScanning, setStatus });
};

export default monitorNucleiScanStatus;
