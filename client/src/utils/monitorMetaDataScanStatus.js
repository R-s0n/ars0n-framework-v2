import { isLiveScan, newestScan } from './scanMonitors';
import { pollScan } from './scanPolling';

const watchMetaData = (targetId, listUrl, { setScans, setScan, setIsScanning, setStatus }) =>
  pollScan(setIsScanning, targetId, async (get) => {
    const rows = await get(listUrl);
    const scans = Array.isArray(rows) ? rows : [];
    const newest = newestScan(scans);
    const live = isLiveScan(newest);
    const cancelling = live && newest.cancel_requested;
    setScans(scans);
    setScan(newest);
    setStatus(cancelling ? 'cancelling' : newest?.status ?? null);
    setIsScanning(live);
    if (!live) return null;
    return cancelling ? 2000 : 5000;
  }, { onRefused: () => setIsScanning(false) });

const monitorMetaDataScanStatus = async (activeTarget, setScans, setScan, setIsScanning, setStatus) => {
  if (!activeTarget) return;
  await watchMetaData(
    activeTarget.id,
    `/api/scopetarget/${activeTarget.id}/scans/metadata`,
    { setScans, setScan, setIsScanning, setStatus }
  );
};

const monitorCompanyMetaDataScanStatus = async (
  activeTarget,
  ipPortScanId,
  setScans,
  setScan,
  setIsScanning,
  setStatus
) => {
  if (!activeTarget || !ipPortScanId) return;
  await watchMetaData(
    activeTarget.id,
    `/api/ip-port-scan/${ipPortScanId}/metadata-scans`,
    { setScans, setScan, setIsScanning, setStatus }
  );
};

export { monitorCompanyMetaDataScanStatus };
export default monitorMetaDataScanStatus;
