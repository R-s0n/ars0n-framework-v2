import { listMonitor } from './scanMonitors';

const monitorHttpxScanStatus = listMonitor('httpx', {
  rowsOf: (answer) => answer?.scans,
  detailUrl: (scanId) => `/api/httpx/${scanId}`,
});

export default monitorHttpxScanStatus;
