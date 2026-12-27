import { listMonitor } from './scanMonitors';

// The list has no output in it, so the newest run is always read from its own route.
const scanUrl = (scanId) => `/api/httpx/${scanId}`;

const monitorHttpxScanStatus = listMonitor('httpx', {
  rowsOf: (answer) => answer?.scans,
  statusUrl: scanUrl,
  detailUrl: scanUrl,
});

export default monitorHttpxScanStatus;
