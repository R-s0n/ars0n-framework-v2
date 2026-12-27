import { listMonitor, runMonitor } from './scanMonitors';

const statusUrl = (scanId) => `/api/ip-port-scan/status/${scanId}`;
const options = { statusUrl, detailUrl: statusUrl, rowsOf: (answer) => answer?.scans, delay: 3000 };

const monitorIPPortScanStatus = listMonitor('ip-port', options);

export const monitorActiveScan = runMonitor('ip-port', options);

export default monitorIPPortScanStatus;
