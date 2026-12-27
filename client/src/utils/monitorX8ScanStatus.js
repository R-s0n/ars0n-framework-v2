import { listMonitor, runMonitor } from './scanMonitors';

const options = { statusUrl: (scanId) => `/api/x8/status/${scanId}`, delay: 2000 };

const monitorX8ScanStatus = listMonitor('x8', options);

export const monitorActiveScan = runMonitor('x8', options);

export default monitorX8ScanStatus;
