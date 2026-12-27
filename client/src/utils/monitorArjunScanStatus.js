import { listMonitor, runMonitor } from './scanMonitors';

const options = { statusUrl: (scanId) => `/api/arjun/status/${scanId}`, delay: 2000 };

const monitorArjunScanStatus = listMonitor('arjun', options);

export const monitorActiveScan = runMonitor('arjun', options);

export default monitorArjunScanStatus;
