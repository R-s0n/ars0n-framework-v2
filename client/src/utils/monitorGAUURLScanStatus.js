import { listMonitor, runMonitor } from './scanMonitors';

const options = { statusUrl: (scanId) => `/api/gau-url/status/${scanId}`, delay: 1000 };

const monitorGAUURLScanStatus = listMonitor('gau-url', options);

export const monitorActiveScan = runMonitor('gau-url', options);

export default monitorGAUURLScanStatus;
