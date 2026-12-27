import { listMonitor, runMonitor } from './scanMonitors';

const options = { statusUrl: (scanId) => `/api/gospider-url/status/${scanId}`, delay: 2000 };

const monitorGoSpiderURLScanStatus = listMonitor('gospider-url', options);

export const monitorActiveScan = runMonitor('gospider-url', options);

export default monitorGoSpiderURLScanStatus;
