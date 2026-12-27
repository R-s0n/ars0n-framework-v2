import { listMonitor, runMonitor } from './scanMonitors';

const options = { statusUrl: (scanId) => `/api/katana-url/status/${scanId}`, delay: 1000 };

const monitorKatanaURLScanStatus = listMonitor('katana-url', options);

export const monitorActiveScan = runMonitor('katana-url', options);

export default monitorKatanaURLScanStatus;
