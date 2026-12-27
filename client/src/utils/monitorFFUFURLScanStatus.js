import { listMonitor, runMonitor } from './scanMonitors';

const options = { statusUrl: (scanId) => `/api/ffuf-url/status/${scanId}`, delay: 1000 };

const monitorFFUFURLScanStatus = listMonitor('ffuf-url', options);

export const monitorActiveScan = runMonitor('ffuf-url', options);

export default monitorFFUFURLScanStatus;
