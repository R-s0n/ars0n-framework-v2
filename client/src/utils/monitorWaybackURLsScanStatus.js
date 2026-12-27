import { listMonitor, runMonitor } from './scanMonitors';

const options = { statusUrl: (scanId) => `/api/waybackurls/status/${scanId}`, delay: 1000 };

const monitorWaybackURLsScanStatus = listMonitor('waybackurls', options);

export const monitorActiveScan = runMonitor('waybackurls', options);

export default monitorWaybackURLsScanStatus;
