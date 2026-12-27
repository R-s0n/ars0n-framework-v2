import { listMonitor, runMonitor } from './scanMonitors';

const options = { statusUrl: (scanId) => `/api/linkfinder-url/status/${scanId}`, delay: 1000 };

const monitorLinkFinderURLScanStatus = listMonitor('linkfinder-url', options);

export const monitorActiveScan = runMonitor('linkfinder-url', options);

export default monitorLinkFinderURLScanStatus;
