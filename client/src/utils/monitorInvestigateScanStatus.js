import { listMonitor } from './scanMonitors';

const monitorInvestigateScanStatus = listMonitor('investigate', { delay: 2000 });

export default monitorInvestigateScanStatus;
