import { targetFetch, throwIfRefused } from './scanPolling';
import { notifyScanError } from './apiClient';

const initiateInvestigateScan = async (
  activeTarget,
  monitorInvestigateScanStatus,
  setIsInvestigateScanning,
  setInvestigateScans,
  setMostRecentInvestigateScanStatus,
  setMostRecentInvestigateScan,
  confirmedDomain = ''
) => {
  if (!activeTarget || !activeTarget.id) {
    console.warn('No active target or target ID available for investigate scan');
    return;
  }

  const targetId = activeTarget.id;

  try {
    const body = { scope_target_id: targetId };
    const trimmed = typeof confirmedDomain === 'string' ? confirmedDomain.trim() : '';
    if (trimmed) {
      body.confirmed_domain = trimmed;
    }
    const response = await targetFetch('/api/investigate/run', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
    });

    await throwIfRefused(response);

    setIsInvestigateScanning(true);

    monitorInvestigateScanStatus(
      activeTarget,
      setInvestigateScans,
      setMostRecentInvestigateScan,
      setIsInvestigateScanning,
      setMostRecentInvestigateScanStatus
    );
  } catch (error) {
    notifyScanError('investigate', error, activeTarget?.id);
    console.error('Error initiating investigate scan:', error);
    setIsInvestigateScanning(false);
    return false;
  }
};

export default initiateInvestigateScan;
