import { pollScan, readReason, targetFetch } from './scanPolling';

// Starts Investigate on the attack surface, or joins the run that is still going. Throws with the server's reason.
export const startFQDNInvestigation = async (activeTarget) => {
    const response = await targetFetch(`/api/investigate-fqdns/${activeTarget.id}`, { method: 'POST' });
    if (!response.ok) {
        throw new Error(await readReason(response) || `The server answered ${response.status}.`);
    }
};

// Follows the last run of a target until it ends. onEnd is only called for a run that was still going.
export const followFQDNInvestigation = (activeTarget, { setRunning, onEnd }) => {
    let wasRunning = false;
    return pollScan('investigate-fqdns', activeTarget.id, async (get) => {
        const run = await get(`/api/investigate-fqdns/${activeTarget.id}`);
        const running = run.status === 'pending' || run.status === 'running';
        setRunning(running);
        if (running) {
            wasRunning = true;
            return 3000;
        }
        if (wasRunning) onEnd(run);
        return null;
    }, { onRefused: () => setRunning(false) });
};
