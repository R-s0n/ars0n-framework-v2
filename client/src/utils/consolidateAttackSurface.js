import { readReason, targetFetch } from './scanPolling';

// Throws with the server's own reason, so the page can show it.
const consolidateAttackSurface = async (activeTarget) => {
    const response = await targetFetch(`/api/consolidate-attack-surface/${activeTarget.id}`, { method: 'POST' });
    if (!response.ok) {
        throw new Error(await readReason(response) || `The server answered ${response.status}.`);
    }
    return response.json();
};

export default consolidateAttackSurface;
