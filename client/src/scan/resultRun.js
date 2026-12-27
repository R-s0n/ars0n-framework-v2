import { normalizeScanStatus } from '../utils/formatters';

const FINISHED = new Set(['completed', 'partial']);

const statusKey = (run) => normalizeScanStatus(run?.status).key;
const startedAt = (run) => new Date(run?.created_at || 0).getTime();
const hasResult = (run) => {
  const result = String(run?.result ?? '').trim();
  return result !== '' && result !== 'null';
};

/**
 * The run a results window shows. A run that is queued, running or stopped with nothing found would hide
 * the results of the one before it, so the newest finished run is shown instead, with the newest run
 * attached as `newerRun` so that the window can say so.
 */
export function resultRun(latest, runs) {
  if (!latest) return latest;
  const key = statusKey(latest);
  if (FINISHED.has(key)) return latest;
  if (['cancelled', 'failed', 'interrupted'].includes(key) && hasResult(latest)) return latest;
  const older = (Array.isArray(runs) ? runs : [])
    .filter((run) => run !== latest && FINISHED.has(statusKey(run)) && startedAt(run) <= startedAt(latest))
    .sort((a, b) => startedAt(b) - startedAt(a))[0];
  return older ? { ...older, newerRun: { status: latest.status, created_at: latest.created_at } } : latest;
}

const NEWER_RUN_WORDS = {
  queued: 'is queued',
  running: 'is running',
  paused: 'is paused',
  cancelling: 'is being cancelled',
  cancelled: 'was cancelled',
  failed: 'failed',
  interrupted: 'was interrupted',
};

export function newerRunSentence(run) {
  if (!run?.newerRun) return '';
  const words = NEWER_RUN_WORDS[statusKey(run.newerRun)] || 'has not finished';
  return `The newest run ${words}. These are the results of the last finished run.`;
}
