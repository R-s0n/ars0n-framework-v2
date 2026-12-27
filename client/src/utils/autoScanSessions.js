import { readReason } from './scanPolling';

const OPEN_STATUSES = new Set(['running', 'pending', 'paused']);

async function ask(url, options, fallback) {
  const response = await fetch(url, options);
  if (response.ok) return response.json();
  throw Object.assign(new Error((await readReason(response)) || fallback), { status: response.status });
}

/** Starts Auto scan on a target with the saved configuration and returns the session id. */
export async function startAutoScanSession(targetId) {
  const config = await ask('/api/api/auto-scan-config', undefined, 'Could not read the Auto scan settings.');
  const started = await ask('/api/api/auto-scan/session/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scope_target_id: targetId, config_snapshot: config }),
  }, 'Could not start Auto scan.');
  return started.session_id;
}

/** Cancels the run of a target, whether or not that target is open. Does nothing when none is running. */
export async function cancelAutoScanOf(targetId) {
  const sessions = await ask(
    `/api/api/auto-scan/sessions?target_id=${encodeURIComponent(targetId)}`,
    undefined,
    'Could not read the Auto scan sessions.'
  );
  const open = (Array.isArray(sessions) ? sessions : []).find((session) => OPEN_STATUSES.has(session.status));
  if (!open) return;
  await ask(
    `/api/api/auto-scan/session/${encodeURIComponent(open.id)}/cancel`,
    { method: 'POST' },
    'Could not cancel Auto scan.'
  );
}
