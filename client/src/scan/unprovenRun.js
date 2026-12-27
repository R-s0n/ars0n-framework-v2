import { normalizeScanStatus } from '../utils/formatters';

/**
 * What to show for a finished attack run that did not test everything it was given, or null.
 *
 * The server decides that (server/utils/vectorVerdict.go) and sends it as verdict and verdict_reason.
 * Such a run is stored as completed, so every screen that shows its status asks here first and shows
 * it as partial, with the label "Nothing tested" when no vector was tested at all.
 */
export function unprovenRun(run) {
  if (normalizeScanStatus(run?.status).key !== 'completed') return null;
  if (run.verdict !== 'nothing_tested' && run.verdict !== 'unverified') return null;
  const reason = run.verdict_reason || 'Some vectors were left untested.';
  return {
    status: 'partial',
    label: run.verdict === 'nothing_tested' ? 'Nothing tested' : null,
    reason,
    summary: reason.match(/^[\s\S]*?[.!?](?=\s|$)/)?.[0] || reason,
  };
}

/** The first half of a sentence about a partial run: "Dalfox: nothing tested". The reason follows it. */
export function partialTitle(label, statusLabel) {
  return statusLabel ? `${label}: ${statusLabel.toLowerCase()}` : `${label} finished with partial data`;
}
