import { throwIfRefused } from './scanPolling';

const postJson = (url, body) => fetch(url, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
});

/**
 * Adds one scope target. Answers false when it is in the list already, and throws the server's reason when
 * it was refused.
 */
export async function addScopeTarget(target) {
  const response = await postJson('/api/scopetarget/add', target);
  if (response.status === 409) return false;
  await throwIfRefused(response);
  return true;
}

/** Adds the targets of an import one by one. Being in the list already is no failure. */
export async function importScopeTargets(targets) {
  const result = { total: targets.length, success: 0, alreadyAdded: 0, failed: 0, errors: [] };
  for (const target of targets) {
    try {
      // eslint-disable-next-line no-await-in-loop
      if (await addScopeTarget(target)) result.success += 1;
      else result.alreadyAdded += 1;
    } catch (err) {
      result.failed += 1;
      if (result.errors.length < 5) result.errors.push(`${target.scope_target}: ${err.message}`);
    }
  }
  return result;
}

/**
 * Adds a child scope target under `parentId` via POST /api/scopetarget/{id}/children
 * so duplicates are reused and restricted parents keep their visibility and members.
 * Falls back to POST /api/scopetarget/add only when no parent target id is available.
 * Answers false when the target was there already.
 */
export async function addChildScopeTarget({ parentId, type, value, workflowId = null }) {
  if (parentId) {
    const body = { type, values: [value] };
    if (workflowId) body.workflow_id = workflowId;
    const response = await postJson(`/api/scopetarget/${parentId}/children`, body);
    await throwIfRefused(response);
    const answer = await response.json().catch(() => ({}));
    return !(answer?.reused?.length > 0);
  }

  const normalized = type === 'Wildcard' && !String(value).startsWith('*.') ? `*.${value}` : value;
  return addScopeTarget({ type, mode: 'Passive', scope_target: normalized, active: false });
}

export default addChildScopeTarget;
