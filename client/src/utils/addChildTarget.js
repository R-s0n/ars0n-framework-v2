import { throwIfRefused } from './scanPolling';

const postJson = (url, body) => fetch(url, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
});

/**
 * Adds one scope target and answers with it. Answers false when it is in the list already, and throws the
 * server's reason when it was refused.
 */
export async function addScopeTarget(target) {
  const response = await postJson('/api/scopetarget/add', target);
  if (response.status === 409) return false;
  await throwIfRefused(response);
  const { id = null } = (await response.json?.().catch(() => null)) || {};
  return { id };
}

/** Adds the targets of an import one by one. Being in the list already is no failure. */
export async function importScopeTargets(targets) {
  const result = { total: targets.length, success: 0, alreadyAdded: 0, failed: 0, errors: [], firstId: null };
  for (const target of targets) {
    try {
      // eslint-disable-next-line no-await-in-loop
      const added = await addScopeTarget(target);
      if (added) result.success += 1;
      else result.alreadyAdded += 1;
      result.firstId = result.firstId || added.id || null;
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
  return Boolean(await addScopeTarget({ type, mode: 'Passive', scope_target: normalized, active: false }));
}

export default addChildScopeTarget;
