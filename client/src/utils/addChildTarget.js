/**
 * Adds one or more child scope targets under `parentId` via POST /api/scopetarget/{id}/children
 * so duplicates are reused and restricted parents keep their visibility and members.
 * Falls back to POST /api/scopetarget/add only when no parent target id is available.
 */
export async function addChildScopeTarget({ parentId, type, value, workflowId = null }) {
  if (parentId) {
    const body = { type, values: [value] };
    if (workflowId) body.workflow_id = workflowId;
    const response = await fetch(`/api/scopetarget/${parentId}/children`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!response.ok) {
      const errorText = await response.text().catch(() => '');
      throw new Error(errorText || `Failed to add ${type} target (${response.status})`);
    }
    return response.json().catch(() => ({}));
  }

  const normalized = type === 'Wildcard' && !String(value).startsWith('*.') ? `*.${value}` : value;
  const response = await fetch('/api/scopetarget/add', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      type,
      mode: 'Passive',
      scope_target: normalized,
      active: false,
    }),
  });
  if (!response.ok) {
    const errorText = await response.text().catch(() => '');
    throw new Error(errorText || `Failed to add ${type} target (${response.status})`);
  }
  return response.json().catch(() => ({}));
}

export default addChildScopeTarget;
