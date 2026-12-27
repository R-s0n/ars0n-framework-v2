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

const andMore = (names) => (names.length > 2 ? `${names[0]} and ${names.length - 1} more targets` : names.join(' and '));

/**
 * Asks which rules keep the out of scope entries of an import away from its targets. Answers
 * { skipped, rules }: the entries with what happens to them in words, and the rules to save.
 */
export async function planOutOfScope(targets, skipped) {
  const outOfScope = skipped.filter((entry) => entry.outOfScope).map((entry) => entry.outOfScope);
  if (outOfScope.length === 0) return { skipped, rules: [] };
  const response = await postJson('/api/scope-rules/from-import', {
    targets: targets.map(({ type, scope_target }) => ({ type, scope_target })), out_of_scope: outOfScope,
  });
  await throwIfRefused(response);
  const plan = new Map((await response.json()).entries.map((entry) => [entry.entry, entry]));
  return {
    skipped: skipped.map((entry) => {
      if (!entry.outOfScope) return entry;
      const { rules, problem } = plan.get(entry.outOfScope);
      const deny = rules.filter((rule) => rule.effect === 'deny');
      const texts = [entry.reason];
      [...new Set(deny.map((rule) => rule.typed))].forEach((typed) => {
        const names = deny.filter((rule) => rule.typed === typed).map((rule) => rule.stored_as);
        texts.push(`The rule ${typed} on ${andMore(names)} keeps scans away.`);
      });
      const only = rules.filter((rule) => rule.effect === 'allow').map((rule) => rule.stored_as);
      if (only.length > 0) texts.push(`Scans of ${andMore(only)} stay on that address.`);
      if (problem) texts.push(problem);
      if (texts.length === 1) texts.push('No target of this import reaches it.');
      return { ...entry, reason: texts.join(' '), openEnd: Boolean(problem) };
    }),
    rules: [...plan.values()].flatMap((entry) => entry.rules),
  };
}

async function saveImportedRules(rules, result) {
  const response = await fetch('/api/scopetarget/read');
  await throwIfRefused(response);
  const spelling = (type, name) => `${type} ${type === 'URL' ? name : name.toLowerCase()}`;
  const ids = new Map((await response.json()).map((t) => [spelling(t.type, t.scope_target), t.id]));
  for (const rule of rules) {
    const name = `${rule.typed} on ${rule.stored_as}`;
    try {
      const id = ids.get(spelling(rule.type, rule.stored_as));
      if (!id) throw new Error('The target is not in the list.');
      // eslint-disable-next-line no-await-in-loop
      await throwIfRefused(await postJson('/api/scope-rules', {
        scope_target_id: id, typed: rule.typed, confirm_wide: rule.typed, note: 'From the scope of the imported program.',
      }));
      result.rules += 1;
    } catch (err) {
      result.rulesFailed.push(`${name}: ${err.message}`);
    }
  }
}

/**
 * Adds the targets of an import one by one, then the rules that planOutOfScope wrote for them. Being in the
 * list already is no failure, and such a target gets its rules too.
 */
export async function importScopeTargets(targets, rules = []) {
  const result = {
    total: targets.length, success: 0, alreadyAdded: 0, failed: 0, errors: [], firstId: null, rules: 0, rulesFailed: [],
  };
  const added = new Set();
  for (const target of targets) {
    try {
      // eslint-disable-next-line no-await-in-loop
      const entry = await addScopeTarget(target);
      if (entry) result.success += 1;
      else result.alreadyAdded += 1;
      added.add(`${target.type} ${target.scope_target}`);
      result.firstId = result.firstId || entry.id || null;
    } catch (err) {
      result.failed += 1;
      if (result.errors.length < 5) result.errors.push(`${target.scope_target}: ${err.message}`);
    }
  }
  const toSave = rules.filter((rule) => added.has(`${rule.type} ${rule.scope_target}`));
  if (toSave.length > 0) {
    try {
      await saveImportedRules(toSave, result);
    } catch (err) {
      result.rulesFailed = toSave.map((rule) => `${rule.typed} on ${rule.stored_as}: ${err.message}`);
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
