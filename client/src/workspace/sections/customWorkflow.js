import { WORKFLOWS } from './index';
import { defaultCategoryForBase, isValidLessonCategory, LESSON_CATEGORY_ORDER } from '../../data/categories';
import { dataKeyMeta, sectionGivesKeys } from './dataKeys';
import { placementsFor, providersForDataKey } from './derive';

const SLUG_RE = /^[a-z][a-z0-9-]{0,63}$/;
const VALID_BASES = new Set(['company', 'wildcard', 'url']);
export const MAX_WORKFLOW_LEVELS = 5;
// The same limit as on the server: lessons in one workflow, counting every workflow inside it.
const MAX_UNFOLDED_LESSONS = 500;
export const MAX_MANUAL_NOTE_LEN = 2000;

export function defaultBaseHeight(base) {
  const b = String(base || '').toLowerCase();
  if (b === 'company') return 3;
  if (b === 'wildcard') return 2;
  return 1;
}

export function builtInNestedChildBase(parentBase, stepId) {
  const pair = `${String(parentBase || '').toLowerCase()}/${String(stepId || '')}`;
  if (pair === 'company/wildcard-workflow') return 'wildcard';
  if (pair === 'company/url-workflow' || pair === 'wildcard/url-workflow') return 'url';
  return null;
}

/**
 * Generates a unique lowercase slug that has never been used in this workflow.
 */
export function generateUniqueStepId(usedIds, prefix = 'step') {
  const used = usedIds instanceof Set ? usedIds : new Set(usedIds || []);
  const cleanPrefix = String(prefix || 'step')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^[^a-z]+/, '')
    .replace(/-+$/, '')
    .slice(0, 24) || 'step';
  for (let i = 1; i < 10000; i += 1) {
    const candidate = `${cleanPrefix}-${i}`;
    if (!used.has(candidate) && SLUG_RE.test(candidate)) {
      return candidate;
    }
  }
  return `${cleanPrefix}-${Date.now().toString(36)}`;
}

/**
 * The built-in lessons of a workflow as { id, section, path, top }, those of the workflows inside it too.
 * `path` is the route to the lesson and `top` the lesson of the outer workflow it is in. A lesson the user made
 * counts as the built-in lessons whose tools were moved into it.
 */
export function builtInLessons(sections = [], base = '', top = null) {
  return sections.flatMap((section) => {
    const path = base ? `${base}/${section.id}` : section.id;
    const outer = top || section;
    if (section.kind === 'custom-workflow') {
      return builtInLessons(section.nestedWorkflow?.sections, path, outer);
    }
    return builtInIdsOf(section).map((id) => ({ id, section, path, top: outer }));
  });
}

export function builtInIdsOf(section) {
  if (!section || section.kind === 'manual' || section.kind === 'custom-workflow') return [];
  if (section.kind !== 'custom') return [section.id];
  // A moved tool is named by its card: "wildcard/brute-force/shuffledns".
  return [...new Set((section.movedTools || []).map((key) => key.split('/')[1]).filter(Boolean))];
}

/**
 * Resolves a target's effective workflow definition by applying a saved custom workflow
 * onto its base workflow, including kind:"manual" steps and nested kind:"workflow" steps
 * up to 5 workflow levels deep (stopping safely on repeats).
 *
 * CRITICAL: Keeps the base's `workflow` key ('company' | 'wildcard' | 'url') so
 * WorkflowRail keeps matching `<workflow>/<section>` scan keys and Auto scan markers.
 */
export function resolveEffectiveWorkflow(
  baseKey,
  customWorkflow = null,
  allCustomWorkflows = [],
  depth = 1,
  visited = null,
  budget = { left: MAX_UNFOLDED_LESSONS }
) {
  const key = String(baseKey || '').toLowerCase();
  const baseWf = WORKFLOWS[key];
  if (!baseWf) return null;
  if (!customWorkflow || customWorkflow.base !== key || !Array.isArray(customWorkflow.steps)) {
    return baseWf;
  }

  const wfMap = new Map();
  for (const w of Array.isArray(allCustomWorkflows) ? allCustomWorkflows : []) {
    if (w?.id) wfMap.set(w.id, w);
  }
  if (customWorkflow.id) wfMap.set(customWorkflow.id, customWorkflow);

  const seenWfs = new Set(visited || []);
  if (customWorkflow.id) seenWfs.add(customWorkflow.id);

  const baseById = new Map(baseWf.sections.map((s) => [s.id, s]));
  const allStepIds = new Set(customWorkflow.steps.map((s) => s?.id).filter(Boolean));
  const includedIds = new Set();
  const resolvedSections = [];

  for (const step of customWorkflow.steps) {
    if (!step || !step.id || includedIds.has(step.id)) continue;
    const kind = String(step.kind || '').toLowerCase();
    const parent = step.parent && allStepIds.has(step.parent) && step.parent !== step.id ? step.parent : null;
    const after = Array.isArray(step.after)
      ? step.after.filter((a) => typeof a === 'string' && allStepIds.has(a) && a !== step.id && a !== parent)
      : [];
    const movedTools = Array.isArray(step.moved_tools)
      ? step.moved_tools.filter((mk) => typeof mk === 'string' && mk.trim())
      : [];
    const pos =
      typeof step.x === 'number' && Number.isFinite(step.x) && typeof step.y === 'number' && Number.isFinite(step.y)
        ? { x: step.x, y: step.y }
        : {};

    if (kind === 'manual') {
      const title =
        typeof step.title === 'string' && step.title.trim().length > 0
          ? step.title.trim().slice(0, 36)
          : step.id;
      const category = isValidLessonCategory(step.category)
        ? step.category
        : defaultCategoryForBase(baseWf.workflow);
      includedIds.add(step.id);
      resolvedSections.push({
        id: step.id,
        workflow: baseWf.workflow,
        kind: 'manual',
        category,
        parent,
        after,
        ...pos,
        title,
        note: typeof step.note === 'string' ? step.note.slice(0, MAX_MANUAL_NOTE_LEN) : '',
        sourceWorkflowId: customWorkflow.id || null,
        manualStepKey: customWorkflow.id ? `custom/${customWorkflow.id}/${step.id}` : null,
        jobs: [],
      });
      continue;
    }

    if (kind === 'custom') {
      const title =
        typeof step.title === 'string' && step.title.trim().length > 0
          ? step.title.trim().slice(0, 36)
          : step.id;
      const category = isValidLessonCategory(step.category)
        ? step.category
        : defaultCategoryForBase(baseWf.workflow);
      const tools = Array.isArray(step.tools)
        ? step.tools.filter((t) => t && typeof t.tool_id === 'string' && t.tool_id.trim())
        : [];
      includedIds.add(step.id);
      resolvedSections.push({
        id: step.id,
        workflow: baseWf.workflow,
        kind: 'custom',
        category,
        parent,
        after,
        ...pos,
        title,
        note: typeof step.note === 'string' ? step.note.slice(0, MAX_MANUAL_NOTE_LEN) : '',
        tools,
        movedTools,
        sourceWorkflowId: customWorkflow.id || null,
        jobs: [],
      });
      continue;
    }

    if (kind === 'workflow') {
      const refId = step.workflow_id || null;
      const refWf = refId ? wfMap.get(refId) : null;
      if (!refWf || refWf.base !== key) continue;
      if (depth >= MAX_WORKFLOW_LEVELS || seenWfs.has(refWf.id)) continue;
      const count = Array.isArray(refWf.steps) ? refWf.steps.length : 0;
      if (count > budget.left) continue;
      budget.left -= count;

      const title =
        typeof step.title === 'string' && step.title.trim().length > 0
          ? step.title.trim().slice(0, 36)
          : refWf.name;
      const childDef = resolveEffectiveWorkflow(key, refWf, allCustomWorkflows, depth + 1, seenWfs, budget);
      const childCatSet = new Set();
      for (const cs of childDef?.sections || []) {
        if (isValidLessonCategory(cs.category)) childCatSet.add(cs.category);
        for (const extra of cs.also || []) {
          if (isValidLessonCategory(extra)) childCatSet.add(extra);
        }
      }
      const childCats = LESSON_CATEGORY_ORDER.filter((c) => childCatSet.has(c));
      const category = childCats[0] || defaultCategoryForBase(baseWf.workflow);
      const also = childCats.slice(1);
      includedIds.add(step.id);
      resolvedSections.push({
        id: step.id,
        workflow: baseWf.workflow,
        kind: 'custom-workflow',
        nestedOver: 'lessons',
        category,
        ...(also.length > 0 ? { also } : {}),
        parent,
        after,
        ...pos,
        title,
        workflowId: refWf.id,
        nestedWorkflow: childDef,
        sourceWorkflowId: customWorkflow.id || null,
        customSkipKey: customWorkflow.id ? `custom/${customWorkflow.id}/${step.id}` : null,
        jobs: [],
      });
      continue;
    }

    const baseSec = baseById.get(step.id);
    if (!baseSec) continue;

    const title =
      typeof step.title === 'string' && step.title.trim().length > 0
        ? step.title.trim().slice(0, 36)
        : baseSec.title;
    const offTools = Array.isArray(step.off_tools)
      ? new Set(step.off_tools.filter((t) => typeof t === 'string' && t.trim()))
      : new Set();
    const ownTools = Array.isArray(step.own_tools)
      ? step.own_tools.filter((t) => t && typeof t.tool_id === 'string' && t.tool_id.trim())
      : [];

    includedIds.add(baseSec.id);
    resolvedSections.push({
      ...baseSec,
      parent,
      after,
      ...pos,
      title,
      offTools,
      ownTools,
      movedTools,
      sourceWorkflowId: customWorkflow.id || null,
      workflowId: step.workflow_id || null,
    });
  }

  // Results are shown for the lessons the workflow has, including those of the workflows inside it.
  const included = new Set(builtInLessons(resolvedSections).map((lesson) => lesson.id));
  const isIncluded = (tile) => tile.from.some((secId) => included.has(secId));

  return {
    ...baseWf,
    workflow: baseWf.workflow,
    customWorkflowId: customWorkflow.id,
    customWorkflowName: customWorkflow.name,
    customName: customWorkflow.name,
    sections: resolvedSections,
    kpis: baseWf.kpis.filter(isIncluded),
    moreResults: baseWf.moreResults.filter(isIncluded),
  };
}

/**
 * Returns default step entries representing all steps of a base workflow turned on.
 */
export function buildDefaultStepsFromBase(baseKey) {
  const baseWf = WORKFLOWS[String(baseKey || '').toLowerCase()];
  if (!baseWf) return [];
  return baseWf.sections.map((sec) => ({
    id: sec.id,
    kind: '',
    parent: sec.parent || null,
    title: sec.title,
    note: '',
    off_tools: [],
    workflow_id: null,
  }));
}

/**
 * Computes workflow nesting depth metrics across all saved workflows + an optional edited draft.
 * Returns selfHeight, maxAncestorDepth, totalLevels, and reasonForAdding(candidateWf).
 */
export function computeWorkflowGraphMetrics(allCustomWorkflows = [], draftWorkflow = null) {
  const wfMap = new Map();
  for (const w of Array.isArray(allCustomWorkflows) ? allCustomWorkflows : []) {
    if (w?.id) wfMap.set(w.id, w);
  }
  const draftId = draftWorkflow?.id || '__draft__';
  if (draftWorkflow) {
    wfMap.set(draftId, { ...draftWorkflow, id: draftId });
  }

  const edgesOf = (wf) => {
    const out = [];
    for (const st of wf?.steps || []) {
      const kind = String(st.kind || '').toLowerCase();
      if (kind === 'workflow' && st.workflow_id) {
        out.push({ id: st.workflow_id });
      } else if (kind === '') {
        const childBase = builtInNestedChildBase(wf.base, st.id);
        if (childBase) {
          if (st.workflow_id && wfMap.has(st.workflow_id)) out.push({ id: st.workflow_id });
          else out.push({ defaultHeight: defaultBaseHeight(childBase) });
        }
      }
    }
    return out;
  };

  const knownHeights = new Map();
  const heightOf = (id, visiting = new Set()) => {
    if (knownHeights.has(id)) return knownHeights.get(id);
    if (!wfMap.has(id) || visiting.has(id)) return 1;
    const nextVis = new Set(visiting);
    nextVis.add(id);
    let h = 1;
    for (const e of edgesOf(wfMap.get(id))) {
      if (e.defaultHeight) {
        h = Math.max(h, 1 + e.defaultHeight);
      } else if (e.id && wfMap.has(e.id)) {
        h = Math.max(h, 1 + heightOf(e.id, nextVis));
      }
    }
    knownHeights.set(id, h);
    return h;
  };

  const reaches = (fromId, targetId, visiting = new Set()) => {
    if (fromId === targetId) return true;
    if (!wfMap.has(fromId) || visiting.has(fromId)) return false;
    visiting.add(fromId);
    for (const e of edgesOf(wfMap.get(fromId))) {
      if (e.id && reaches(e.id, targetId, visiting)) return true;
    }
    return false;
  };

  // Max distance from any ancestor workflow down to draftId.
  const knownPaths = new Map();
  const longestPathTo = (fromId, targetId, visiting = new Set()) => {
    if (fromId === targetId) return 0;
    if (knownPaths.has(fromId)) return knownPaths.get(fromId);
    if (!wfMap.has(fromId) || visiting.has(fromId)) return -1;
    const nextVis = new Set(visiting);
    nextVis.add(fromId);
    let best = -1;
    for (const e of edgesOf(wfMap.get(fromId))) {
      if (!e.id) continue;
      const d = longestPathTo(e.id, targetId, nextVis);
      if (d >= 0 && 1 + d > best) best = 1 + d;
    }
    knownPaths.set(fromId, best);
    return best;
  };

  let maxAncestorDepth = 0;
  let deepestAncestorName = null;
  for (const [id, wf] of wfMap.entries()) {
    if (id === draftId) continue;
    const d = longestPathTo(id, draftId);
    if (d > maxAncestorDepth) {
      maxAncestorDepth = d;
      deepestAncestorName = wf.name;
    }
  }

  const selfHeight = draftWorkflow ? heightOf(draftId) : 1;
  const totalLevels = maxAncestorDepth + selfHeight;

  const reasonForAdding = (candidate, expectedBase) => {
    if (!candidate) return 'Workflow not found';
    if (candidate.id === draftId) return 'This is the workflow you are editing';
    if (String(candidate.base || '').toLowerCase() !== String(expectedBase || '').toLowerCase()) {
      return `Built for ${candidate.base} targets, not ${expectedBase}`;
    }
    if (reaches(candidate.id, draftId)) {
      return 'Would create a loop because it already contains this workflow';
    }
    const candHeight = heightOf(candidate.id);
    const resulting = maxAncestorDepth + 1 + candHeight;
    if (resulting > MAX_WORKFLOW_LEVELS) {
      return deepestAncestorName
        ? `${deepestAncestorName} would be ${resulting} levels deep (limit is ${MAX_WORKFLOW_LEVELS})`
        : `Would be ${resulting} levels deep (limit is ${MAX_WORKFLOW_LEVELS})`;
    }
    return null;
  };

  return {
    selfHeight,
    maxAncestorDepth,
    deepestAncestorName,
    totalLevels,
    maxAllowedLevels: MAX_WORKFLOW_LEVELS,
    heightOf,
    reasonForAdding,
  };
}

/**
 * Lightweight dependency validator for a custom workflow draft.
 * Supports built-in steps, manual steps (title + plain-text note <= 2000 chars),
 * and nested same-base workflow steps (checked for cycles and 5-level depth).
 */
export function validateCustomWorkflowDraft(
  baseKey,
  enabledSteps = [],
  name = '',
  allCustomWorkflows = [],
  draftId = null
) {
  const baseWf = WORKFLOWS[String(baseKey || '').toLowerCase()];
  const warnings = [];
  const errors = [];

  if (!baseWf) {
    return { valid: false, errors: ['Unknown base workflow.'], warnings: [] };
  }
  const trimmedName = String(name || '').trim();
  if (trimmedName.length < 1 || trimmedName.length > 60) {
    errors.push('Workflow name must be between 1 and 60 characters.');
  }

  const wfMap = new Map();
  for (const w of Array.isArray(allCustomWorkflows) ? allCustomWorkflows : []) {
    if (w?.id) wfMap.set(w.id, w);
  }
  const baseById = new Map(baseWf.sections.map((s) => [s.id, s]));
  const depthById = new Map();
  const givenSoFar = new Set();

  const collectGivesFromNested = (wfId, visiting = new Set()) => {
    if (!wfId || visiting.has(wfId) || !wfMap.has(wfId)) return;
    visiting.add(wfId);
    const w = wfMap.get(wfId);
    for (const s of w.steps || []) {
      const k = String(s.kind || '').toLowerCase();
      if (k === 'workflow' && s.workflow_id) {
        collectGivesFromNested(s.workflow_id, visiting);
      } else if (k === '') {
        const bs = baseById.get(s.id);
        if (bs) {
          for (const g of sectionGivesKeys(bs)) givenSoFar.add(g);
        }
      }
    }
  };

  const enabledIdSet = new Set(enabledSteps.map((s) => s?.id).filter(Boolean));
  const parentMap = new Map();
  const adj = new Map();
  const inDeg = new Map();
  let totalConnections = 0;

  for (const step of enabledSteps) {
    if (!step?.id) continue;
    adj.set(step.id, []);
    inDeg.set(step.id, 0);
  }
  for (const step of enabledSteps) {
    if (!step?.id) continue;
    const seenIn = new Set();
    if (step.parent) {
      if (!enabledIdSet.has(step.parent)) {
        errors.push(`"${step.title || baseById.get(step.id)?.title || step.id}" connects to a step that is off or missing.`);
      } else if (step.parent === step.id) {
        errors.push(`"${step.title || step.id}" cannot connect to itself.`);
      } else {
        parentMap.set(step.id, step.parent);
        seenIn.add(step.parent);
        adj.get(step.parent).push(step.id);
        inDeg.set(step.id, inDeg.get(step.id) + 1);
        totalConnections += 1;
      }
    }
    if (Array.isArray(step.after)) {
      for (const a of step.after) {
        if (!a || seenIn.has(a)) continue;
        if (!enabledIdSet.has(a)) {
          errors.push(`"${step.title || step.id}" depends on an unknown step "${a}".`);
        } else if (a === step.id) {
          errors.push(`"${step.title || step.id}" cannot connect to itself.`);
        } else {
          seenIn.add(a);
          adj.get(a).push(step.id);
          inDeg.set(step.id, inDeg.get(step.id) + 1);
          totalConnections += 1;
        }
      }
    }
    if (step.x !== undefined || step.y !== undefined) {
      if (
        typeof step.x !== 'number' ||
        typeof step.y !== 'number' ||
        !Number.isFinite(step.x) ||
        !Number.isFinite(step.y) ||
        Math.abs(step.x) > 20000 ||
        Math.abs(step.y) > 20000
      ) {
        errors.push(`"${step.title || step.id}" has an out-of-range board position.`);
      }
    }
  }

  if (totalConnections > 200) {
    errors.push('Workflow cannot exceed 200 connections.');
  }

  // Verify parent chains stay <= 3 levels deep and check DAG acyclicity over parent + after combined.
  for (const step of enabledSteps) {
    if (!step?.id) continue;
    let depth = 1;
    let curr = step.id;
    const seenChain = new Set([curr]);
    while (parentMap.has(curr)) {
      const p = parentMap.get(curr);
      if (seenChain.has(p)) break;
      seenChain.add(p);
      depth += 1;
      if (depth > 3) {
        errors.push(`"${step.title || baseById.get(step.id)?.title || step.id}" is nested deeper than 3 levels.`);
        break;
      }
      curr = p;
    }
  }
  const topoQ = [];
  for (const [id, deg] of inDeg.entries()) {
    if (deg === 0) topoQ.push(id);
  }
  let visitedTopo = 0;
  while (topoQ.length > 0) {
    const u = topoQ.shift();
    visitedTopo += 1;
    for (const v of adj.get(u) || []) {
      const nextDeg = inDeg.get(v) - 1;
      inDeg.set(v, nextDeg);
      if (nextDeg === 0) topoQ.push(v);
    }
  }
  if (visitedTopo < inDeg.size) {
    errors.push('Workflow contains a cycle across step connections.');
  }

  for (const step of enabledSteps) {
    const kind = String(step.kind || '').toLowerCase();
    const baseSec = kind === '' ? baseById.get(step.id) : null;
    if (kind === '' && !baseSec) continue;

    const stepTitle = String(step.title || baseSec?.title || '').trim();
    if ((kind === 'manual' || kind === 'custom') && stepTitle.length < 1) {
      errors.push('Every custom step needs a title.');
    }
    if (stepTitle.length > 36) {
      errors.push(`Step title "${stepTitle}" exceeds 36 characters.`);
    }
    if ((kind === 'manual' || kind === 'custom') && String(step.note || '').length > MAX_MANUAL_NOTE_LEN) {
      errors.push(`Note on "${stepTitle}" exceeds ${MAX_MANUAL_NOTE_LEN} characters.`);
    }
    if (kind === 'custom') {
      if (Array.isArray(step.tools) && step.tools.length > 20) {
        errors.push(`"${stepTitle}" has more than 20 tools.`);
      }
      continue;
    }
    if (kind === 'workflow') {
      if (step.workflow_id) {
        collectGivesFromNested(step.workflow_id);
      }
      continue;
    }
    if (kind === 'manual') continue;

    if (baseSec.needs && !givenSoFar.has(baseSec.needs)) {
      const meta = dataKeyMeta(baseSec.needs);
      const label = meta?.label || baseSec.needs;
      const providers = providersForDataKey(baseSec.needs, baseWf.sections);
      const primaryProvider = providers[0] || null;
      warnings.push({
        stepId: baseSec.id,
        needsKey: baseSec.needs,
        message: `Needs ${label}, but nothing here finds them.`,
        missingProviderId: primaryProvider?.id || null,
        missingProviderTitle: primaryProvider?.title || null,
      });
    }

    for (const k of sectionGivesKeys(baseSec)) {
      givenSoFar.add(k);
    }
  }

  if (Array.isArray(allCustomWorkflows) && allCustomWorkflows.length > 0 && draftId) {
    const metrics = computeWorkflowGraphMetrics(allCustomWorkflows, {
      id: draftId,
      name: trimmedName || 'This workflow',
      base: baseKey,
      steps: enabledSteps,
    });
    if (metrics.totalLevels > MAX_WORKFLOW_LEVELS) {
      const ownerName = metrics.deepestAncestorName || trimmedName || 'This workflow';
      errors.push(`${ownerName} would be ${metrics.totalLevels} levels deep. The limit is ${MAX_WORKFLOW_LEVELS}.`);
    }
  }

  return {
    // A warning is advice. The step can get its input from an own tool or from an earlier scan.
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

function serializeStepForExport(s) {
  const entry = {
    id: s.id,
    parent: s.parent || null,
  };
  const kind = String(s.kind || '').toLowerCase();
  if (kind === 'manual' || kind === 'workflow' || kind === 'custom') entry.kind = kind;
  if (Array.isArray(s.after) && s.after.length > 0) entry.after = [...s.after];
  if (typeof s.x === 'number' && Number.isFinite(s.x) && typeof s.y === 'number' && Number.isFinite(s.y)) {
    entry.x = Math.round(s.x);
    entry.y = Math.round(s.y);
  }
  if (s.title) entry.title = s.title;
  if ((kind === 'manual' || kind === 'custom') && isValidLessonCategory(s.category)) {
    entry.category = s.category;
  }
  if ((kind === 'manual' || kind === 'custom') && s.note) entry.note = s.note;
  if (kind === 'custom' && Array.isArray(s.tools) && s.tools.length > 0) entry.tools = s.tools;
  if (kind === '' && Array.isArray(s.off_tools) && s.off_tools.length > 0) entry.off_tools = s.off_tools;
  if (kind === '' && Array.isArray(s.own_tools) && s.own_tools.length > 0) entry.own_tools = s.own_tools;
  if (Array.isArray(s.moved_tools) && s.moved_tools.length > 0) entry.moved_tools = [...s.moved_tools];
  if (s.workflow_id) entry.workflow_id = s.workflow_id;
  return entry;
}

/**
 * Builds the portable version 3 JSON object for browser export, carrying all nested
 * custom workflows AND all referenced custom tool definitions inside the file.
 */
export function buildWorkflowExportPayload(workflow, allCustomWorkflows = [], allCustomTools = []) {
  const wfMap = new Map();
  for (const w of Array.isArray(allCustomWorkflows) ? allCustomWorkflows : []) {
    if (w?.id) wfMap.set(w.id, w);
  }
  const toolMap = new Map();
  for (const t of Array.isArray(allCustomTools) ? allCustomTools : []) {
    if (t?.id) toolMap.set(t.id, t);
  }

  const included = [];
  const seen = new Set();
  const referencedToolIds = new Set();
  if (workflow?.id) seen.add(workflow.id);

  const collectToolsFromSteps = (steps) => {
    for (const st of steps || []) {
      for (const ref of st?.tools || []) {
        if (ref?.tool_id) referencedToolIds.add(ref.tool_id);
      }
      for (const ref of st?.own_tools || []) {
        if (ref?.tool_id) referencedToolIds.add(ref.tool_id);
      }
    }
  };
  collectToolsFromSteps(workflow?.steps || []);

  const collectRefs = (steps, depth) => {
    if (depth > MAX_WORKFLOW_LEVELS) return;
    for (const st of steps || []) {
      const refId = st?.workflow_id;
      if (!refId || seen.has(refId) || !wfMap.has(refId)) continue;
      seen.add(refId);
      const refWf = wfMap.get(refId);
      collectToolsFromSteps(refWf.steps || []);
      included.push({
        id: refWf.id,
        name: String(refWf.name || 'Nested workflow').trim().slice(0, 60),
        base: String(refWf.base || 'url').toLowerCase(),
        steps: (refWf.steps || []).map(serializeStepForExport),
      });
      collectRefs(refWf.steps || [], depth + 1);
    }
  };
  collectRefs(workflow?.steps || [], 1);

  const bundledTools = [];
  for (const tid of referencedToolIds) {
    const rec = toolMap.get(tid);
    if (!rec || !rec.spec) continue;
    bundledTools.push({
      id: rec.id,
      spec: {
        format: 'ars0n-tool',
        version: 1,
        ...rec.spec,
        image: rec.spec.image || rec.image,
      },
    });
  }

  const serializedSteps = (workflow?.steps || []).map(serializeStepForExport);
  const allSerializedSteps = [
    ...serializedSteps,
    ...included.flatMap((w) => w.steps || []),
  ];
  const needsV3 =
    bundledTools.length > 0 ||
    allSerializedSteps.some(
      (s) =>
        s.kind === 'custom' ||
        (Array.isArray(s.tools) && s.tools.length > 0) ||
        (Array.isArray(s.own_tools) && s.own_tools.length > 0) ||
        (Array.isArray(s.moved_tools) && s.moved_tools.length > 0) ||
        (Array.isArray(s.after) && s.after.length > 0) ||
        typeof s.x === 'number' ||
        typeof s.y === 'number'
    );

  const payload = {
    format: 'ars0n-workflow',
    version: needsV3 ? 3 : 2,
    name: String(workflow?.name || 'Custom workflow').trim().slice(0, 60),
    base: String(workflow?.base || 'wildcard').toLowerCase(),
    steps: serializedSteps,
  };
  if (included.length > 0) {
    payload.workflows = included;
  }
  if (bundledTools.length > 0) {
    payload.tools = bundledTools;
  }
  return payload;
}

/**
 * Safely parses an untrusted imported workflow JSON file (version 1, 2, or 3).
 * Drops built-in step ids unknown to this version and reports them in `droppedIds`.
 * Returns `bundledTools` (for version 3 import preview before anything is saved or pulled).
 */
export function parseImportedWorkflowJson(rawText, knownWorkflows = []) {
  if (typeof rawText !== 'string' || rawText.length > 256 * 1024) {
    return { ok: false, error: 'Workflow file must be valid JSON under 256 KB.', draft: null, droppedIds: [], resetChildIds: [], bundledTools: [] };
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { ok: false, error: 'File is not valid JSON.', draft: null, droppedIds: [], resetChildIds: [], bundledTools: [] };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, error: 'Workflow file must be a JSON object.', draft: null, droppedIds: [], resetChildIds: [], bundledTools: [] };
  }
  if (parsed.format !== 'ars0n-workflow' || (parsed.version !== 1 && parsed.version !== 2 && parsed.version !== 3)) {
    return {
      ok: false,
      error: 'Unsupported workflow file format. Expected format "ars0n-workflow" version 1, 2, or 3.',
      draft: null,
      droppedIds: [],
      resetChildIds: [],
      bundledTools: [],
    };
  }

  const base = String(parsed.base || '').trim().toLowerCase();
  if (!VALID_BASES.has(base)) {
    return { ok: false, error: `Unknown base workflow "${parsed.base || ''}".`, draft: null, droppedIds: [], resetChildIds: [], bundledTools: [] };
  }

  const baseWf = WORKFLOWS[base];
  const baseById = new Map(baseWf.sections.map((s) => [s.id, s]));

  const cleanText = (v, max, keepNewlines = false) =>
    String(v || '')
      .replace(keepNewlines ? /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g : /[\u0000-\u001F\u007F]/g, '')
      .replace(/[\u2013\u2014]/g, '-')
      .trim()
      .slice(0, max);

  const name = cleanText(parsed.name, 60) || `Imported ${base} workflow`;
  if (!Array.isArray(parsed.steps)) {
    return { ok: false, error: 'Workflow file is missing a steps array.', draft: null, droppedIds: [], resetChildIds: [], bundledTools: [] };
  }

  const bundledById = new Map();
  if ((parsed.version === 2 || parsed.version === 3) && Array.isArray(parsed.workflows)) {
    for (const sub of parsed.workflows) {
      if (sub?.id) bundledById.set(String(sub.id), sub);
    }
  }

  const bundledTools = [];
  if (parsed.version === 3 && Array.isArray(parsed.tools)) {
    if (parsed.tools.length > 50) {
      return { ok: false, error: 'Import file cannot contain more than 50 tools.', draft: null, droppedIds: [], resetChildIds: [], bundledTools: [] };
    }
    for (const item of parsed.tools) {
      if (!item || typeof item !== 'object' || !item.spec || typeof item.spec !== 'object') continue;
      bundledTools.push({
        id: String(item.id || ''),
        name: cleanText(item.spec.name, 40) || String(item.id || 'tool'),
        image: String(item.spec.image || ''),
        program: String(item.spec.program || ''),
        command: String(item.spec.command || ''),
        // What the settings put into the command. It runs like the rest, so it has to be seen too.
        settingsText: (Array.isArray(item.spec.settings) ? item.spec.settings : [])
          .map((s) => (s?.kind === 'switch' ? `${s?.key} adds ${s?.adds}` : `${s?.key} = ${s?.default}`))
          .join(', '),
        takes: String(item.spec.takes || ''),
        gives: String(item.spec.gives || ''),
        spec: item.spec,
      });
    }
  }

  const droppedIds = [];
  const resetChildIds = [];
  const acceptedIds = new Set();
  const rawKept = [];

  for (const rawStep of parsed.steps) {
    if (!rawStep || typeof rawStep !== 'object') continue;
    const id = String(rawStep.id || '').trim();
    const kind = String(rawStep.kind || '').trim().toLowerCase();
    if (!id || !SLUG_RE.test(id)) {
      if (id) droppedIds.push(id);
      continue;
    }
    if (acceptedIds.has(id)) continue;
    if (kind === '' && !baseById.has(id)) {
      droppedIds.push(id);
      continue;
    }
    acceptedIds.add(id);
    rawKept.push({ rawStep, id, kind });
  }

  const steps = [];
  for (const { rawStep, id, kind } of rawKept) {
    const parent =
      typeof rawStep.parent === 'string' && acceptedIds.has(rawStep.parent.trim()) && rawStep.parent.trim() !== id
        ? rawStep.parent.trim()
        : null;
    const after = Array.isArray(rawStep.after)
      ? [...new Set(rawStep.after.map((a) => String(a || '').trim()).filter((a) => acceptedIds.has(a) && a !== id && a !== parent))]
      : [];
    const pos =
      typeof rawStep.x === 'number' && Number.isFinite(rawStep.x) && typeof rawStep.y === 'number' && Number.isFinite(rawStep.y)
        ? { x: rawStep.x, y: rawStep.y }
        : {};

    if (kind === 'manual') {
      const title = cleanText(rawStep.title, 36) || id;
      const note = cleanText(rawStep.note, MAX_MANUAL_NOTE_LEN, true);
      const entry = { id, kind: 'manual', parent, ...pos, title };
      if (isValidLessonCategory(rawStep.category)) entry.category = rawStep.category;
      if (after.length > 0) entry.after = after;
      if (note) entry.note = note;
      steps.push(entry);
      continue;
    }

    if (kind === 'custom') {
      const title = cleanText(rawStep.title, 36) || id;
      const note = cleanText(rawStep.note, MAX_MANUAL_NOTE_LEN, true);
      const entry = { id, kind: 'custom', parent, ...pos, title };
      if (isValidLessonCategory(rawStep.category)) entry.category = rawStep.category;
      if (after.length > 0) entry.after = after;
      if (note) entry.note = note;
      if (Array.isArray(rawStep.tools) && rawStep.tools.length > 0) entry.tools = rawStep.tools;
      if (Array.isArray(rawStep.moved_tools) && rawStep.moved_tools.length > 0) entry.moved_tools = rawStep.moved_tools;
      steps.push(entry);
      continue;
    }

    if (kind === 'workflow') {
      const wfRef = String(rawStep.workflow_id || '').trim();
      if (!wfRef) continue;
      const entry = { id, kind: 'workflow', parent, ...pos, workflow_id: wfRef };
      if (after.length > 0) entry.after = after;
      const customTitle = cleanText(rawStep.title, 36);
      if (customTitle) entry.title = customTitle;
      steps.push(entry);
      continue;
    }

    const baseSec = baseById.get(id);
    const customTitle = cleanText(rawStep.title, 36);
    const knownTools = new Set(
      placementsFor(baseSec, { includeSteps: true })
        .map((p) => p.tool)
        .filter(Boolean)
    );
    const offTools = Array.isArray(rawStep.off_tools)
      ? rawStep.off_tools
          .map((t) => String(t || '').trim())
          .filter((t) => knownTools.has(t))
      : [];

    const entry = {
      id,
      parent,
      ...pos,
      off_tools: [...new Set(offTools)],
    };
    if (after.length > 0) entry.after = after;
    if (Array.isArray(rawStep.own_tools) && rawStep.own_tools.length > 0) entry.own_tools = rawStep.own_tools;
    if (Array.isArray(rawStep.moved_tools) && rawStep.moved_tools.length > 0) entry.moved_tools = rawStep.moved_tools;
    if (customTitle && customTitle !== baseSec.title) {
      entry.title = customTitle;
    }
    if (rawStep.workflow_id && baseSec.kind === 'workflow') {
      const childBase = id === 'wildcard-workflow' ? 'wildcard' : 'url';
      const inBundle = bundledById.get(String(rawStep.workflow_id));
      const child =
        (inBundle && String(inBundle.base || '').toLowerCase() === childBase ? inBundle : null) ||
        knownWorkflows.find((w) => w.id === rawStep.workflow_id && w.base === childBase);
      if (child) entry.workflow_id = child.id;
      else resetChildIds.push(id);
    }
    steps.push(entry);
  }

  return {
    ok: true,
    error: null,
    droppedIds,
    resetChildIds,
    bundledTools,
    hasCustomTools: bundledTools.length > 0 || steps.some((s) => s.kind === 'custom' || (s.tools?.length > 0) || (s.own_tools?.length > 0)),
    draft: { name, base, steps },
  };
}
