import { WORKFLOWS } from './index';
import { dataKeyMeta, sectionGivesKeys } from './dataKeys';
import { placementsFor, providersForDataKey } from './derive';

const SLUG_RE = /^[a-z][a-z0-9-]{0,63}$/;
const VALID_BASES = new Set(['company', 'wildcard', 'url']);

/**
 * Resolves a target's effective workflow definition by applying a saved custom workflow
 * onto its base workflow.
 *
 * CRITICAL: Keeps the base's `workflow` key ('company' | 'wildcard' | 'url') so
 * WorkflowRail keeps matching `<workflow>/<section>` scan keys and Auto scan markers.
 * Does NOT call validateSections (which expects every base section to exist).
 */
export function resolveEffectiveWorkflow(baseKey, customWorkflow = null) {
  const key = String(baseKey || '').toLowerCase();
  const baseWf = WORKFLOWS[key];
  if (!baseWf) return null;
  if (!customWorkflow || customWorkflow.base !== key || !Array.isArray(customWorkflow.steps)) {
    return baseWf;
  }

  const baseById = new Map(baseWf.sections.map((s) => [s.id, s]));
  const includedIds = new Set();
  const resolvedSections = [];

  for (const step of customWorkflow.steps) {
    if (!step || !step.id) continue;
    const baseSec = baseById.get(step.id);
    if (!baseSec || includedIds.has(baseSec.id)) continue;

    const parent =
      step.parent && includedIds.has(step.parent) ? step.parent : null;
    const title =
      typeof step.title === 'string' && step.title.trim().length > 0
        ? step.title.trim().slice(0, 36)
        : baseSec.title;
    const offTools = Array.isArray(step.off_tools)
      ? new Set(step.off_tools.filter((t) => typeof t === 'string' && t.trim()))
      : new Set();

    includedIds.add(baseSec.id);
    resolvedSections.push({
      ...baseSec,
      parent,
      title,
      offTools,
      workflowId: step.workflow_id || null,
    });
  }

  // Hide KPI tiles whose source sections are all turned off.
  const filteredKpis = (baseWf.kpis || []).filter((tile) => {
    if (!Array.isArray(tile.from) || tile.from.length === 0) return true;
    return tile.from.some((secId) => includedIds.has(secId));
  });

  const filteredMoreResults = (baseWf.moreResults || []).filter((item) => {
    if (!Array.isArray(item.from) || item.from.length === 0) return true;
    return item.from.some((secId) => includedIds.has(secId));
  });

  return {
    ...baseWf,
    workflow: baseWf.workflow,
    customWorkflowId: customWorkflow.id,
    customWorkflowName: customWorkflow.name,
    sections: resolvedSections,
    kpis: filteredKpis,
    moreResults: filteredMoreResults,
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
    parent: sec.parent || null,
    title: sec.title,
    off_tools: [],
    workflow_id: null,
  }));
}

/**
 * Lightweight dependency validator for a custom workflow draft.
 * Checks that every enabled step with `needs` has an earlier enabled provider step
 * in the workflow that gives that data key.
 */
export function validateCustomWorkflowDraft(baseKey, enabledSteps = [], name = '') {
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

  const baseById = new Map(baseWf.sections.map((s) => [s.id, s]));
  const depthById = new Map();
  const givenSoFar = new Set();

  for (const step of enabledSteps) {
    const baseSec = baseById.get(step.id);
    if (!baseSec) continue;

    let depth = 1;
    if (step.parent) {
      if (!depthById.has(step.parent)) {
        errors.push(`"${step.title || baseSec.title}" sits under a step that is off or comes later.`);
      } else {
        depth = depthById.get(step.parent) + 1;
        if (depth > 3) {
          errors.push(`"${step.title || baseSec.title}" is nested deeper than 3 levels.`);
        }
      }
    }
    depthById.set(step.id, depth);

    const stepTitle = String(step.title || baseSec.title || '').trim();
    if (stepTitle.length > 36) {
      errors.push(`Step title "${stepTitle}" exceeds 36 characters.`);
    }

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

  return {
    valid: errors.length === 0 && warnings.length === 0,
    errors,
    warnings,
  };
}

/**
 * Builds the portable JSON object for browser export.
 */
export function buildWorkflowExportPayload(workflow) {
  return {
    format: 'ars0n-workflow',
    version: 1,
    name: String(workflow?.name || 'Custom workflow').trim().slice(0, 60),
    base: String(workflow?.base || 'wildcard').toLowerCase(),
    steps: (workflow?.steps || []).map((s) => {
      const entry = {
        id: s.id,
        parent: s.parent || null,
      };
      if (s.title) entry.title = s.title;
      if (Array.isArray(s.off_tools) && s.off_tools.length > 0) entry.off_tools = s.off_tools;
      if (s.workflow_id) entry.workflow_id = s.workflow_id;
      return entry;
    }),
  };
}

/**
 * Safely parses an untrusted imported workflow JSON file.
 * Drops step ids unknown to this version and reports them in `droppedIds`. A step keeps its child workflow
 * only when `knownWorkflows` has it with the right base. Otherwise the step is listed in `resetChildIds`.
 */
export function parseImportedWorkflowJson(rawText, knownWorkflows = []) {
  if (typeof rawText !== 'string' || rawText.length > 64 * 1024) {
    return { ok: false, error: 'Workflow file must be valid JSON under 64 KB.', draft: null, droppedIds: [], resetChildIds: [] };
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return { ok: false, error: 'File is not valid JSON.', draft: null, droppedIds: [], resetChildIds: [] };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, error: 'Workflow file must be a JSON object.', draft: null, droppedIds: [], resetChildIds: [] };
  }
  if (parsed.format !== 'ars0n-workflow' || parsed.version !== 1) {
    return {
      ok: false,
      error: 'Unsupported workflow file format. Expected format "ars0n-workflow" version 1.',
      draft: null,
      droppedIds: [],
      resetChildIds: [],
    };
  }

  const base = String(parsed.base || '').trim().toLowerCase();
  if (!VALID_BASES.has(base)) {
    return { ok: false, error: `Unknown base workflow "${parsed.base || ''}".`, draft: null, droppedIds: [], resetChildIds: [] };
  }

  const baseWf = WORKFLOWS[base];
  const baseById = new Map(baseWf.sections.map((s) => [s.id, s]));

  // Strip control characters and clamp length on untrusted name
  const cleanText = (v, max) =>
    String(v || '')
      .replace(/[\u0000-\u001F\u007F]/g, '')
      .replace(/[\u2013\u2014]/g, '-')
      .trim()
      .slice(0, max);

  const name = cleanText(parsed.name, 60) || `Imported ${base} workflow`;
  if (!Array.isArray(parsed.steps)) {
    return { ok: false, error: 'Workflow file is missing a steps array.', draft: null, droppedIds: [], resetChildIds: [] };
  }

  const droppedIds = [];
  const resetChildIds = [];
  const acceptedDepth = new Map();
  const steps = [];

  for (const rawStep of parsed.steps) {
    if (!rawStep || typeof rawStep !== 'object') continue;
    const id = String(rawStep.id || '').trim();
    if (!id || !SLUG_RE.test(id) || !baseById.has(id)) {
      if (id) droppedIds.push(id);
      continue;
    }
    if (acceptedDepth.has(id)) continue;

    const baseSec = baseById.get(id);
    let parent = null;
    let depth = 1;
    if (typeof rawStep.parent === 'string' && acceptedDepth.has(rawStep.parent.trim())) {
      const candidateParent = rawStep.parent.trim();
      const parentDepth = acceptedDepth.get(candidateParent);
      if (parentDepth < 3) {
        parent = candidateParent;
        depth = parentDepth + 1;
      }
    }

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

    acceptedDepth.set(id, depth);
    const entry = {
      id,
      parent,
      off_tools: [...new Set(offTools)],
    };
    if (customTitle && customTitle !== baseSec.title) {
      entry.title = customTitle;
    }
    if (rawStep.workflow_id && baseSec.kind === 'workflow') {
      const childBase = id === 'wildcard-workflow' ? 'wildcard' : 'url';
      const child = knownWorkflows.find((w) => w.id === rawStep.workflow_id && w.base === childBase);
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
    draft: { name, base, steps },
  };
}
