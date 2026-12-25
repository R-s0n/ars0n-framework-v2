import { WORKFLOW_CARDS, orderPlacements } from '../../data/workflowCards';
import { TOOL_NAMES } from '../../data/toolNames';

/**
 * Compute rail order from each section's `after` chain (BUILD-SPEC 1.15.4).
 */
export function orderSections(sections = []) {
  if (!Array.isArray(sections) || sections.length <= 1) return sections || [];
  const byId = new Map(sections.map((s) => [s.id, s]));
  const children = new Map();
  const roots = [];

  for (const s of sections) {
    if (!s.after || !byId.has(s.after)) {
      roots.push(s);
    } else {
      const list = children.get(s.after) || [];
      list.push(s);
      children.set(s.after, list);
    }
  }

  const byTitle = (a, b) => String(a.title || '').localeCompare(String(b.title || ''));
  const ordered = [];
  const visited = new Set();

  const visit = (sec) => {
    if (!sec || visited.has(sec.id)) return;
    visited.add(sec.id);
    ordered.push(sec);
    const next = (children.get(sec.id) || []).slice().sort(byTitle);
    next.forEach(visit);
  };

  roots.sort(byTitle).forEach(visit);
  for (const s of sections) {
    if (!visited.has(s.id)) visit(s);
  }
  return ordered;
}

/**
 * Compute 1-based two-digit display number within a section's rail group (R22).
 */
export function displayIndex(section, workflowDef) {
  if (!section || !workflowDef) return '';
  const ordered = orderSections(workflowDef.sections);
  const inGroup = workflowDef.groups && workflowDef.groups.length > 0
    ? ordered.filter((s) => s.group === section.group)
    : ordered;
  const idx = inGroup.findIndex((s) => s.id === section.id);
  if (idx < 0) return '';
  return String(idx + 1).padStart(2, '0');
}

/**
 * Return a section's placements in `after` order, with each pipeline card followed by its steps.
 */
export function placementsFor(section) {
  if (!section) return [];
  const matching = WORKFLOW_CARDS.filter(
    (p) => p.workflow === section.workflow && p.section === section.id
  );
  const topLevel = orderPlacements(matching.filter((p) => !p.pipeline));
  const result = [];
  for (const card of topLevel) {
    result.push(card);
    if (card.kind === 'pipeline') {
      const steps = orderPlacements(matching.filter((p) => p.pipeline === card.id));
      result.push(...steps);
    }
  }
  return result;
}

/**
 * Tool placements of a section (single-tool cards and pipeline steps, not pipeline frames).
 */
export function toolPlacements(section) {
  return placementsFor(section).filter((p) => p.tool !== null);
}

/**
 * Whether a placement is considered "chosen" by the user (R10):
 * either it has run on this target before, or its Auto scan step is enabled in config.
 */
export function isChosen(placement, ws, scanState = null) {
  if (!placement) return false;
  if (scanState?.hasEverRun) return true;
  const cfgKey = placement.autoScan?.configKey;
  if (cfgKey && ws?.autoScan?.config && ws.autoScan.config[cfgKey] === true) {
    return true;
  }
  return false;
}

/**
 * Generate the SectionHeader count line parts (BUILD-SPEC 1.9, D11).
 */
export function sectionSummaryParts(section, summary = {}) {
  const tools = toolPlacements(section);
  const totalTools = tools.length;
  if (totalTools === 0) return [];

  const parts = [`${totalTools} ${totalTools === 1 ? 'tool' : 'tools'}`];
  if (summary.running > 0) parts.push(`${summary.running} running`);
  if (summary.queued > 0) parts.push(`${summary.queued} queued`);
  if (summary.failed > 0) parts.push(`${summary.failed} failed`);
  if (summary.needsSetup > 0) {
    parts.push(`${summary.needsSetup} ${summary.needsSetup === 1 ? 'needs' : 'need'} setup`);
  }
  if (summary.turnedOff > 0) parts.push(`${summary.turnedOff} turned off`);
  return parts;
}

/**
 * Overview pipeline table Tools cell copy (BUILD-SPEC 1.11.2, R23).
 */
export function toolsCellText(section, summary = {}, isTurnedOff = null) {
  const all = toolPlacements(section);
  if (all.length === 0) return '-';

  const active = typeof isTurnedOff === 'function'
    ? all.filter((p) => !isTurnedOff(p.tool))
    : all;

  if (active.length === 0) return 'No tools turned on';

  const hasProblem = (summary.failed || 0) > 0 || (summary.needsSetupChosen || 0) > 0;
  if (hasProblem) {
    const parts = [`${active.length} ${active.length === 1 ? 'tool' : 'tools'}`];
    if (summary.failed > 0) parts.push(`${summary.failed} failed`);
    if (summary.needsSetupChosen > 0) {
      parts.push(`${summary.needsSetupChosen} ${summary.needsSetupChosen === 1 ? 'needs' : 'need'} setup`);
    }
    return parts.join(' \u00b7 ');
  }

  const names = [];
  const seen = new Set();
  for (const p of active) {
    const name = TOOL_NAMES[p.tool]?.name || p.name || p.tool;
    if (!seen.has(name)) {
      seen.add(name);
      names.push(name);
    }
  }
  if (names.length <= 3) return names.join(', ');
  return `${names.slice(0, 3).join(', ')} +${names.length - 3} more`;
}

/**
 * Compute Inputs and Feeds sections for the SectionHelp panel (BUILD-SPEC 1.9).
 */
export function inputsFeedsLine(section, workflowDef) {
  if (!section || !workflowDef) return { inputs: [], feeds: [] };
  const ordered = orderSections(workflowDef.sections);
  const byId = new Map(ordered.map((s) => [s.id, s]));
  const inputs = (section.inputs || []).map((id) => byId.get(id)).filter(Boolean);
  const feeds = ordered.filter((s) => Array.isArray(s.inputs) && s.inputs.includes(section.id));
  return { inputs, feeds };
}

/**
 * Compute a section's headline `{ value, unit }` pair.
 */
export function headlineOf(section, ws) {
  if (!section) return { value: null, unit: '' };
  const value = typeof section.headlineValue === 'function' ? section.headlineValue(ws || {}) : null;
  const unit = section.headlineMetric?.unit || '';
  return { value, unit };
}
