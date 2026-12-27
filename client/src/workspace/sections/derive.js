import { WORKFLOW_CARDS, orderPlacements } from '../../data/workflowCards';
import { TOOL_NAMES } from '../../data/toolNames';
import { sectionGivesKeys } from './dataKeys';

/**
 * Return sections in rail order. Array order is the rail order.
 */
export function orderSections(sections = []) {
  if (!Array.isArray(sections)) return [];
  return sections.slice();
}

/**
 * Depth of a section in its workflow tree (0 = top-level, 1 = child, 2 = grandchild).
 */
export function sectionDepth(section, sections = []) {
  if (!section) return 0;
  const byId = new Map((sections || []).map((s) => [s.id, s]));
  let depth = 0;
  let cur = section;
  const seen = new Set();
  while (cur && cur.parent && !seen.has(cur.id)) {
    seen.add(cur.id);
    const parent = byId.get(cur.parent);
    if (!parent) break;
    depth += 1;
    cur = parent;
  }
  return depth;
}

/**
 * Look up a section's parent record within a workflow definition.
 */
export function parentSection(section, workflowDef) {
  if (!section?.parent || !workflowDef?.sections) return null;
  return workflowDef.sections.find((s) => s.id === section.parent) || null;
}

/**
 * Compute dotted hierarchical display numbers (1, 1.1, 1.1.1) over the whole
 * workflow without leading zeros.
 */
export function computeDisplayIndexMap(sections = []) {
  const ordered = orderSections(sections);
  const byId = new Map(ordered.map((s) => [s.id, s]));
  const siblingCount = new Map();
  const indexMap = new Map();

  for (const s of ordered) {
    const pKey = s.parent && byId.has(s.parent) ? s.parent : null;
    const count = (siblingCount.get(pKey) || 0) + 1;
    siblingCount.set(pKey, count);
    if (pKey === null) {
      indexMap.set(s.id, String(count));
    } else {
      const parentIdx = indexMap.get(pKey) || '1';
      indexMap.set(s.id, `${parentIdx}.${count}`);
    }
  }
  return indexMap;
}

export function displayIndex(section, workflowDef) {
  if (!section || !workflowDef) return '';
  const map = computeDisplayIndexMap(workflowDef.sections || []);
  return map.get(section.id) || '';
}

/**
 * Compute guide-line segments for an ordered list of tree nodes.
 * Each item must have `{ id, parent }`. Returns a Map of id -> { depth, guides, hasChildren }
 * where guides is an array of 'v' | 'sp' | 't' | 'e' strings of length `depth`, and hasChildren says
 * whether a child row is in the list (so the row needs a stem down to it).
 */
export function computeTreeGuides(items = []) {
  const byId = new Map(items.map((item) => [item.id, item]));
  const childrenMap = new Map();
  for (const item of items) {
    const pKey = item.parent && byId.has(item.parent) ? item.parent : null;
    const list = childrenMap.get(pKey) || [];
    list.push(item.id);
    childrenMap.set(pKey, list);
  }

  const isLastSibling = (id) => {
    const item = byId.get(id);
    const pKey = item?.parent && byId.has(item.parent) ? item.parent : null;
    const siblings = childrenMap.get(pKey) || [];
    return siblings[siblings.length - 1] === id;
  };

  const result = new Map();
  for (const item of items) {
    const ancestors = [];
    let cur = item;
    const seen = new Set();
    while (cur && cur.parent && byId.has(cur.parent) && !seen.has(cur.id)) {
      seen.add(cur.id);
      ancestors.unshift(cur.parent);
      cur = byId.get(cur.parent);
    }
    const depth = ancestors.length;
    const guides = [];
    for (let i = 1; i < ancestors.length; i += 1) {
      guides.push(isLastSibling(ancestors[i]) ? 'sp' : 'v');
    }
    if (depth > 0) {
      guides.push(isLastSibling(item.id) ? 'e' : 't');
    }
    result.set(item.id, { depth, guides, hasChildren: childrenMap.has(item.id) });
  }
  return result;
}

/**
 * Return direct children of a section id.
 */
export function directChildrenOf(parentId, sections = []) {
  return (sections || []).filter((s) => (s.parent || null) === (parentId || null));
}

/**
 * Return all descendant ids of a section id.
 */
export function descendantIdsOf(parentId, sections = []) {
  const out = new Set();
  const queue = [parentId];
  while (queue.length > 0) {
    const cur = queue.shift();
    for (const s of sections || []) {
      if (s.parent === cur && !out.has(s.id)) {
        out.add(s.id);
        queue.push(s.id);
      }
    }
  }
  return out;
}

/**
 * Find the steps in a workflow that give a specific data key.
 */
export function providersForDataKey(dataKey, sections = []) {
  if (!dataKey) return [];
  return (sections || []).filter((s) => sectionGivesKeys(s).includes(dataKey));
}

/**
 * Return a section's placements in `after` order, with each pipeline card followed by its steps.
 */
export function placementsFor(section) {
  if (!section) return [];
  const matching = WORKFLOW_CARDS.filter(
    (p) => p.workflow === section.workflow && p.section === section.id
  );
  // A custom workflow can leave tools out of a step; their cards are folded away.
  const leftOut = section.offTools || null;
  const topLevel = orderPlacements(
    matching.filter((p) => !p.pipeline && !(p.tool && leftOut?.has(p.tool)))
  );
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
