import { WORKFLOW_CARDS } from '../../data/workflowCards';
import { KNOWN_DATA_KEYS, sectionGivesKeys } from './dataKeys';
import { sectionDepth } from './derive';

const SLUG_RE = /^[a-z][a-z0-9]*(-[a-z0-9]+)*$/;
const SECTION_TOKEN_RE = /\{\{section:([^}]+)\}\}/g;
const MAX_TREE_LEVELS = 3;

/**
 * Validate a built-in WorkflowDef at dev/test time.
 * Checks tree invariants (parent earlier in array, <= 3 levels), known `needs`
 * keys with an in-workflow provider, placements, tokens, and KPIs.
 */
export function validateSections(workflowDef, { attackTitles = null, attackLeads = null } = {}) {
  const errors = [];
  if (!workflowDef || !workflowDef.workflow) {
    throw new Error('validateSections: missing workflowDef');
  }

  const { workflow, sections = [], kpis = [], moreResults = [] } = workflowDef;
  const sectionIds = new Set();
  const titleSet = new Set();
  const jobKeys = new Set();
  const seenOrder = new Map();
  const workflowGives = new Set();

  for (let i = 0; i < sections.length; i += 1) {
    const s = sections[i];
    if (!s.id || !SLUG_RE.test(s.id)) {
      errors.push(`${workflow}: malformed section id "${s.id}"`);
    }
    if (sectionIds.has(s.id)) {
      errors.push(`${workflow}: duplicate section id "${s.id}"`);
    }
    sectionIds.add(s.id);
    seenOrder.set(s.id, i);

    if (!s.title || typeof s.title !== 'string') {
      errors.push(`${workflow}/${s.id}: missing title`);
    } else {
      if (s.title.length > 36) {
        errors.push(`${workflow}/${s.id}: title exceeds 36 chars (${s.title.length}): "${s.title}"`);
      }
      if (titleSet.has(s.title)) {
        errors.push(`${workflow}/${s.id}: duplicate title "${s.title}"`);
      }
      titleSet.add(s.title);
    }

    if (s.parent !== null && s.parent !== undefined) {
      if (!seenOrder.has(s.parent)) {
        errors.push(`${workflow}/${s.id}: parent "${s.parent}" must exist and appear earlier in the array`);
      }
    }

    for (const key of sectionGivesKeys(s)) {
      if (!KNOWN_DATA_KEYS.has(key)) {
        errors.push(`${workflow}/${s.id}: unknown gives key "${key}"`);
      } else {
        workflowGives.add(key);
      }
    }

    for (const job of s.jobs || []) {
      if (jobKeys.has(job.key)) {
        errors.push(`${workflow}/${s.id}: duplicate job key "${job.key}"`);
      }
      jobKeys.add(job.key);
    }
  }

  // Validate tree depth (max 3 levels: depth 0, 1, 2) and `needs` keys
  for (const s of sections) {
    const depth = sectionDepth(s, sections);
    if (depth >= MAX_TREE_LEVELS) {
      errors.push(`${workflow}/${s.id}: nesting depth ${depth + 1} exceeds max of ${MAX_TREE_LEVELS} levels`);
    }
    if (s.needs !== null && s.needs !== undefined) {
      if (!KNOWN_DATA_KEYS.has(s.needs)) {
        errors.push(`${workflow}/${s.id}: unknown needs key "${s.needs}"`);
      } else if (!workflowGives.has(s.needs)) {
        errors.push(`${workflow}/${s.id}: needs "${s.needs}" but no step in ${workflow} gives it`);
      }
    }
  }

  // Validate placements
  const workflowPlacements = WORKFLOW_CARDS.filter((p) => p.workflow === workflow);
  const placementIds = new Set();
  const cardCountBySection = new Map();

  for (const p of workflowPlacements) {
    if (placementIds.has(p.id)) {
      errors.push(`${workflow}: duplicate placement id "${p.id}"`);
    }
    placementIds.add(p.id);
    if (p.section !== 'overview' && !sectionIds.has(p.section)) {
      errors.push(`${workflow}: placement "${p.id}" references unknown section "${p.section}"`);
    }
    if (p.after !== null && p.after !== undefined) {
      const siblings = workflowPlacements.filter(
        (s) => s.section === p.section && (s.pipeline || null) === (p.pipeline || null)
      );
      if (!siblings.some((s) => s.tool === p.after)) {
        errors.push(`${workflow}: placement "${p.id}" after "${p.after}" is not a sibling tool`);
      }
    }
    if (!p.pipeline && p.section !== 'overview') {
      cardCountBySection.set(p.section, (cardCountBySection.get(p.section) || 0) + 1);
    }
  }

  for (const [secId, count] of cardCountBySection.entries()) {
    if (count >= 7) {
      errors.push(`${workflow}/${secId}: ${count} card placements exceeds go-live limit of 6`);
    }
  }

  for (const s of sections) {
    for (const field of ['summary', 'howItWorks']) {
      const text = s[field];
      if (typeof text !== 'string') continue;
      let match;
      SECTION_TOKEN_RE.lastIndex = 0;
      while ((match = SECTION_TOKEN_RE.exec(text)) !== null) {
        if (!sectionIds.has(match[1])) {
          errors.push(`${workflow}/${s.id}: ${field} token references unknown section "${match[1]}"`);
        }
      }
    }
    for (const inp of s.inputs || []) {
      if (inp === s.id || !sectionIds.has(inp)) {
        errors.push(`${workflow}/${s.id}: invalid input section "${inp}"`);
      }
    }
    const secPlacements = workflowPlacements.filter((p) => p.section === s.id && typeof p.card === 'function');
    if (!s.Body && secPlacements.length === 0) {
      errors.push(`${workflow}/${s.id}: section has neither Body nor card placements`);
    }
    if (s.kind === 'attack' && attackTitles && !attackTitles[s.id]) {
      errors.push(`${workflow}/${s.id}: missing ATTACK_SECTION_TITLES entry`);
    }
    if (s.kind === 'attack' && attackLeads && !attackLeads[s.id]) {
      errors.push(`${workflow}/${s.id}: missing ATTACK_SECTION_LEADS entry`);
    }
  }

  // Validate KPIs
  if (kpis.length > 6) {
    errors.push(`${workflow}: kpis has ${kpis.length} pinned tiles, max is 6`);
  }
  for (const tile of [...kpis, ...moreResults]) {
    if (typeof tile.value !== 'function') {
      errors.push(`${workflow}: KPI "${tile.kind}" has no value`);
    }
    if (!Array.isArray(tile.from) || tile.from.length === 0) {
      errors.push(`${workflow}: KPI "${tile.kind}" names no lesson it comes from`);
    }
    for (const secId of [...(tile.from || []), tile.changes?.section].filter(Boolean)) {
      if (!sectionIds.has(secId)) {
        errors.push(`${workflow}: KPI "${tile.kind}" references unknown section "${secId}"`);
      }
    }
  }

  // The key metrics row: where a number opens, which lessons put the line under it, which tools fill it.
  const kpiKinds = new Set();
  const markedBy = new Map();
  for (const tile of kpis) {
    if (kpiKinds.has(tile.kind)) {
      errors.push(`${workflow}: duplicate KPI "${tile.kind}"`);
    }
    kpiKinds.add(tile.kind);
    if (!tile.label || !tile.noun) {
      errors.push(`${workflow}: KPI "${tile.kind}" needs a label and a noun`);
    }
    if (!(tile.from || []).includes(tile.opens)) {
      errors.push(`${workflow}: KPI "${tile.kind}" opens "${tile.opens}", which is not a lesson it comes from`);
    }
    for (const secId of tile.marks || []) {
      if (!(tile.from || []).includes(secId)) {
        errors.push(`${workflow}: KPI "${tile.kind}" is marked by "${secId}", which is not a lesson it comes from`);
      }
      if (markedBy.has(secId)) {
        errors.push(`${workflow}/${secId}: marks both "${markedBy.get(secId)}" and "${tile.kind}"`);
      }
      markedBy.set(secId, tile.kind);
    }
    for (const key of tile.feeds || []) {
      if (!jobKeys.has(key)) {
        errors.push(`${workflow}: KPI "${tile.kind}" is fed by unknown job "${key}"`);
      }
    }
  }

  if (errors.length > 0) {
    throw new Error(`validateSections(${workflow}) failed:\n- ${errors.join('\n- ')}`);
  }
  return true;
}

export default validateSections;
