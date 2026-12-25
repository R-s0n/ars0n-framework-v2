import { WORKFLOW_CARDS } from '../../data/workflowCards';

const SLUG_RE = /^[a-z][a-z0-9]*(-[a-z0-9]+)*$/;
const SECTION_TOKEN_RE = /\{\{section:([^}]+)\}\}/g;

/**
 * Validate a WorkflowDef at dev/test time (BUILD-SPEC 1.15.4).
 * Throws an Error describing every schema violation.
 */
export function validateSections(workflowDef, { attackTitles = null, attackLeads = null } = {}) {
  const errors = [];
  if (!workflowDef || !workflowDef.workflow) {
    throw new Error('validateSections: missing workflowDef');
  }

  const { workflow, groups = [], sections = [], kpis = [], moreResults = [] } = workflowDef;
  const groupIds = new Set(groups.map((g) => g.id));
  const sectionIds = new Set();
  const titleSet = new Set();
  const jobKeys = new Set();

  for (const s of sections) {
    if (!s.id || !SLUG_RE.test(s.id)) {
      errors.push(`${workflow}: malformed section id "${s.id}"`);
    }
    if (sectionIds.has(s.id)) {
      errors.push(`${workflow}: duplicate section id "${s.id}"`);
    }
    sectionIds.add(s.id);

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

    if (groups.length > 0) {
      if (!s.group || !groupIds.has(s.group)) {
        errors.push(`${workflow}/${s.id}: invalid group "${s.group}"`);
      }
    } else if (s.group !== null && s.group !== undefined) {
      errors.push(`${workflow}/${s.id}: unexpected group "${s.group}" on ungrouped workflow`);
    }

    for (const job of s.jobs || []) {
      if (jobKeys.has(job.key)) {
        errors.push(`${workflow}/${s.id}: duplicate job key "${job.key}"`);
      }
      jobKeys.add(job.key);
    }
  }

  // Validate `after` chain: exactly one null root, no cycles, every section reachable
  const roots = sections.filter((s) => s.after === null || s.after === undefined);
  if (roots.length !== 1) {
    errors.push(`${workflow}: expected exactly 1 root section with after: null, found ${roots.length}`);
  }
  const byId = new Map(sections.map((s) => [s.id, s]));
  for (const s of sections) {
    if (s.after !== null && s.after !== undefined && !byId.has(s.after)) {
      errors.push(`${workflow}/${s.id}: after references unknown section "${s.after}"`);
    }
  }

  // Build ordered list to detect cycles, unreachables, and group contiguity
  const children = new Map();
  for (const s of sections) {
    if (s.after) {
      const list = children.get(s.after) || [];
      list.push(s);
      children.set(s.after, list);
    }
  }
  const ordered = [];
  const visited = new Set();
  const visit = (sec) => {
    if (!sec || visited.has(sec.id)) return;
    visited.add(sec.id);
    ordered.push(sec);
    const next = (children.get(sec.id) || []).slice().sort((a, b) => a.title.localeCompare(b.title));
    next.forEach(visit);
  };
  roots.forEach(visit);
  if (ordered.length !== sections.length) {
    errors.push(`${workflow}: after chain has a cycle or unreachable sections (${ordered.length}/${sections.length})`);
  }

  if (groups.length > 0) {
    const seenGroups = new Set();
    let prevGroup = null;
    for (const s of ordered) {
      if (s.group !== prevGroup) {
        if (seenGroups.has(s.group)) {
          errors.push(`${workflow}/${s.id}: group "${s.group}" is not contiguous in rail order`);
        }
        seenGroups.add(s.group);
        prevGroup = s.group;
      }
    }
  }

  // Validate tokens, inputs, Body/card, attack maps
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
    if (s.group === 'attack-tools' && attackTitles && !attackTitles[s.id]) {
      errors.push(`${workflow}/${s.id}: missing ATTACK_SECTION_TITLES entry`);
    }
    if (s.group === 'attack-tools' && attackLeads && !attackLeads[s.id]) {
      errors.push(`${workflow}/${s.id}: missing ATTACK_SECTION_LEADS entry`);
    }
  }

  // Validate KPIs
  if (kpis.length > 6) {
    errors.push(`${workflow}: kpis has ${kpis.length} pinned tiles, max is 6`);
  }
  for (const tile of [...kpis, ...moreResults]) {
    if (Array.isArray(tile.from)) {
      for (const secId of tile.from) {
        if (!sectionIds.has(secId)) {
          errors.push(`${workflow}: KPI "${tile.kind}" references unknown section "${secId}"`);
        }
      }
    }
  }

  if (errors.length > 0) {
    throw new Error(`validateSections(${workflow}) failed:\n- ${errors.join('\n- ')}`);
  }
  return true;
}

export default validateSections;
