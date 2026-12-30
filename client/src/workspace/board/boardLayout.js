import { TOOL_NAMES } from '../../data/toolNames';
import { WORKFLOW_CARDS, placementsForSection } from '../../data/workflowCards';
import { isMovableScanCard, MOVABLE_SCAN_CARDS } from '../sections/cardRegistry';

export const BOARD_NODE_WIDTH = 228;
export const BOARD_COL_STEP = 284;
export const BOARD_ROW_GAP = 32;
export const BOARD_MARGIN_X = 32;
export const BOARD_MARGIN_Y = 44;
export const MAX_BOARD_CONNECTIONS = 200;
export const MAX_BOARD_COORD = 20000;

export const KIND_LABELS = {
  target: 'Target',
  company_name: 'Company name',
  network_ranges: 'Network ranges',
  root_domains: 'Root domains',
  subdomains: 'Subdomains',
  live_web_servers: 'Live web servers',
  endpoints: 'Endpoints',
  attack_vectors: 'Attack vectors',
  findings: 'Findings',
};

const CARD_BY_ID = new Map(WORKFLOW_CARDS.map((p) => [p.id, p]));
const MOVABLE_BY_ID = new Map(MOVABLE_SCAN_CARDS.map((p) => [p.id, p]));

export function normalizeBoardKind(raw, workflowBase = '') {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return null;
  if (s === 'scope-target' || s === 'target') {
    if (workflowBase === 'company') return 'company_name';
    if (workflowBase === 'wildcard') return 'root_domains';
    if (workflowBase === 'url') return 'live_web_servers';
    return 'target';
  }
  if (s === 'company_name' || s === 'company-name') return 'company_name';
  if (s === 'network_ranges' || s === 'network-ranges') return 'network_ranges';
  if (s === 'root_domains' || s === 'root-domains' || s === 'domains' || s === 'consolidated_root_domains') {
    return 'root_domains';
  }
  if (s === 'subdomains' || s === 'brute_force_results' || s === 'crawl_results') return 'subdomains';
  if (
    s === 'live_web_servers' ||
    s === 'live-web-servers' ||
    s === 'onprem_live_web_servers' ||
    s === 'metadata' ||
    s === 'servers-profiled' ||
    s === 'waf-targets'
  ) {
    return 'live_web_servers';
  }
  if (s === 'endpoints' || s === 'valid_endpoints' || s === 'parameters' || s === 'flows' || s === 'auth-flows' || s === 'access-rules' || s === 'threats') {
    return 'endpoints';
  }
  if (s === 'attack_vectors' || s === 'attack-vectors' || s === 'reflections' || s === 'triage') {
    return 'attack_vectors';
  }
  if (s === 'findings' || s === 'cloud-assets' || s === 'dns-records' || s === 'assets') {
    return 'findings';
  }
  return s;
}

export function kindLabel(kind) {
  if (!kind) return 'Anything';
  return KIND_LABELS[kind] || kind.replace(/[_-]+/g, ' ');
}

export function builtinCardTakesGives(cardKey, workflowBase = '') {
  const p = CARD_BY_ID.get(cardKey);
  if (!p) return { takes: null, gives: null };
  return {
    takes: normalizeBoardKind(p.consumes, workflowBase || p.workflow),
    gives: normalizeBoardKind(p.produces?.kind, workflowBase || p.workflow),
  };
}

/**
 * Returns the ordered visible tools inside a step row for the workflow board.
 * Each entry has: { key, kind: 'builtin'|'moved'|'custom', name, takes, gives, own, removable, toolId?, cardKey?, toolKey?, settings? }
 */
export function resolveStepBoardTools(step, { baseWf, toolById, movedOutSet }) {
  const items = [];
  if (!step) return items;
  const wfBase = baseWf?.workflow || '';
  const stepKind = String(step.kind || '').toLowerCase();

  if (stepKind === '') {
    const offSet = new Set(Array.isArray(step.off_tools) ? step.off_tools : []);
    const movedInSet = new Set(Array.isArray(step.moved_tools) ? step.moved_tools : []);
    const placements = placementsForSection(wfBase, step.id, { includeSteps: false });
    for (const p of placements) {
      if (movedOutSet?.has(p.id) && !movedInSet.has(p.id)) continue;
      if (p.tool && offSet.has(p.tool)) continue;
      const movable = isMovableScanCard(p.id, wfBase);
      const { takes, gives } = builtinCardTakesGives(p.id, wfBase);
      const name = (p.tool && TOOL_NAMES[p.tool]?.name) || p.title || p.name || p.id;
      items.push({
        key: `bi:${p.id}`,
        kind: 'builtin',
        cardKey: p.id,
        toolKey: p.tool || null,
        name,
        what: (p.tool && TOOL_NAMES[p.tool]?.description) || '',
        takes,
        gives,
        own: false,
        movable,
        removable: Boolean(p.tool && p.kind !== 'pipeline'),
      });
    }
  }

  for (const ck of Array.isArray(step.moved_tools) ? step.moved_tools : []) {
    const p = MOVABLE_BY_ID.get(ck);
    if (!p) continue;
    const { takes, gives } = builtinCardTakesGives(ck, wfBase);
    const name = (p.tool && TOOL_NAMES[p.tool]?.name) || p.title || ck;
    items.push({
      key: `mv:${ck}`,
      kind: 'moved',
      cardKey: ck,
      toolKey: p.tool || null,
      name,
      what: (p.tool && TOOL_NAMES[p.tool]?.description) || '',
      takes,
      gives,
      own: false,
      movable: true,
      removable: true,
    });
  }

  const customRefs = stepKind === 'custom'
    ? (Array.isArray(step.tools) ? step.tools : [])
    : stepKind === ''
      ? (Array.isArray(step.own_tools) ? step.own_tools : [])
      : [];

  for (const ref of customRefs) {
    const rec = toolById?.get(ref?.tool_id);
    if (!rec) continue;
    items.push({
      key: `ct:${rec.id}`,
      kind: 'custom',
      toolId: rec.id,
      name: rec.spec?.name || rec.slug || 'Custom tool',
      what: rec.spec?.about || '',
      takes: normalizeBoardKind(rec.spec?.takes, wfBase),
      gives: normalizeBoardKind(rec.spec?.gives, wfBase),
      own: true,
      movable: true,
      removable: true,
      toolRecord: rec,
      settings: ref.settings || {},
    });
  }

  return items;
}

/**
 * Computes normalized { takes, gives[] } for a workflow step on the board.
 */
export function computeStepIO(step, ctx) {
  const wfBase = ctx?.baseWf?.workflow || '';
  const stepKind = String(step?.kind || '').toLowerCase();
  if (stepKind === 'manual' || stepKind === 'workflow') {
    return { takes: null, gives: [] };
  }
  const tools = resolveStepBoardTools(step, ctx);
  const takesSet = new Set();
  const givesSet = new Set();
  for (const t of tools) {
    if (t.takes) takesSet.add(t.takes);
    if (t.gives) givesSet.add(t.gives);
  }
  if (stepKind === '') {
    const baseSec = (ctx?.baseWf?.sections || []).find((s) => s.id === step.id);
    if (baseSec?.needs && takesSet.size === 0) {
      const k = normalizeBoardKind(baseSec.needs, wfBase);
      if (k) takesSet.add(k);
    }
    if (baseSec?.gives) {
      const k = normalizeBoardKind(baseSec.gives, wfBase);
      if (k) givesSet.add(k);
    }
  }
  return {
    takes: takesSet.size > 0 ? [...takesSet][0] : null,
    takesAll: [...takesSet],
    gives: [...givesSet],
  };
}

/**
 * Checks whether a library tool item ({ kind: 'custom'|'builtin', toolId?, cardKey?, takes, gives })
 * can be dropped into targetStep.
 */
export function canToolFitStep(toolItem, targetStep, ctx) {
  if (!toolItem || !targetStep) return { ok: false, reason: 'Select a step first.' };
  const stepKind = String(targetStep.kind || '').toLowerCase();
  if (stepKind === 'manual' || stepKind === 'workflow') {
    return { ok: false, reason: 'Tools can only be added to scan or custom steps.' };
  }

  const existing = resolveStepBoardTools(targetStep, ctx);
  if (toolItem.kind === 'custom') {
    if (existing.some((t) => t.kind === 'custom' && t.toolId === toolItem.toolId)) {
      return { ok: false, reason: `${toolItem.name} is already in ${targetStep.title}.` };
    }
  } else if (toolItem.kind === 'builtin') {
    if (existing.some((t) => t.cardKey === toolItem.cardKey)) {
      return { ok: false, reason: `${toolItem.name} is already in ${targetStep.title}.` };
    }
  }

  const stepIO = computeStepIO(targetStep, ctx);
  if (stepIO.takes && toolItem.takes && stepIO.takes !== toolItem.takes) {
    return {
      ok: false,
      reason: `${toolItem.name} takes ${kindLabel(toolItem.takes)}, but ${targetStep.title} takes ${kindLabel(stepIO.takes)}.`,
    };
  }
  return { ok: true, reason: '' };
}

/**
 * Returns every directed edge { from, to, via: 'parent'|'after' } across enabled steps.
 */
export function collectBoardEdges(steps = []) {
  const byId = new Set(steps.map((s) => s.id));
  const edges = [];
  const seen = new Set();
  for (const st of steps) {
    if (st.parent && byId.has(st.parent) && st.parent !== st.id) {
      const k = `${st.parent}>${st.id}`;
      if (!seen.has(k)) {
        seen.add(k);
        edges.push({ from: st.parent, to: st.id, via: 'parent' });
      }
    }
    for (const a of st.after || []) {
      if (a && byId.has(a) && a !== st.id) {
        const k = `${a}>${st.id}`;
        if (!seen.has(k)) {
          seen.add(k);
          edges.push({ from: a, to: st.id, via: 'after' });
        }
      }
    }
  }
  return edges;
}

/**
 * Returns true if adding edge fromId -> toId would create a cycle in parent + after combined.
 */
export function wouldCreateCycle(steps, fromId, toId) {
  if (fromId === toId) return true;
  const edges = collectBoardEdges(steps);
  const adj = new Map();
  for (const e of edges) {
    if (!adj.has(e.from)) adj.set(e.from, []);
    adj.get(e.from).push(e.to);
  }
  // Check if fromId is reachable starting from toId.
  const stack = [toId];
  const visited = new Set();
  while (stack.length > 0) {
    const cur = stack.pop();
    if (cur === fromId) return true;
    if (visited.has(cur)) continue;
    visited.add(cur);
    for (const nxt of adj.get(cur) || []) {
      stack.push(nxt);
    }
  }
  return false;
}

/**
 * Checks whether a directed line fromStep -> toStep is allowed (compatible kinds, acyclic, <=200 lines).
 */
export function canConnectSteps(fromStep, toStep, allEnabledSteps, ctx) {
  if (!fromStep || !toStep || fromStep.id === toStep.id) {
    return { ok: false, reason: 'Pick two different steps.' };
  }
  const edges = collectBoardEdges(allEnabledSteps);
  if (edges.some((e) => e.from === fromStep.id && e.to === toStep.id)) {
    return { ok: false, reason: `${fromStep.title} already feeds ${toStep.title}.` };
  }
  if (edges.length >= MAX_BOARD_CONNECTIONS) {
    return { ok: false, reason: `Limit is ${MAX_BOARD_CONNECTIONS} connections.` };
  }
  if (wouldCreateCycle(allEnabledSteps, fromStep.id, toStep.id)) {
    return { ok: false, reason: 'Those steps would wait for each other.' };
  }

  const fromIO = computeStepIO(fromStep, ctx);
  const toIO = computeStepIO(toStep, ctx);
  if (toIO.takes && fromIO.gives.length > 0 && !fromIO.gives.includes(toIO.takes)) {
    return {
      ok: false,
      reason: `${toStep.title} takes ${kindLabel(toIO.takes)}, and ${fromStep.title} gives ${fromIO.gives.map(kindLabel).join(', ')}.`,
    };
  }
  return { ok: true, reason: '' };
}

function parentChainDepth(stepsById, id) {
  let depth = 1;
  let curr = id;
  const seen = new Set([curr]);
  while (curr && stepsById.has(curr)) {
    const p = stepsById.get(curr).parent;
    if (!p || !stepsById.has(p) || seen.has(p)) break;
    seen.add(p);
    depth += 1;
    curr = p;
  }
  return depth;
}

function maxParentSubtreeHeight(steps, rootId) {
  const children = new Map();
  for (const s of steps) {
    if (s.parent) {
      if (!children.has(s.parent)) children.set(s.parent, []);
      children.get(s.parent).push(s.id);
    }
  }
  const walk = (id, seen = new Set()) => {
    if (seen.has(id)) return 1;
    seen.add(id);
    let best = 1;
    for (const c of children.get(id) || []) {
      best = Math.max(best, 1 + walk(c, seen));
    }
    return best;
  };
  return walk(rootId);
}

function collectParentSubtreeSet(rows, rootId) {
  const out = new Set([rootId]);
  let grew = true;
  while (grew) {
    grew = false;
    for (const r of rows) {
      if (r.enabled && r.parent && out.has(r.parent) && !out.has(r.id)) {
        out.add(r.id);
        grew = true;
      }
    }
  }
  return out;
}

/**
 * Ensures childId (and its parent-descendants) appear after parentId in rows,
 * preserving the server invariant that every parent precedes its children in steps[].
 */
function ensureChildAfterParent(rows, parentId, childId) {
  const parentIdx = rows.findIndex((r) => r.id === parentId);
  const childIdx = rows.findIndex((r) => r.id === childId);
  if (parentIdx < 0 || childIdx < 0 || parentIdx < childIdx) return rows;

  const moving = collectParentSubtreeSet(rows, childId);
  const block = rows.filter((r) => moving.has(r.id));
  const rest = rows.filter((r) => !moving.has(r.id));
  const parentSub = collectParentSubtreeSet(rest, parentId);
  let insertAfter = -1;
  for (let i = 0; i < rest.length; i += 1) {
    if (parentSub.has(rest[i].id)) insertAfter = i;
  }
  if (insertAfter < 0) return [...rest, ...block];
  return [...rest.slice(0, insertAfter + 1), ...block, ...rest.slice(insertAfter + 1)];
}

/**
 * Adds a directed connection fromId -> toId to rows.
 * Rules (BUILD.md section 8):
 * - parent stays the first line coming in, so sidebar, numbering and addresses don't change.
 * - Further lines go into after.
 * - If setting parent would make any parent chain deeper than 3, put the line into after instead.
 */
export function addConnectionToRows(rows, fromId, toId) {
  const enabled = rows.filter((r) => r.enabled);
  const byId = new Map(enabled.map((s) => [s.id, s]));
  const target = byId.get(toId);
  if (!target || !byId.has(fromId)) return rows;

  const canUseParent =
    !target.parent &&
    parentChainDepth(byId, fromId) + maxParentSubtreeHeight(enabled, toId) <= 3;

  const updated = rows.map((r) => {
    if (r.id !== toId) return r;
    if (canUseParent) {
      const nextAfter = (r.after || []).filter((a) => a !== fromId);
      return { ...r, parent: fromId, after: nextAfter };
    }
    const prevAfter = Array.isArray(r.after) ? r.after : [];
    if (r.parent === fromId || prevAfter.includes(fromId)) return r;
    return { ...r, after: [...prevAfter, fromId] };
  });
  return canUseParent ? ensureChildAfterParent(updated, fromId, toId) : updated;
}

/**
 * Removes directed connection fromId -> toId from rows.
 * If removing parent and after has an upstream step that fits depth <= 3, promotes it to parent.
 */
export function removeConnectionFromRows(rows, fromId, toId) {
  const enabled = rows.filter((r) => r.enabled);
  const byId = new Map(enabled.map((s) => [s.id, s]));
  let promotedParent = null;
  const updated = rows.map((r) => {
    if (r.id !== toId) return r;
    if (r.parent === fromId) {
      const remAfter = (r.after || []).filter((a) => a !== fromId);
      // Promote first remaining incoming line to parent if depth <= 3.
      const subH = maxParentSubtreeHeight(enabled, toId);
      const promoIdx = remAfter.findIndex((cand) => parentChainDepth(byId, cand) + subH <= 3);
      if (promoIdx >= 0) {
        const promo = remAfter[promoIdx];
        promotedParent = promo;
        const rest = remAfter.filter((_, idx) => idx !== promoIdx);
        return { ...r, parent: promo, after: rest };
      }
      return { ...r, parent: null, after: remAfter };
    }
    return { ...r, after: (r.after || []).filter((a) => a !== fromId) };
  });
  return promotedParent ? ensureChildAfterParent(updated, promotedParent, toId) : updated;
}

/**
 * Estimates node pixel height from its tool count so Tidy up leaves zero overlaps.
 */
export function estimateStepHeight(step, toolCount = 1) {
  return 162 + Math.max(toolCount, 1) * 36;
}

/**
 * Checks whether every enabled step already has saved finite x and y coordinates.
 */
export function hasSavedBoardPositions(steps = []) {
  if (!Array.isArray(steps) || steps.length === 0) return true;
  return steps.every(
    (s) => typeof s.x === 'number' && Number.isFinite(s.x) && typeof s.y === 'number' && Number.isFinite(s.y)
  );
}

/**
 * Own-code "Tidy up" layout (BUILD.md section 8, no layout package):
 * - Columns by longest directed path from start steps (over parent + after combined).
 * - No overlaps between any nodes.
 * - Intermediate columns reserve top clearance so long-span wires pass above intermediate steps
 *   rather than running behind them.
 * Returns a Map<stepId, { x, y }>.
 */
export function computeTidyLayout(steps = [], toolCountById = new Map()) {
  const positions = new Map();
  if (!Array.isArray(steps) || steps.length === 0) return positions;

  const edges = collectBoardEdges(steps);
  const idList = steps.map((s) => s.id);
  const idSet = new Set(idList);
  const adj = new Map(idList.map((id) => [id, []]));
  const inDeg = new Map(idList.map((id) => [id, 0]));

  for (const e of edges) {
    if (!idSet.has(e.from) || !idSet.has(e.to)) continue;
    adj.get(e.from).push(e.to);
    inDeg.set(e.to, (inDeg.get(e.to) || 0) + 1);
  }

  // Topological order + longest-path column assignment.
  const col = new Map(idList.map((id) => [id, 0]));
  const q = idList.filter((id) => inDeg.get(id) === 0);
  const topoOrder = [];
  while (q.length > 0) {
    const u = q.shift();
    topoOrder.push(u);
    const cu = col.get(u) || 0;
    for (const v of adj.get(u) || []) {
      if (cu + 1 > (col.get(v) || 0)) {
        col.set(v, cu + 1);
      }
      const nextDeg = inDeg.get(v) - 1;
      inDeg.set(v, nextDeg);
      if (nextDeg === 0) q.push(v);
    }
  }
  for (const id of idList) {
    if (!topoOrder.includes(id)) topoOrder.push(id);
  }

  const heightOf = (id) => {
    const st = steps.find((s) => s.id === id);
    return estimateStepHeight(st, toolCountById.get(id) ?? 1);
  };

  // Group nodes by column, preserving relative original order for stability.
  const orderIdx = new Map(idList.map((id, i) => [id, i]));
  const maxCol = Math.max(0, ...col.values());
  const byCol = Array.from({ length: maxCol + 1 }, () => []);
  for (const id of idList) {
    byCol[col.get(id) || 0].push(id);
  }
  for (const list of byCol) {
    list.sort((a, b) => (orderIdx.get(a) ?? 0) - (orderIdx.get(b) ?? 0));
  }

  // Compute top clearance for intermediate columns crossed by skip-column edges so lines never pass behind steps.
  const colStartY = new Array(maxCol + 1).fill(BOARD_MARGIN_Y);
  const tempY = new Map();
  for (let c = 0; c <= maxCol; c += 1) {
    let y = colStartY[c];
    for (const id of byCol[c]) {
      tempY.set(id, y);
      y += heightOf(id) + BOARD_ROW_GAP;
    }
    // Any edge starting in column c that skips over columns c+1 .. col[to]-1 reserves a corridor above those columns.
    for (const e of edges) {
      if (col.get(e.from) !== c) continue;
      const destCol = col.get(e.to) || 0;
      if (destCol <= c + 1) continue;
      const srcBottom = (tempY.get(e.from) ?? BOARD_MARGIN_Y) + heightOf(e.from) + BOARD_ROW_GAP;
      for (let mid = c + 1; mid < destCol; mid += 1) {
        if (srcBottom > colStartY[mid]) {
          colStartY[mid] = srcBottom;
        }
      }
    }
  }

  // Final pass placing every node cleanly without overlap and clamped within [-19000, 19000].
  for (let c = 0; c <= maxCol; c += 1) {
    let y = colStartY[c];
    const x = Math.min(19000, BOARD_MARGIN_X + c * BOARD_COL_STEP);
    for (const id of byCol[c]) {
      positions.set(id, {
        x: Math.round(x),
        y: Math.round(Math.min(19000, y)),
      });
      y += heightOf(id) + BOARD_ROW_GAP;
    }
  }

  return positions;
}

/**
 * Returns a clean new-node drop position that avoids overlapping existing steps.
 */
export function nextFreeBoardPosition(steps = [], posById = new Map()) {
  let maxX = BOARD_MARGIN_X;
  let yAtMax = BOARD_MARGIN_Y;
  for (const s of steps) {
    const p = posById.get(s.id) || (typeof s.x === 'number' ? { x: s.x, y: s.y } : null);
    if (!p) continue;
    if (p.x > maxX) {
      maxX = p.x;
      yAtMax = p.y;
    }
  }
  return {
    x: Math.min(19000, Math.round(maxX + (steps.length > 0 ? BOARD_COL_STEP : 0))),
    y: Math.min(19000, Math.round(yAtMax)),
  };
}
