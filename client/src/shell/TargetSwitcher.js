import React, { useEffect, useId, useMemo, useRef, useState } from 'react';
import { TARGET_TYPES, targetTypeById } from '../data/targetTypes';
import { formatCount, matchesQuery } from '../utils/formatters';
import { TreeGuides } from '../components/ui';
import { computeTreeGuides } from '../workspace/sections/derive';
import { useOptionalTargetProgress } from '../workspace/useTargetProgress';

const CHILD_PREVIEW_CAP = 2;

function compareTargetNames(a, b) {
  return String(a.scope_target).localeCompare(String(b.scope_target), undefined, { numeric: true });
}

/** Targets grouped by type, in type order, then by name. Unknown types go last. */
export function groupTargets(targets, query = '') {
  const order = new Map(TARGET_TYPES.map((rec, i) => [rec.id, i]));
  const groups = new Map();
  for (const t of targets || []) {
    if (!matchesQuery(`${t.scope_target} ${t.type}`, query)) continue;
    if (!groups.has(t.type)) groups.set(t.type, []);
    groups.get(t.type).push(t);
  }
  return [...groups.entries()]
    .sort(([a], [b]) => (order.get(a) ?? order.size) - (order.get(b) ?? order.size))
    .map(([type, list]) => ({
      type,
      label: targetTypeById(type)?.label || type,
      targets: list.sort(compareTargetNames),
    }));
}

/**
 * Builds an indented hierarchy (up to 3 levels) from targets that carry parent_id.
 * Filtering keeps every ancestor of a matching child visible so context is preserved.
 */
export function buildTargetTreeRows(targets, query = '', expandedParents = {}, activeTargetId = null) {
  const all = Array.isArray(targets) ? targets : [];
  const byId = new Map(all.map((t) => [t.id, t]));
  const childrenMap = new Map();
  const order = new Map(TARGET_TYPES.map((rec, i) => [rec.id, i]));

  const validParentOf = (t) => {
    if (!t?.parent_id || t.parent_id === t.id || !byId.has(t.parent_id)) return null;
    // Cap nesting at 3 levels (depth 0, 1, 2) and break any cycle
    const seen = new Set([t.id]);
    let depth = 0;
    let curr = t.parent_id;
    while (curr && byId.has(curr)) {
      if (seen.has(curr)) return null;
      seen.add(curr);
      depth += 1;
      if (depth > 2) return null;
      curr = byId.get(curr).parent_id;
    }
    return t.parent_id;
  };

  const roots = [];
  for (const t of all) {
    const pid = validParentOf(t);
    if (pid) {
      if (!childrenMap.has(pid)) childrenMap.set(pid, []);
      childrenMap.get(pid).push(t);
    } else {
      roots.push(t);
    }
  }

  for (const list of childrenMap.values()) {
    list.sort((a, b) => {
      const oa = order.get(a.type) ?? order.size;
      const ob = order.get(b.type) ?? order.size;
      if (oa !== ob) return oa - ob;
      return compareTargetNames(a, b);
    });
  }
  roots.sort((a, b) => {
    const oa = order.get(a.type) ?? order.size;
    const ob = order.get(b.type) ?? order.size;
    if (oa !== ob) return oa - ob;
    return compareTargetNames(a, b);
  });

  const q = String(query || '').trim();
  const isFiltering = q.length > 0;
  const visibleIds = new Set();

  if (isFiltering) {
    const visitMatch = (t) => {
      const selfMatches = matchesQuery(`${t.scope_target} ${t.type}`, q);
      let anyChildMatches = false;
      for (const ch of childrenMap.get(t.id) || []) {
        if (visitMatch(ch)) anyChildMatches = true;
      }
      if (selfMatches || anyChildMatches) {
        visibleIds.add(t.id);
        return true;
      }
      return false;
    };
    for (const r of roots) visitMatch(r);
  }

  const containsActive = (t) => {
    if (!activeTargetId) return false;
    if (t.id === activeTargetId) return true;
    return (childrenMap.get(t.id) || []).some(containsActive);
  };

  const rows = [];
  const walk = (t, parentId, depth) => {
    if (isFiltering && !visibleIds.has(t.id)) return;
    const kids = (childrenMap.get(t.id) || []).filter((c) => !isFiltering || visibleIds.has(c.id));
    rows.push({
      kind: 'target',
      id: t.id,
      parent: parentId,
      depth,
      target: t,
      childCount: kids.length,
    });
    if (kids.length === 0) return;

    const forceExpanded = isFiltering || Boolean(expandedParents[t.id]) || kids.slice(CHILD_PREVIEW_CAP).some(containsActive);
    const shownKids = forceExpanded ? kids : kids.slice(0, CHILD_PREVIEW_CAP);
    for (const ch of shownKids) {
      walk(ch, t.id, depth + 1);
    }
    if (!forceExpanded && kids.length > CHILD_PREVIEW_CAP) {
      const hidden = kids.slice(CHILD_PREVIEW_CAP);
      const allWildcards = hidden.every((k) => k.type === 'Wildcard');
      const allUrls = hidden.every((k) => k.type === 'URL');
      const noun = allWildcards
        ? (hidden.length === 1 ? 'wildcard' : 'wildcards')
        : allUrls
          ? (hidden.length === 1 ? 'URL' : 'URLs')
          : (hidden.length === 1 ? 'target' : 'targets');
      rows.push({
        kind: 'more',
        id: `__more__:${t.id}`,
        parent: t.id,
        parentId: t.id,
        label: `${hidden.length} more ${noun}`,
      });
    }
  };

  for (const r of roots) {
    walk(r, null, 0);
  }

  const guideMap = computeTreeGuides(rows);
  return { rows, guideMap };
}

/**
 * The scope target switcher in the target bar: a dropdown with a filter and every target, and a
 * link to the full Scope targets page at the bottom. Shows children indented under their parent
 * company/wildcard when parent_id links exist.
 */
export default function TargetSwitcher({
  activeTarget,
  scopeTargets = [],
  targetProgress = null,
  onSelect,
  disabledReason = '',
  manageHref = '#/targets',
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [activeId, setActiveId] = useState(null);
  const [expandedParents, setExpandedParents] = useState({});
  const [fetchedChangesById, setFetchedChangesById] = useState({});
  const rootRef = useRef(null);
  const triggerRef = useRef(null);
  const inputRef = useRef(null);
  const listRef = useRef(null);
  const baseId = useId();
  const optionId = (id) => `${baseId}-opt-${id}`;
  const progressCtx = useOptionalTargetProgress();

  const knownChangesById = useMemo(() => {
    const map = new Map();
    for (const [tid, ch] of Object.entries(fetchedChangesById || {})) {
      const total = (Number(ch?.new) || 0) + (Number(ch?.back) || 0);
      if (total > 0) map.set(tid, total);
    }
    const addProg = (prog) => {
      if (!prog?.target_id || !prog.changes) return;
      const total = (Number(prog.changes.new) || 0) + (Number(prog.changes.back) || 0);
      if (total > 0) map.set(prog.target_id, total);
    };
    addProg(targetProgress);
    addProg(progressCtx?.progress);
    for (const prog of Object.values(progressCtx?.childProgressMap || {})) {
      addProg(prog);
    }
    return map;
  }, [fetchedChangesById, targetProgress, progressCtx]);

  const knownPercentById = useMemo(() => {
    const map = new Map();
    if (targetProgress?.target_id && typeof targetProgress.percent === 'number') {
      map.set(targetProgress.target_id, targetProgress.percent);
    }
    if (progressCtx?.progress?.target_id && typeof progressCtx.progress.percent === 'number') {
      map.set(progressCtx.progress.target_id, progressCtx.progress.percent);
    }
    for (const [tid, prog] of Object.entries(progressCtx?.childProgressMap || {})) {
      if (prog && typeof prog.percent === 'number') map.set(tid, prog.percent);
    }
    for (const list of Object.values(progressCtx?.sectionChildrenMap || {})) {
      if (!Array.isArray(list)) continue;
      for (const ch of list) {
        if (ch?.target_id && typeof ch.percent === 'number' && !map.has(ch.target_id)) {
          map.set(ch.target_id, ch.percent);
        }
      }
    }
    return map;
  }, [targetProgress, progressCtx]);

  const hasHierarchy = useMemo(() => {
    const idSet = new Set((scopeTargets || []).map((t) => t.id));
    return (scopeTargets || []).some((t) => t.parent_id && t.parent_id !== t.id && idSet.has(t.parent_id));
  }, [scopeTargets]);

  const groups = useMemo(
    () => (hasHierarchy ? [] : groupTargets(scopeTargets, query)),
    [hasHierarchy, scopeTargets, query]
  );

  const treeData = useMemo(
    () => (hasHierarchy ? buildTargetTreeRows(scopeTargets, query, expandedParents, activeTarget?.id) : { rows: [], guideMap: new Map() }),
    [hasHierarchy, scopeTargets, query, expandedParents, activeTarget?.id]
  );

  const flat = useMemo(
    () => (hasHierarchy ? treeData.rows.filter((r) => r.kind === 'target').map((r) => r.target) : groups.flatMap((g) => g.targets)),
    [hasHierarchy, treeData.rows, groups]
  );

  const locked = Boolean(disabledReason);
  const typeTag = targetTypeById(activeTarget.type)?.tag || activeTarget.type;

  const show = () => {
    setQuery('');
    setActiveId(activeTarget.id);
    setOpen(true);
  };
  const hide = ({ refocus = false } = {}) => {
    setOpen(false);
    if (refocus) triggerRef.current?.focus();
  };

  useEffect(() => {
    if (!open) return undefined;
    inputRef.current?.focus();
    const onPointerDown = (e) => {
      if (!rootRef.current?.contains(e.target)) setOpen(false);
    };
    document.addEventListener('pointerdown', onPointerDown);
    if (typeof fetch === 'function') {
      fetch('/api/scope-target-metrics')
        .then((res) => (res && res.ok ? res.json() : null))
        .then((data) => {
          if (data?.changes && typeof data.changes === 'object') {
            setFetchedChangesById(data.changes);
          }
        })
        .catch(() => {});
    }
    return () => document.removeEventListener('pointerdown', onPointerDown);
  }, [open]);

  // The highlighted row stays inside the filtered list and in view.
  useEffect(() => {
    if (!open) return;
    if (!flat.some((t) => t.id === activeId)) {
      setActiveId(flat[0]?.id ?? null);
      return;
    }
    listRef.current
      ?.querySelector('[data-highlighted="true"]')
      ?.scrollIntoView?.({ block: 'nearest' });
  }, [open, flat, activeId]);

  const choose = (target) => {
    if (!target || locked) return;
    hide({ refocus: true });
    onSelect?.(target);
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      hide({ refocus: true });
    }
  };

  const handleInputKeyDown = (e) => {
    const idx = flat.findIndex((t) => t.id === activeId);
    if (e.key === 'Enter') {
      e.preventDefault();
      choose(flat[idx]);
    } else if (flat.length > 0 && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
      e.preventDefault();
      const step = e.key === 'ArrowDown' ? 1 : -1;
      setActiveId(flat[(idx + step + flat.length) % flat.length].id);
    }
  };

  return (
    <div
      ref={rootRef}
      className="af-menu-anchor af-target-picker"
      onKeyDown={open ? handleKeyDown : undefined}
      onBlur={(e) => {
        if (open && e.relatedTarget && !rootRef.current?.contains(e.relatedTarget)) setOpen(false);
      }}
    >
      <button
        ref={triggerRef}
        type="button"
        className="af-target-switch"
        aria-label={`Switch scope target, current ${activeTarget.scope_target}`}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={open ? `${baseId}-panel` : undefined}
        title={activeTarget.scope_target}
        onClick={() => (open ? hide() : show())}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown' && !open) {
            e.preventDefault();
            show();
          }
        }}
      >
        <span className="af-type-tag">{typeTag}</span>
        <span className="af-target-switch-name">{activeTarget.scope_target}</span>
        {targetProgress && targetProgress.target_id === activeTarget.id && typeof targetProgress.percent === 'number' && (
          <span className="af-target-pct">{`${targetProgress.percent}%`}</span>
        )}
        {knownChangesById.has(activeTarget.id) && (
          <span className="af-fresh-pill">{`${formatCount(knownChangesById.get(activeTarget.id))} new`}</span>
        )}
        <i
          className={`bi ${open ? 'bi-chevron-up' : 'bi-chevron-down'} af-target-switch-chev`}
          aria-hidden="true"
        />
      </button>

      {open && (
        <div
          id={`${baseId}-panel`}
          className={`af-menu-panel af-menu-panel--left af-target-menu${hasHierarchy ? ' af-target-menu--tree' : ''}`}
          role="dialog"
          aria-label="Switch scope target"
        >
          {locked && <p className="af-target-menu-note">{disabledReason}</p>}

          <div className="af-target-menu-find">
            <i className="bi bi-search af-targets-search-ico" aria-hidden="true" />
            <input
              ref={inputRef}
              type="search"
              className="af-input af-targets-search-input"
              role="combobox"
              aria-label="Filter scope targets"
              aria-expanded="true"
              aria-autocomplete="list"
              aria-controls={`${baseId}-list`}
              aria-activedescendant={activeId ? optionId(activeId) : undefined}
              placeholder="Filter targets"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={handleInputKeyDown}
            />
          </div>

          <div
            ref={listRef}
            id={`${baseId}-list`}
            className="af-target-menu-list"
            role="listbox"
            aria-label="Scope targets"
          >
            {hasHierarchy ? (
              treeData.rows.map((row) => {
                const guides = treeData.guideMap.get(row.id)?.guides || [];
                if (row.kind === 'more') {
                  return (
                    <button
                      key={row.id}
                      type="button"
                      className="af-menu-item af-target-option af-target-option--more"
                      onClick={() =>
                        setExpandedParents((prev) => ({ ...prev, [row.parentId]: true }))
                      }
                    >
                      <TreeGuides guides={guides} />
                      <span className="af-target-option-name">{row.label}</span>
                      <span className="af-target-option-sub">Show</span>
                    </button>
                  );
                }

                const t = row.target;
                const current = t.id === activeTarget.id;
                const typeLabel = targetTypeById(t.type)?.tag || t.type;
                return (
                  <div
                    key={t.id}
                    id={optionId(t.id)}
                    role="option"
                    aria-selected={current}
                    aria-disabled={locked || undefined}
                    data-highlighted={t.id === activeId}
                    data-depth={row.depth}
                    className={`af-menu-item af-target-option af-target-option--tree${current ? ' is-current' : ''}`}
                    title={t.scope_target}
                    onMouseMove={() => t.id !== activeId && setActiveId(t.id)}
                    onClick={() => choose(t)}
                  >
                    <TreeGuides guides={guides} stem={Boolean(treeData.guideMap.get(row.id)?.hasChildren)} />
                    <span className="af-target-option-stack">
                      <span className="af-target-option-name">{t.scope_target}</span>
                      <span className="af-target-option-sub">{typeLabel}</span>
                    </span>
                    {knownPercentById.has(t.id) && (
                      <span className="af-target-pct">{`${knownPercentById.get(t.id)}%`}</span>
                    )}
                    {knownChangesById.has(t.id) && (
                      <span className="af-fresh-pill">{`${formatCount(knownChangesById.get(t.id))} new`}</span>
                    )}
                    {current && <i className="bi bi-check2" aria-hidden="true" />}
                  </div>
                );
              })
            ) : (
              groups.map((g) => (
                <div key={g.type} role="group" aria-label={g.label}>
                  <div className="af-menu-cap" aria-hidden="true">{g.label}</div>
                  {g.targets.map((t) => {
                    const current = t.id === activeTarget.id;
                    return (
                      <div
                        key={t.id}
                        id={optionId(t.id)}
                        role="option"
                        aria-selected={current}
                        aria-disabled={locked || undefined}
                        data-highlighted={t.id === activeId}
                        className="af-menu-item af-target-option"
                        title={t.scope_target}
                        onMouseMove={() => t.id !== activeId && setActiveId(t.id)}
                        onClick={() => choose(t)}
                      >
                        <span className="af-target-option-name">{t.scope_target}</span>
                        {knownPercentById.has(t.id) && (
                          <span className="af-target-pct">{`${knownPercentById.get(t.id)}%`}</span>
                        )}
                        {knownChangesById.has(t.id) && (
                          <span className="af-fresh-pill">{`${formatCount(knownChangesById.get(t.id))} new`}</span>
                        )}
                        {current && <i className="bi bi-check2" aria-hidden="true" />}
                      </div>
                    );
                  })}
                </div>
              ))
            )}
            {flat.length === 0 && (
              <p className="af-target-menu-empty">No scope target matches this filter.</p>
            )}
          </div>

          <a className="af-menu-item af-target-menu-manage" href={manageHref} onClick={() => hide()}>
            <i className="bi bi-list-ul" aria-hidden="true" />
            <span className="af-menu-item-label">Manage scope targets</span>
            <span className="af-target-menu-count">{formatCount(scopeTargets.length)}</span>
          </a>
        </div>
      )}
    </div>
  );
}
