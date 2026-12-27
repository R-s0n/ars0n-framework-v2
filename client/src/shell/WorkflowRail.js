import React, { useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { Button, TreeGuides } from '../components/ui';
import ResizeHandle from './ResizeHandle';
import { useScanStoreContext } from '../scan/ScanStateProvider';
import { AUTO_SCAN_STEP_SECTION } from '../utils/autoScanConstants';
import { formatCount } from '../utils/formatters';
import { dataKeyMeta } from '../workspace/sections/dataKeys';
import {
  computeDisplayIndexMap,
  computeTreeGuides,
  descendantIdsOf,
  directChildrenOf,
  headlineOf,
  isChosen,
  orderSections,
  toolPlacements,
} from '../workspace/sections/derive';

const noopSubscribe = () => () => {};
const FOLD_THRESHOLD = 4;

function useStoreVersion(store) {
  return useSyncExternalStore(
    store ? store.subscribe : noopSubscribe,
    () => (store ? store.getVersion() : 0),
    () => 0
  );
}

function getResponsiveMode() {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return 'expanded';
  }
  if (window.matchMedia('(min-width: 1280px)').matches) return 'expanded';
  if (window.matchMedia('(min-width: 960px)').matches) return 'collapsed';
  return 'strip';
}

function useRailMode() {
  const [mode, setMode] = useState(getResponsiveMode);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return undefined;
    }
    const mqWide = window.matchMedia('(min-width: 1280px)');
    const mqMed = window.matchMedia('(min-width: 960px)');
    const update = () => setMode(getResponsiveMode());

    const add = (mq) => {
      if (typeof mq.addEventListener === 'function') mq.addEventListener('change', update);
      else if (typeof mq.addListener === 'function') mq.addListener(update);
    };
    const remove = (mq) => {
      if (typeof mq.removeEventListener === 'function') mq.removeEventListener('change', update);
      else if (typeof mq.removeListener === 'function') mq.removeListener(update);
    };

    add(mqWide);
    add(mqMed);
    return () => {
      remove(mqWide);
      remove(mqMed);
    };
  }, []);

  return mode;
}

function storageKeyForFolds(workflowKey) {
  return `ars0n.workspace.railFolds.${workflowKey}`;
}

function readStoredFolds(workflowKey) {
  if (!workflowKey) return {};
  try {
    const raw = window.localStorage.getItem(storageKeyForFolds(workflowKey));
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function writeStoredFolds(workflowKey, map) {
  if (!workflowKey) return;
  try {
    window.localStorage.setItem(storageKeyForFolds(workflowKey), JSON.stringify(map));
  } catch {
    // ignore storage errors
  }
}

function matchesWordStart(title, rawQuery) {
  const q = String(rawQuery || '').trim().toLowerCase();
  if (!q) return true;
  const words = String(title || '')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  return words.some((w) => w.startsWith(q));
}

function isAutoScanLive(autoScan) {
  const st = autoScan?.status;
  return st === 'running' || st === 'pausing' || st === 'paused' || st === 'resuming' || st === 'cancelling';
}

function computeSectionMarkers(section, workflow, ws, store, { needsSetupTools = null, isTurnedOff = null } = {}) {
  const wfKey = workflow.workflow;
  const sectionKey = `${wfKey}/${section.id}`;
  const offCheck = (k) => (typeof isTurnedOff === 'function' && Boolean(isTurnedOff(k)));

  let running = false;
  let failed = 0;

  const routedJobs = [];
  for (const s of workflow.sections || []) {
    for (const job of s.jobs || []) {
      const targetSecId = typeof job.sectionFor === 'function' ? job.sectionFor(ws || {}) : s.id;
      if (targetSecId === section.id) {
        routedJobs.push(job);
      }
    }
  }

  for (const job of routedJobs) {
    if (offCheck(job.key)) continue;
    if (section.offTools?.has(job.key) && !store?.get(job.key)?.isLive) continue;
    if (typeof job.busy === 'function') {
      if (job.busy(ws || {})) running = true;
      continue;
    }
    if (store) {
      const snap = store.get(job.key);
      if (snap) {
        const snapSec = snap.sectionKey;
        const matchesRound = !snapSec || snapSec === sectionKey || !job.sectionFor;
        if (matchesRound) {
          if (snap.isLive) running = true;
          else if (snap.status === 'failed') failed += 1;
        }
      }
    }
  }

  if (wfKey === 'wildcard' && ws?.autoScan && isAutoScanLive(ws.autoScan)) {
    const activeStepSection = AUTO_SCAN_STEP_SECTION[ws.autoScan.currentStep];
    if (activeStepSection === section.id) {
      running = true;
    }
  }

  let needsSetupChosen = 0;
  const setupSet = needsSetupTools || ws?.needsSetupTools || null;
  if (setupSet && setupSet.size > 0) {
    const placements = toolPlacements(section);
    for (const p of placements) {
      if (!p.tool || offCheck(p.tool)) continue;
      if (!setupSet.has(p.tool)) continue;
      const snap = store ? store.get(p.tool) : null;
      if (isChosen(p, ws || {}, snap)) {
        needsSetupChosen += 1;
      }
    }
  }

  return { running, failed, needsSetupChosen };
}

function WorkflowBranchIcon() {
  return (
    <svg className="af-rail-wf-ico" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="4" cy="3.5" r="1.75" />
      <circle cx="4" cy="12.5" r="1.75" />
      <circle cx="12" cy="8" r="1.75" />
      <path d="M4 5.25v5.5M5.75 3.5h2.5a2 2 0 0 1 2 2v.75" />
    </svg>
  );
}

/**
 * Sticky, independently scrolling tree section rail with guide lines, locks,
 * long-branch folding, "Find a section", and 3 responsive modes.
 */
export default function WorkflowRail({
  workflow,
  sectionId = 'overview',
  ws = {},
  onNavigate = null,
  needsSetupTools = null,
  isTurnedOff = null,
  lockedSections = null,
  freshlyUnlocked = null,
  railPath = null,
  childTargetsBySection = null,
  onSelectChildTarget = null,
  hrefForSection = null,
  resizeHandleProps = null,
}) {
  const store = useScanStoreContext();
  const storeVersion = useStoreVersion(store);
  const mode = useRailMode();
  const [query, setQuery] = useState('');
  const [storedFolds, setStoredFolds] = useState(() => readStoredFolds(workflow?.workflow));
  const currentItemRef = useRef(null);
  const findInputRef = useRef(null);
  const lastWorkflowRef = useRef(workflow?.workflow);

  const wfKey = workflow?.workflow || '';
  const orderedSections = useMemo(
    () => (workflow ? orderSections(workflow.sections || []) : []),
    [workflow]
  );
  const indexMap = useMemo(() => computeDisplayIndexMap(orderedSections), [orderedSections]);
  const showFind = mode === 'expanded' && orderedSections.length > 15;
  const trimmedQuery = query.trim();
  const isFiltering = showFind && trimmedQuery.length > 0;

  useEffect(() => {
    if (lastWorkflowRef.current !== wfKey) {
      lastWorkflowRef.current = wfKey;
      setStoredFolds(readStoredFolds(wfKey));
      setQuery('');
    }
  }, [wfKey]);

  // Identify foldable parent sections (> 4 direct children unless keepChildrenOpen)
  const foldableParents = useMemo(() => {
    const map = new Map();
    for (const sec of orderedSections) {
      if (sec.keepChildrenOpen) continue;
      const kids = directChildrenOf(sec.id, orderedSections);
      if (kids.length > FOLD_THRESHOLD) {
        map.set(sec.id, kids);
      }
    }
    return map;
  }, [orderedSections]);

  // Auto-open a folded branch when navigating into any of its descendants
  useEffect(() => {
    if (!sectionId || sectionId === 'overview' || foldableParents.size === 0) return;
    for (const parentId of foldableParents.keys()) {
      const desc = descendantIdsOf(parentId, orderedSections);
      if (desc.has(sectionId)) {
        setStoredFolds((prev) => {
          if (prev[parentId] === true) return prev;
          const next = { ...prev, [parentId]: true };
          writeStoredFolds(wfKey, next);
          return next;
        });
      }
    }
  }, [sectionId, foldableParents, orderedSections, wfKey]);

  useEffect(() => {
    const el = currentItemRef.current;
    if (el && typeof el.scrollIntoView === 'function') {
      el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  }, [sectionId, wfKey, mode]);

  const effectiveIsTurnedOff = isTurnedOff || ws?.isTurnedOff || null;
  const effectiveLocks = lockedSections || ws?.sectionLocks || null;
  const effectiveUnlocked = freshlyUnlocked || ws?.freshlyUnlockedSections || null;
  const effectiveChildren = childTargetsBySection || ws?.childTargetsBySection || null;

  const isSectionLocked = (sec) => {
    if (!sec?.needs || !effectiveLocks) return false;
    if (effectiveLocks instanceof Map) return Boolean(effectiveLocks.get(sec.id));
    if (effectiveLocks instanceof Set) return effectiveLocks.has(sec.id);
    return Boolean(effectiveLocks[sec.id]);
  };

  const isSectionFreshlyUnlocked = (sec) => {
    if (!effectiveUnlocked) return false;
    if (effectiveUnlocked instanceof Set) return effectiveUnlocked.has(sec.id);
    return Boolean(effectiveUnlocked[sec.id]);
  };

  const sectionStats = useMemo(() => {
    void storeVersion;
    if (!workflow) return new Map();
    const map = new Map();
    for (const sec of orderedSections) {
      map.set(
        sec.id,
        computeSectionMarkers(sec, workflow, ws, store, { needsSetupTools, isTurnedOff: effectiveIsTurnedOff })
      );
    }
    return map;
  }, [workflow, orderedSections, ws, store, storeVersion, needsSetupTools, effectiveIsTurnedOff]);

  const overviewRunning = useMemo(() => {
    void storeVersion;
    if (!workflow) return false;
    if (wfKey === 'wildcard' && ws?.autoScan && isAutoScanLive(ws.autoScan)) {
      return true;
    }
    for (const job of workflow.overviewJobs || []) {
      const snap = store ? store.get(job.key) : null;
      if (snap?.isLive) return true;
    }
    return false;
  }, [workflow, wfKey, ws, store, storeVersion]);

  const isBranchOpen = (parentId) => {
    if (mode !== 'expanded') return true;
    if (isFiltering) return true;
    if (Object.prototype.hasOwnProperty.call(storedFolds, parentId)) {
      return Boolean(storedFolds[parentId]);
    }
    const desc = descendantIdsOf(parentId, orderedSections);
    return desc.has(sectionId);
  };

  const toggleBranch = (parentId) => {
    const currentlyOpen = isBranchOpen(parentId);
    setStoredFolds((prev) => {
      const next = { ...prev, [parentId]: !currentlyOpen };
      writeStoredFolds(wfKey, next);
      return next;
    });
  };

  const hrefFor = (secId) => {
    if (typeof hrefForSection === 'function') return hrefForSection(secId);
    return `#/${wfKey}/${secId}`;
  };

  // Build visible flat list of rows (sections, fold placeholders, and child target previews)
  const { visibleRows, guideMap } = useMemo(() => {
    if (isFiltering) {
      const matched = orderedSections.filter((s) => matchesWordStart(s.title, trimmedQuery));
      const rows = matched.map((sec) => ({ kind: 'section', id: sec.id, parent: null, sec }));
      return { visibleRows: rows, guideMap: new Map() };
    }

    const hiddenByFold = new Set();
    for (const [parentId] of foldableParents.entries()) {
      if (!isBranchOpen(parentId)) {
        for (const d of descendantIdsOf(parentId, orderedSections)) {
          hiddenByFold.add(d);
        }
      }
    }

    const rows = [];
    for (const sec of orderedSections) {
      if (hiddenByFold.has(sec.id)) continue;
      rows.push({ kind: 'section', id: sec.id, parent: sec.parent || null, sec });

      // Folded long branch placeholder sits directly under its parent
      if (mode === 'expanded' && foldableParents.has(sec.id) && !isBranchOpen(sec.id)) {
        const kids = foldableParents.get(sec.id);
        rows.push({
          kind: 'fold',
          id: `__fold__:${sec.id}`,
          parent: sec.id,
          parentSec: sec,
          kids,
        });
      }

      // Expanded child target rows under an active workflow step (up to 4 + "N more")
      if (mode === 'expanded' && sec.kind === 'workflow' && sectionId === sec.id && effectiveChildren) {
        const key = `${wfKey}/${sec.id}`;
        const children = Array.isArray(effectiveChildren[key])
          ? effectiveChildren[key].filter((c) => c.target_id || c.id)
          : [];
        if (children.length > 0) {
          const shown = children.slice(0, 4);
          for (const ch of shown) {
            rows.push({
              kind: 'child-target',
              id: `__child__:${sec.id}:${ch.target_id || ch.id}`,
              parent: sec.id,
              parentSec: sec,
              child: ch,
            });
          }
          if (children.length > 4) {
            rows.push({
              kind: 'child-more',
              id: `__child_more__:${sec.id}`,
              parent: sec.id,
              parentSec: sec,
              remaining: children.length - 4,
            });
          }
        }
      }
    }

    const gMap = computeTreeGuides(rows);
    return { visibleRows: rows, guideMap: gMap };
  }, [
    isFiltering,
    orderedSections,
    trimmedQuery,
    foldableParents,
    storedFolds,
    sectionId,
    mode,
    effectiveChildren,
    wfKey,
  ]);

  const handleFindKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      if (query) {
        setQuery('');
      } else {
        currentItemRef.current?.focus();
      }
    } else if (e.key === 'Enter' && isFiltering && visibleRows.length > 0) {
      e.preventDefault();
      const firstHash = hrefFor(visibleRows[0].sec.id);
      if (typeof onNavigate === 'function') {
        onNavigate(firstHash);
      } else if (typeof ws?.navigate === 'function') {
        ws.navigate(firstHash);
      } else {
        window.location.hash = firstHash;
      }
    }
  };

  if (!workflow) return null;

  const renderSectionRow = (row) => {
    const sec = row.sec;
    const idx = indexMap.get(sec.id) || '';
    const isCurrent = sectionId === sec.id;
    const stats = sectionStats.get(sec.id) || { running: false, failed: 0, needsSetupChosen: 0 };
    const hl = headlineOf(sec, ws);
    const hasHeadline = Boolean(sec.headlineMetric);
    const countText = hl.value !== null && hl.value !== undefined ? formatCount(hl.value) : '-';
    const locked = isSectionLocked(sec);
    const freshly = isSectionFreshlyUnlocked(sec);
    const needsMeta = sec.needs ? dataKeyMeta(sec.needs) : null;
    const whyText = locked && needsMeta ? needsMeta.railHint : null;
    const showTree = mode === 'expanded' && !isFiltering;
    const guides = showTree ? (guideMap.get(row.id)?.guides || []) : [];
    const stem = showTree && Boolean(guideMap.get(row.id)?.hasChildren);

    const collapsedAccessibleParts = [idx, sec.title];
    if (locked && needsMeta) collapsedAccessibleParts.push(`locked, ${needsMeta.railHint.toLowerCase()}.`);
    if (stats.running) collapsedAccessibleParts.push('Running.');
    if (stats.failed > 0) {
      collapsedAccessibleParts.push(stats.failed === 1 ? '1 tool failed.' : `${stats.failed} tools failed.`);
    }
    if (stats.needsSetupChosen > 0) {
      collapsedAccessibleParts.push(
        stats.needsSetupChosen === 1 ? '1 tool needs setup.' : `${stats.needsSetupChosen} tools need setup.`
      );
    }
    if (!locked && hasHeadline) {
      collapsedAccessibleParts.push(hl.value !== null && hl.value !== undefined ? countText : 'Nothing recorded yet.');
    }
    const collapsedLabel = collapsedAccessibleParts.join(' ');

    const itemClasses = [
      'af-rail-item',
      guides.length > 0 ? 'af-rail-item--tree' : '',
      locked ? 'af-rail-item--lock' : '',
      freshly ? 'af-rail-item--new' : '',
    ].filter(Boolean).join(' ');

    return (
      <a
        key={row.id}
        ref={isCurrent ? currentItemRef : null}
        className={itemClasses}
        href={hrefFor(sec.id)}
        aria-current={isCurrent ? 'page' : undefined}
        title={mode === 'collapsed' ? sec.title : (whyText ? `${sec.title}: ${whyText}` : sec.title)}
        aria-label={mode === 'collapsed' ? collapsedLabel : undefined}
      >
        <TreeGuides guides={guides} stem={stem} />
        <span className="af-rail-idx">{idx}</span>
        {' '}
        {mode !== 'collapsed' && (
          <>
            <span className="af-rail-tx">
              <span className="af-rail-title af-rail-title--wrap">{sec.title}</span>
              {whyText && (
                <>
                  {' '}
                  <span className="af-rail-why">
                    <span className="visually-hidden">locked, </span>
                    {' '}
                    {whyText}
                  </span>
                </>
              )}
            </span>
            {' '}
          </>
        )}
        <span className="af-rail-end">
          {stats.running && (
            <>
              <span className="af-rail-spin" aria-hidden="true" />
              <span className="visually-hidden">Running.</span>
              {' '}
            </>
          )}
          {stats.failed > 0 && (
            <>
              <i className="bi bi-exclamation-circle af-rail-fail" aria-hidden="true" />
              <span className="visually-hidden">
                {stats.failed === 1 ? '1 tool failed.' : `${stats.failed} tools failed.`}
              </span>
              {' '}
            </>
          )}
          {stats.needsSetupChosen > 0 && (
            <>
              <span className="af-rail-dot" aria-hidden="true" />
              <span className="visually-hidden">
                {stats.needsSetupChosen === 1 ? '1 tool needs setup.' : `${stats.needsSetupChosen} tools need setup.`}
              </span>
              {' '}
            </>
          )}
          {locked ? (
            <i className="bi bi-lock af-rail-lock-ico" aria-hidden="true" />
          ) : (
            <>
              {sec.kind === 'workflow' && <WorkflowBranchIcon />}
              {hasHeadline && (
                hl.value !== null && hl.value !== undefined ? (
                  <span className="af-rail-count">{countText}</span>
                ) : (
                  <span className="af-rail-count">
                    <span aria-hidden="true">-</span>
                    <span className="visually-hidden">Nothing recorded yet.</span>
                  </span>
                )
              )}
            </>
          )}
        </span>
      </a>
    );
  };

  const renderFoldRow = (row) => {
    const { parentSec, kids } = row;
    const guides = guideMap.get(row.id)?.guides || [];
    const labelNoun = parentSec.foldLabel || 'steps';
    const lockedCount = kids.filter((k) => isSectionLocked(k)).length;
    const needCount = kids.filter((k) => Boolean(k.needs)).length;
    const firstNeedsKey = kids.find((k) => k.needs)?.needs;
    const needsMeta = firstNeedsKey ? dataKeyMeta(firstNeedsKey) : null;

    let subText = null;
    if (lockedCount > 0 && needsMeta) {
      subText = `${lockedCount} ${lockedCount === 1 ? 'needs' : 'need'} ${needsMeta.label}`;
    } else if (!effectiveLocks && needCount > 0 && needsMeta) {
      subText = `${needCount} ${needCount === 1 ? 'needs' : 'need'} ${needsMeta.label}`;
    }

    let anyRunning = false;
    let anyFailed = false;
    for (const k of kids) {
      const st = sectionStats.get(k.id);
      if (st?.running) anyRunning = true;
      if (st?.failed > 0) anyFailed = true;
    }

    return (
      <button
        key={row.id}
        type="button"
        className="af-rail-item af-rail-item--tree af-rail-item--plain af-rail-fold"
        aria-expanded="false"
        onClick={() => toggleBranch(parentSec.id)}
      >
        <TreeGuides guides={guides} />
        <span className="af-rail-tx">
          <span className="af-rail-title">{`${kids.length} ${labelNoun}`}</span>
          {subText && <span className="af-rail-why">{subText}</span>}
        </span>
        <span className="af-rail-end">
          {anyRunning && <span className="af-rail-spin" aria-hidden="true" />}
          {anyFailed && <i className="bi bi-exclamation-circle af-rail-fail" aria-hidden="true" />}
          <span>Show</span>
        </span>
      </button>
    );
  };

  const renderChildTargetRow = (row) => {
    const { child } = row;
    const guides = guideMap.get(row.id)?.guides || [];
    const countVal = child.primary_count ?? child.subdomains ?? child.endpoints ?? null;
    const isRunning = child.status === 'running';
    return (
      <button
        key={row.id}
        type="button"
        className="af-rail-item af-rail-item--tree af-rail-item--plain af-rail-child"
        title={child.name || child.scope_target}
        onClick={() => onSelectChildTarget?.(child)}
      >
        <TreeGuides guides={guides} />
        <span className="af-rail-tx">
          <span className="af-rail-title af-rail-mono">{child.name || child.scope_target}</span>
        </span>
        <span className="af-rail-end">
          {isRunning && <span className="af-rail-spin" aria-hidden="true" />}
          {typeof countVal === 'number' && countVal > 0 ? (
            <span className="af-rail-count">{formatCount(countVal)}</span>
          ) : null}
        </span>
      </button>
    );
  };

  const renderChildMoreRow = (row) => {
    const guides = guideMap.get(row.id)?.guides || [];
    return (
      <a
        key={row.id}
        className="af-rail-item af-rail-item--tree af-rail-item--plain af-rail-child-more"
        href={hrefFor(row.parentSec.id)}
      >
        <TreeGuides guides={guides} />
        <span className="af-rail-tx">
          <span className="af-rail-title">{`${row.remaining} more`}</span>
        </span>
      </a>
    );
  };

  const renderOverviewLink = () => {
    const isCurrent = sectionId === 'overview';
    return (
      <a
        ref={isCurrent ? currentItemRef : null}
        className="af-rail-item af-rail-overview"
        href={hrefFor('overview')}
        aria-current={isCurrent ? 'page' : undefined}
        title={mode === 'collapsed' ? 'Overview' : undefined}
        aria-label={mode === 'collapsed' ? (overviewRunning ? 'Overview Running.' : 'Overview') : undefined}
      >
        {mode !== 'collapsed' && <span className="af-rail-title">Overview</span>}
        {mode === 'collapsed' && <span className="af-rail-idx" aria-hidden="true">OV</span>}
        {overviewRunning && (
          <span className="af-rail-end">
            <span className="af-rail-spin" aria-hidden="true" />
            <span className="visually-hidden">Running. </span>
          </span>
        )}
      </a>
    );
  };

  const renderRailPath = () => {
    if (mode !== 'expanded' || !Array.isArray(railPath) || railPath.length === 0) return null;
    const guides = computeTreeGuides(railPath.map((n, i) => ({
      id: n.id || `p-${i}`,
      parent: i > 0 ? (railPath[i - 1].id || `p-${i - 1}`) : null,
    })));
    return (
      <div className="af-rail-path" aria-label="Target hierarchy">
        {railPath.map((node, i) => {
          const nodeId = node.id || `p-${i}`;
          const g = guides.get(nodeId)?.guides || [];
          const stem = Boolean(guides.get(nodeId)?.hasChildren);
          const isLast = i === railPath.length - 1;
          if (isLast) {
            return (
              <div key={nodeId} className="af-rail-path-node af-rail-path-node--here" title={node.name}>
                <TreeGuides guides={g} />
                <span className="af-rail-tx">
                  <span className="af-rail-title af-rail-mono">{node.name}</span>
                  {node.sublabel && <span className="af-rail-why">{node.sublabel}</span>}
                </span>
              </div>
            );
          }
          return (
            <button
              key={nodeId}
              type="button"
              className="af-rail-item af-rail-item--tree af-rail-item--plain af-rail-path-btn"
              title={node.sublabel ? `${node.name} (${node.sublabel})` : node.name}
              onClick={node.onClick}
            >
              <TreeGuides guides={g} stem={stem} />
              <span className="af-rail-tx">
                <span className="af-rail-title">{node.name}</span>
                {node.sublabel && <span className="af-rail-why">{node.sublabel}</span>}
              </span>
            </button>
          );
        })}
      </div>
    );
  };

  return (
    <nav
      id="af-workflow-rail"
      className={`af-rail af-rail--${mode}`}
      data-mode={mode}
      aria-label="Workflow sections"
    >
      {showFind && (
        <div className="af-rail-find">
          <div className="af-rail-find-wrap">
            <i className="bi bi-search af-rail-find-ico" aria-hidden="true" />
            <input
              ref={findInputRef}
              type="search"
              className="af-input af-rail-find-input"
              aria-label="Find a section"
              placeholder="Find a section"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={handleFindKeyDown}
            />
          </div>
        </div>
      )}

      <div className="af-rail-list">
        {renderRailPath()}
        {!isFiltering && renderOverviewLink()}

        {isFiltering && visibleRows.length === 0 ? (
          <div className="af-rail-empty">
            <p>{`No section matches "${trimmedQuery}".`}</p>
            <Button tier="link" size="sm" onClick={() => setQuery('')}>
              Clear
            </Button>
          </div>
        ) : (
          visibleRows.map((row) => {
            if (row.kind === 'fold') return renderFoldRow(row);
            if (row.kind === 'child-target') return renderChildTargetRow(row);
            if (row.kind === 'child-more') return renderChildMoreRow(row);
            return renderSectionRow(row);
          })
        )}
      </div>
      {mode === 'expanded' && resizeHandleProps && (
        <ResizeHandle
          {...resizeHandleProps}
          controlsId="af-workflow-rail"
          label="Resize workflow sidebar"
          className="af-resize-handle--rail"
        />
      )}
    </nav>
  );
}
