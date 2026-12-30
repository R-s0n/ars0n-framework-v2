import React, { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import {
  Button,
  CategoryIcon,
  NestedLayersIcon,
  ProgressRing,
  TreeGuides,
} from '../components/ui';
import { categoryName, defaultCategoryForBase } from '../data/categories';
import ResizeHandle from './ResizeHandle';
import { useScanStoreContext } from '../scan/ScanStateProvider';
import { useOptionalTargetProgress } from '../workspace/useTargetProgress';
import { AUTO_SCAN_STEP_SECTION } from '../utils/autoScanConstants';
import { dataKeyMeta } from '../workspace/sections/dataKeys';
import { getWorkflow } from '../workspace/sections';
import {
  computeDisplayIndexMap,
  computeTreeGuides,
  descendantIdsOf,
  directChildrenOf,
  isChosen,
  orderSections,
  toolPlacements,
} from '../workspace/sections/derive';

const noopSubscribe = () => () => {};
const FOLD_THRESHOLD = 4;
const RAIL_TARGET_PREVIEW_CAP = 5;
const MAX_RAIL_NEST_DEPTH = 5;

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

function ChevronSvg() {
  return (
    <svg
      aria-hidden="true"
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.4"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d="M6 9l6 6 6-6" />
    </svg>
  );
}

function childNounFor(childType, count) {
  const isWildcard = String(childType || '').toLowerCase() === 'wildcard';
  if (isWildcard) return count === 1 ? 'root domain' : 'root domains';
  return count === 1 ? 'web server' : 'web servers';
}

function stripProto(name) {
  return String(name || '').replace(/^https?:\/\//i, '');
}

function workflowLabelFor(workflow, ws) {
  if (workflow?.customName) return workflow.customName;
  const wf = String(workflow?.workflow || '').toLowerCase();
  if (wf === 'company') return 'Company workflow';
  if (wf === 'wildcard') return 'Wildcard workflow';
  if (wf === 'url') return 'URL workflow';
  return ws?.activeTarget?.type ? `${ws.activeTarget.type} workflow` : 'Workflow';
}

function sortChildrenStartedFirst(items) {
  return [...items].sort((a, b) => {
    if (Boolean(a.left_out) !== Boolean(b.left_out)) return a.left_out ? 1 : -1;
    const freshA = a.tag === 'new' || a.tag === 'back' ? 1 : 0;
    const freshB = b.tag === 'new' || b.tag === 'back' ? 1 : 0;
    if (freshA !== freshB) return freshB - freshA;
    const pa = Number(a.percent) || 0;
    const pb = Number(b.percent) || 0;
    if (pa !== pb) return pb - pa;
    const addedA = a.target_id ? 1 : 0;
    const addedB = b.target_id ? 1 : 0;
    if (addedA !== addedB) return addedB - addedA;
    return String(a.name || '').localeCompare(String(b.name || ''));
  });
}

/**
 * Sticky, independently scrolling learning sidebar with workflow progress card,
 * lesson progress rings, stacked nested workflow boxes (up to 5 levels deep),
 * lazy-loaded child target trees, long-branch folding, and 3 responsive modes.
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
  progress: progressProp = null,
  hrefForSection = null,
  resizeHandleProps = null,
}) {
  const store = useScanStoreContext();
  const storeVersion = useStoreVersion(store);
  const progressCtx = useOptionalTargetProgress();
  const progress = progressProp || progressCtx?.progress || ws?.targetProgress || null;
  const mode = useRailMode();
  const [query, setQuery] = useState('');
  const [storedFolds, setStoredFolds] = useState(() => readStoredFolds(workflow?.workflow));
  const currentItemRef = useRef(null);
  const findInputRef = useRef(null);
  const lastWorkflowRef = useRef(workflow?.workflow);

  const wfKey = workflow?.workflow || '';
  const activeTargetId = ws?.activeTarget?.id || progress?.target_id || null;
  const orderedSections = useMemo(
    () => (workflow ? orderSections(workflow.sections || []) : []),
    [workflow]
  );
  const indexMap = useMemo(() => computeDisplayIndexMap(orderedSections), [orderedSections]);
  const showFind = mode === 'expanded' && orderedSections.length > 15;
  const trimmedQuery = query.trim();
  const isFiltering = showFind && trimmedQuery.length > 0;

  const lessonProgressByPath = useMemo(() => {
    const map = new Map();
    for (const lp of progress?.lessons || []) {
      map.set(lp.path, lp);
    }
    return map;
  }, [progress]);

  useEffect(() => {
    if (lastWorkflowRef.current !== wfKey) {
      lastWorkflowRef.current = wfKey;
      setStoredFolds(readStoredFolds(wfKey));
      setQuery('');
    }
  }, [wfKey]);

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

  // Open every nested workflow on the way to the current lesson, so the sidebar always shows it.
  useEffect(() => {
    const parts = String(sectionId || '').split('/');
    const keys = parts.slice(1).map((_, i) => `nestcw:${activeTargetId || wfKey}:${parts.slice(0, i + 1).join('/')}`);
    if (keys.length === 0) return;
    setStoredFolds((prev) => {
      if (keys.every((k) => prev[k] === true)) return prev;
      const next = { ...prev, ...Object.fromEntries(keys.map((k) => [k, true])) };
      writeStoredFolds(wfKey, next);
      return next;
    });
  }, [sectionId, activeTargetId, wfKey]);

  useEffect(() => {
    const el = currentItemRef.current;
    if (el && typeof el.scrollIntoView === 'function') {
      el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  }, [sectionId, wfKey, mode]);

  const effectiveIsTurnedOff = isTurnedOff || ws?.isTurnedOff || null;
  const effectiveLocks = lockedSections || ws?.sectionLocks || null;
  const effectiveUnlocked = freshlyUnlocked || ws?.freshlyUnlockedSections || null;

  const isSectionLocked = useCallback(
    (sec) => {
      const lp = lessonProgressByPath.get(sec?.id);
      if (lp && (lp.state === 'done' || lp.state === 'skipped' || lp.state === 'nothing')) {
        return false;
      }
      if (lp && lp.locked) return true;
      if (!sec?.needs || !effectiveLocks) return false;
      if (effectiveLocks instanceof Map) return Boolean(effectiveLocks.get(sec.id));
      if (effectiveLocks instanceof Set) return effectiveLocks.has(sec.id);
      return Boolean(effectiveLocks[sec.id]);
    },
    [lessonProgressByPath, effectiveLocks]
  );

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

  const isBranchOpen = (parentId) => {
    if (mode !== 'expanded') return true;
    if (isFiltering) return true;
    if (Object.prototype.hasOwnProperty.call(storedFolds, parentId)) {
      return Boolean(storedFolds[parentId]);
    }
    const desc = descendantIdsOf(parentId, orderedSections);
    return desc.has(sectionId);
  };

  const toggleFoldKey = useCallback(
    (key, onOpen) => {
      setStoredFolds((prev) => {
        const nextOpen = !prev[key];
        const next = { ...prev, [key]: nextOpen };
        writeStoredFolds(wfKey, next);
        if (nextOpen && typeof onOpen === 'function') {
          onOpen();
        }
        return next;
      });
    },
    [wfKey]
  );

  const hrefFor = (secId) => {
    if (typeof hrefForSection === 'function') return hrefForSection(secId);
    return `#/${wfKey}/${secId}`;
  };

  const openChildTarget = useCallback(
    (child, childType, targetHash = null) => {
      const cid = child?.target_id || child?.id;
      if (!cid) return;
      const found = (ws?.scopeTargets || []).find((t) => t.id === cid) || {
        id: cid,
        type: childType || child.type || 'URL',
        scope_target: child.name || child.scope_target,
        parent_id: activeTargetId,
        workflow_id: child.workflow_id || null,
      };
      ws?.selectTarget?.(found, targetHash || undefined);
    },
    [ws, activeTargetId]
  );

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
    }

    const gMap = computeTreeGuides(rows);
    return { visibleRows: rows, guideMap: gMap };
  }, [isFiltering, orderedSections, trimmedQuery, foldableParents, storedFolds, sectionId, mode]); // eslint-disable-line react-hooks/exhaustive-deps

  // Auto-load children and deeper remembered-open targets/nested boxes across reloads.
  const autoHydratedRef = useRef(new Set());
  useEffect(() => {
    autoHydratedRef.current = new Set();
  }, [activeTargetId]);

  useEffect(() => {
    if (mode !== 'expanded' || !activeTargetId || !progressCtx) return;
    if (typeof progressCtx.loadSectionChildren === 'function') {
      for (const sec of orderedSections) {
        if (sec.kind !== 'workflow') continue;
        const lp = lessonProgressByPath.get(sec.id);
        const childType = lp?.nested?.child_type || (sec.id === 'wildcard-workflow' ? 'Wildcard' : 'URL');
        const openKey = `nest:${activeTargetId}:${sec.id}`;
        const cacheKey = `${activeTargetId}:${childType}`;
        if (storedFolds[openKey] && !progressCtx.sectionChildrenMap?.[cacheKey] && !autoHydratedRef.current.has(`sec:${cacheKey}`)) {
          autoHydratedRef.current.add(`sec:${cacheKey}`);
          progressCtx.loadSectionChildren(activeTargetId, childType);
        }
      }
    }
    if (typeof progressCtx.loadChildProgress === 'function' && progressCtx.sectionChildrenMap) {
      for (const items of Object.values(progressCtx.sectionChildrenMap)) {
        if (!Array.isArray(items)) continue;
        for (const ch of items) {
          const cid = ch?.target_id;
          if (!cid) continue;
          if (storedFolds[`tgt:${cid}`] && !progressCtx.childProgressMap?.[cid] && !autoHydratedRef.current.has(`tgt:${cid}`)) {
            autoHydratedRef.current.add(`tgt:${cid}`);
            progressCtx.loadChildProgress(cid);
          }
        }
      }
    }
    if (typeof progressCtx.loadSectionChildren === 'function' && progressCtx.childProgressMap) {
      for (const [cid, cp] of Object.entries(progressCtx.childProgressMap)) {
        for (const lp of cp?.lessons || []) {
          if (lp?.nested?.over !== 'targets' || lp.locked) continue;
          const subChildType = lp.nested.child_type || 'URL';
          const openKey = `nest:${cid}:${lp.path}`;
          const subCacheKey = `${cid}:${subChildType}`;
          if (storedFolds[openKey] && !progressCtx.sectionChildrenMap?.[subCacheKey] && !autoHydratedRef.current.has(`sec:${subCacheKey}`)) {
            autoHydratedRef.current.add(`sec:${subCacheKey}`);
            progressCtx.loadSectionChildren(cid, subChildType);
          }
        }
      }
    }
  }, [mode, activeTargetId, orderedSections, lessonProgressByPath, storedFolds, progressCtx]);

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

  // Recursive renderer for a lazy-loaded child target's lessons inside an expanded nested box.
  const renderChildTargetLessons = (childTarget, childType, depth) => {
    if (depth > MAX_RAIL_NEST_DEPTH || !childTarget?.target_id) return null;
    const childProg = progressCtx?.childProgressMap?.[childTarget.target_id] || null;
    if (!childProg) {
      return <div className="af-rail-more-row">Loading lessons…</div>;
    }
    const childWfKey = String(childProg.type || childType || '').toLowerCase();
    const childWfDef = getWorkflow(childWfKey);
    const childSections = childWfDef ? orderSections(childWfDef.sections || []) : [];
    const childIdxMap = computeDisplayIndexMap(childSections);
    const lessons = Array.isArray(childProg.lessons) ? childProg.lessons : [];

    return (
      <div className="af-rail-target-lessons">
        {lessons.map((lp, i) => {
          const sec = childSections.find((s) => s.id === lp.path);
          const idx = childIdxMap.get(lp.path) || String(i + 1);
          const title = lp.title || sec?.title || lp.path;
          const isNested = Boolean(lp.nested);
          const ringState = lp.locked ? 'locked' : lp.state;
          const rightText = lp.locked
            ? ''
            : lp.state === 'skipped'
              ? 'Skipped'
              : lp.state === 'nothing'
                ? ''
                : `${lp.percent}%`;

          if (isNested && lp.nested?.over === 'lessons' && depth < MAX_RAIL_NEST_DEPTH) {
            const subKey = `nestcw:${childTarget.target_id}:${lp.path}`;
            const subOpen = Boolean(storedFolds[subKey]) && !lp.locked;
            const subLessons = Array.isArray(lp.nested.lessons) ? lp.nested.lessons : [];
            const subText = `Workflow, ${subLessons.length} ${subLessons.length === 1 ? 'lesson' : 'lessons'}`;
            return (
              <div key={lp.path} className={`af-rail-wf-box${subOpen ? ' is-open' : ''}`}>
                {!subOpen && (
                  <>
                    <span className="af-rail-wf-stack-back" aria-hidden="true" />
                    <span className="af-rail-wf-stack-mid" aria-hidden="true" />
                  </>
                )}
                <div className="af-rail-wf-box-card">
                  <button
                    type="button"
                    className="af-rail-row-main"
                    onClick={() => openChildTarget(childTarget, childType, `#/${childWfKey}/${lp.path}`)}
                  >
                    <ProgressRing percent={lp.percent} state={ringState} size={20} />
                    <span className="af-rail-row-copy">
                      <span className="af-rail-row-head is-strong">
                        <span className="af-rail-row-idx">{idx}</span>{' '}
                        <span className="af-rail-title af-rail-title--wrap">{title}</span>
                      </span>{' '}
                      <span className="af-rail-row-sub is-wf">
                        <NestedLayersIcon size={12} />
                        <span>{subText}</span>
                      </span>
                    </span>
                    {rightText && (
                      <>
                        {' '}
                        <span className={`af-rail-row-pct${lp.state === 'done' ? ' is-done' : ''}`}>
                          {rightText}
                        </span>
                      </>
                    )}
                  </button>
                  {subLessons.length > 0 && (
                    <button
                      type="button"
                      className="af-rail-row-chev"
                      aria-expanded={subOpen}
                      aria-label={`${subOpen ? 'Close' : 'Open'} ${title}`}
                      onClick={() => toggleFoldKey(subKey)}
                    >
                      <ChevronSvg />
                    </button>
                  )}
                </div>
                {subOpen && (
                  <div className="af-rail-wf-body">
                    {renderNestedLessonTree(
                      subLessons,
                      null,
                      lp.path,
                      depth + 1,
                      (relPath) => openChildTarget(childTarget, childType, `#/${childWfKey}/${relPath}`)
                    )}
                  </div>
                )}
              </div>
            );
          }

          if (isNested && lp.nested?.over === 'targets' && depth < MAX_RAIL_NEST_DEPTH) {
            const subChildType = lp.nested.child_type || 'URL';
            const subKey = `nest:${childTarget.target_id}:${lp.path}`;
            const subOpen = Boolean(storedFolds[subKey]) && !lp.locked;
            const subCacheKey = `${childTarget.target_id}:${subChildType}`;
            const subChildren = progressCtx?.sectionChildrenMap?.[subCacheKey] || null;
            const subFound = lp.nested.found || 0;
            const subText = lp.locked
              ? `Workflow, ${lp.nested.lessons_each || 24} lessons`
              : `Workflow, ${subFound} ${childNounFor(subChildType, subFound)}`;

            return (
              <div key={lp.path} className={`af-rail-wf-box${subOpen ? ' is-open' : ''}`}>
                {!subOpen && (
                  <>
                    <span className="af-rail-wf-stack-back" aria-hidden="true" />
                    <span className="af-rail-wf-stack-mid" aria-hidden="true" />
                  </>
                )}
                <div className={`af-rail-wf-box-card${lp.locked ? ' is-locked' : ''}`}>
                  <button
                    type="button"
                    className={`af-rail-row-main${lp.locked ? ' is-muted' : ''}`}
                    onClick={() => openChildTarget(childTarget, childType, `#/${childWfKey}/${lp.path}`)}
                  >
                    <ProgressRing percent={lp.percent} state={ringState} size={20} />
                    <span className="af-rail-row-copy">
                      <span className="af-rail-row-head is-strong">
                        <span className="af-rail-row-idx">{idx}</span>{' '}
                        <span className="af-rail-title af-rail-title--wrap">{title}</span>
                      </span>{' '}
                      <span className="af-rail-row-sub is-wf">
                        <NestedLayersIcon size={12} />
                        <span>{subText}</span>
                      </span>
                    </span>
                    {rightText && (
                      <>
                        {' '}
                        <span className={`af-rail-row-pct${lp.state === 'done' ? ' is-done' : ''}`}>
                          {rightText}
                        </span>
                      </>
                    )}
                  </button>
                  {!lp.locked && subFound > 0 && (
                    <button
                      type="button"
                      className="af-rail-row-chev"
                      aria-expanded={subOpen}
                      aria-label={`${subOpen ? 'Close' : 'Open'} ${title}`}
                      onClick={() =>
                        toggleFoldKey(subKey, () =>
                          progressCtx?.loadSectionChildren?.(childTarget.target_id, subChildType)
                        )
                      }
                    >
                      <ChevronSvg />
                    </button>
                  )}
                </div>
                {subOpen && (
                  <div className="af-rail-wf-body">
                    {renderNestedTargetsList(
                      subChildren,
                      subChildType,
                      () => openChildTarget(childTarget, childType, `#/${childWfKey}/${lp.path}`),
                      depth + 1
                    )}
                  </div>
                )}
              </div>
            );
          }

          return (
            <button
              key={lp.path}
              type="button"
              className={`af-rail-row-main${lp.locked || lp.state === 'skipped' || lp.state === 'nothing' ? ' is-muted' : ''}`}
              onClick={() => openChildTarget(childTarget, childType, `#/${childWfKey}/${lp.path}`)}
            >
              <ProgressRing percent={lp.percent} state={ringState} size={18} />
              <span className="af-rail-row-copy">
                <span className="af-rail-row-head">
                  <span className="af-rail-row-idx">{idx}</span>{' '}
                  <span className="af-rail-title af-rail-title--wrap">{title}</span>
                </span>
              </span>
              {rightText && (
                <>
                  {' '}
                  <span className={`af-rail-row-pct${lp.state === 'done' ? ' is-done' : ''}`}>
                    {rightText}
                  </span>
                </>
              )}
            </button>
          );
        })}
      </div>
    );
  };

  const renderNestedTargetsList = (rawItems, childType, onOpenFullList, depth) => {
    if (!Array.isArray(rawItems)) {
      return <div className="af-rail-more-row">Loading targets…</div>;
    }
    const activeItems = rawItems.filter((it) => !it.left_out && !it.gone);
    if (activeItems.length === 0) {
      return (
        <button type="button" className="af-rail-more-row" onClick={onOpenFullList}>
          <span>No targets found yet</span>
        </button>
      );
    }
    const sorted = sortChildrenStartedFirst(activeItems);
    const shown = sorted.slice(0, RAIL_TARGET_PREVIEW_CAP);
    const rest = sorted.slice(RAIL_TARGET_PREVIEW_CAP);

    return (
      <>
        {shown.map((ch) => {
          const canExpand = Boolean(ch.target_id) && depth <= MAX_RAIL_NEST_DEPTH;
          const targetOpenKey = `tgt:${ch.target_id || ch.name}`;
          const isOpen = canExpand && Boolean(storedFolds[targetOpenKey]);
          const pct = Number(ch.percent) || 0;
          const doneLessons = Number(ch.lessons_done) || 0;
          const totalLessons = Number(ch.lessons_total) || (childType === 'Wildcard' ? 10 : 24);
          const ringState = totalLessons > 0 && doneLessons === totalLessons ? 'done' : 'open';
          const isCurrentTarget = Boolean(ch.target_id && ch.target_id === activeTargetId);

          return (
            <div key={ch.target_id || ch.name} className="af-rail-target-wrap">
              <div className={`af-rail-row-split${isCurrentTarget ? ' is-current' : ''}`}>
                <button
                  type="button"
                  className="af-rail-row-main"
                  title={ch.name}
                  onClick={() => {
                    if (ch.target_id) openChildTarget(ch, childType);
                    else onOpenFullList();
                  }}
                >
                  <ProgressRing percent={pct} state={ringState} size={18} />
                  <span className="af-rail-row-copy">
                    <span className="af-rail-target-name">{stripProto(ch.name)}</span>{' '}
                    {(ch.tag === 'new' || ch.tag === 'back') && (
                      <span className={`af-fresh-tag af-fresh-tag--${ch.tag}`}>
                        {ch.tag === 'new' ? 'New' : 'Back'}
                      </span>
                    )}{' '}
                    <span className="af-rail-row-sub">
                      {ch.target_id ? `${doneLessons} of ${totalLessons} lessons` : 'Not started'}
                    </span>
                  </span>{' '}
                  <span className={`af-rail-row-pct${ringState === 'done' ? ' is-done' : ''}`}>
                    {`${pct}%`}
                  </span>
                </button>
                {canExpand && (
                  <button
                    type="button"
                    className="af-rail-row-chev"
                    aria-expanded={isOpen}
                    aria-label={`${isOpen ? 'Close' : 'Open'} ${stripProto(ch.name)}`}
                    onClick={() =>
                      toggleFoldKey(targetOpenKey, () =>
                        progressCtx?.loadChildProgress?.(ch.target_id)
                      )
                    }
                  >
                    <ChevronSvg />
                  </button>
                )}
              </div>
              {isOpen && renderChildTargetLessons(ch, childType, depth)}
            </div>
          );
        })}

        {rest.length > 0 && (
          <button type="button" className="af-rail-more-row" onClick={onOpenFullList}>
            <span>{`${rest.length} more ${childNounFor(childType, rest.length)}`}</span>
          </button>
        )}
      </>
    );
  };

  // Recursive renderer for a nested same-target custom workflow's lessons (over === 'lessons') up to level 5.
  const renderNestedLessonTree = (lessonsList, nestedWfDef, basePath, depth, onOpenPath = null) => {
    if (depth > MAX_RAIL_NEST_DEPTH) return null;
    const defSections = nestedWfDef ? orderSections(nestedWfDef.sections || []) : [];
    const defIdxMap = computeDisplayIndexMap(defSections);
    const lpByPath = new Map((Array.isArray(lessonsList) ? lessonsList : []).map((l) => [l.path, l]));

    const entries = defSections.length > 0
      ? defSections.map((sec, i) => ({
          id: sec.id,
          sec,
          lp: lpByPath.get(sec.id) || null,
          idx: defIdxMap.get(sec.id) || String(i + 1),
          title: sec.title,
        }))
      : (Array.isArray(lessonsList) ? lessonsList : []).map((lp, i) => ({
          id: lp.path,
          sec: null,
          lp,
          idx: String(i + 1),
          title: lp.title || lp.path,
        }));

    return (
      <div className="af-rail-target-lessons">
        {entries.map((entry) => {
          const fullPath = basePath ? `${basePath}/${entry.id}` : entry.id;
          const isCur = sectionId === fullPath;
          const lp = entry.lp;
          const pct = lp ? lp.percent : 0;
          const locked = Boolean(lp?.locked);
          const ringState = locked ? 'locked' : (lp?.state || 'open');
          const rightText = locked
            ? ''
            : lp?.state === 'skipped'
              ? 'Skipped'
              : lp?.state === 'nothing'
                ? ''
                : `${pct}%`;

          const isSubCustomWf =
            entry.sec?.kind === 'custom-workflow' || lp?.nested?.over === 'lessons';

          if (isSubCustomWf && depth < MAX_RAIL_NEST_DEPTH) {
            const subKey = `nestcw:${activeTargetId || wfKey}:${fullPath}`;
            const subOpen = Boolean(storedFolds[subKey]);
            const subNestedWf = entry.sec?.nestedWorkflow || null;
            const subLpList = lp?.nested?.lessons || [];
            const subCount = subNestedWf?.sections?.length ?? subLpList.length;
            const subLabel = `Workflow, ${subCount} ${subCount === 1 ? 'lesson' : 'lessons'}`;

            return (
              <div key={fullPath} className={`af-rail-wf-box${subOpen ? ' is-open' : ''}`}>
                {!subOpen && (
                  <>
                    <span className="af-rail-wf-stack-back" aria-hidden="true" />
                    <span className="af-rail-wf-stack-mid" aria-hidden="true" />
                  </>
                )}
                <div className={`af-rail-wf-box-card${isCur ? ' is-current' : ''}`}>
                  {onOpenPath ? (
                    <button
                      type="button"
                      className="af-rail-row-main"
                      onClick={() => onOpenPath(fullPath)}
                    >
                      <ProgressRing percent={pct} state={ringState} size={18} />
                      <span className="af-rail-row-copy">
                        <span className="af-rail-row-head is-strong">
                          <span className="af-rail-row-idx">{entry.idx}</span>{' '}
                          <span className="af-rail-title af-rail-title--wrap">{entry.title}</span>
                        </span>{' '}
                        <span className="af-rail-row-sub is-wf">
                          <NestedLayersIcon size={12} />
                          <span>{subLabel}</span>
                        </span>
                      </span>
                      {rightText && (
                        <>
                          {' '}
                          <span className={`af-rail-row-pct${lp?.state === 'done' ? ' is-done' : ''}`}>
                            {rightText}
                          </span>
                        </>
                      )}
                    </button>
                  ) : (
                    <a
                      ref={isCur ? currentItemRef : null}
                      className="af-rail-row-main"
                      href={hrefFor(fullPath)}
                      aria-current={isCur ? 'page' : undefined}
                    >
                      <ProgressRing percent={pct} state={ringState} size={18} />
                      <span className="af-rail-row-copy">
                        <span className="af-rail-row-head is-strong">
                          <span className="af-rail-row-idx">{entry.idx}</span>{' '}
                          <span className="af-rail-title af-rail-title--wrap">{entry.title}</span>
                        </span>{' '}
                        <span className="af-rail-row-sub is-wf">
                          <NestedLayersIcon size={12} />
                          <span>{subLabel}</span>
                        </span>
                      </span>
                      {rightText && (
                        <>
                          {' '}
                          <span className={`af-rail-row-pct${lp?.state === 'done' ? ' is-done' : ''}`}>
                            {rightText}
                          </span>
                        </>
                      )}
                    </a>
                  )}
                  <button
                    type="button"
                    className="af-rail-row-chev"
                    aria-expanded={subOpen}
                    aria-label={`${subOpen ? 'Close' : 'Open'} ${entry.title}`}
                    onClick={() => toggleFoldKey(subKey)}
                  >
                    <ChevronSvg />
                  </button>
                </div>
                {subOpen && (
                  <div className="af-rail-wf-body">
                    {renderNestedLessonTree(subLpList, subNestedWf, fullPath, depth + 1, onOpenPath)}
                  </div>
                )}
              </div>
            );
          }

          if (onOpenPath) {
            return (
              <button
                key={fullPath}
                type="button"
                className={`af-rail-row-main${locked || lp?.state === 'skipped' || lp?.state === 'nothing' ? ' is-muted' : ''}`}
                onClick={() => onOpenPath(fullPath)}
              >
                <ProgressRing percent={pct} state={ringState} size={18} />
                <span className="af-rail-row-copy">
                  <span className="af-rail-row-head">
                    <span className="af-rail-row-idx">{entry.idx}</span>{' '}
                    <span className="af-rail-title af-rail-title--wrap">{entry.title}</span>
                  </span>
                </span>
                {rightText && (
                  <>
                    {' '}
                    <span className={`af-rail-row-pct${lp?.state === 'done' ? ' is-done' : ''}`}>
                      {rightText}
                    </span>
                  </>
                )}
              </button>
            );
          }

          return (
            <a
              key={fullPath}
              ref={isCur ? currentItemRef : null}
              className={`af-rail-row-main${isCur ? ' is-current' : ''}${locked || lp?.state === 'skipped' || lp?.state === 'nothing' ? ' is-muted' : ''}`}
              href={hrefFor(fullPath)}
              aria-current={isCur ? 'page' : undefined}
            >
              <ProgressRing percent={pct} state={ringState} size={18} />
              <span className="af-rail-row-copy">
                <span className="af-rail-row-head">
                  <span className="af-rail-row-idx">{entry.idx}</span>{' '}
                  <span className="af-rail-title af-rail-title--wrap">{entry.title}</span>
                </span>
              </span>
              {rightText && (
                <>
                  {' '}
                  <span className={`af-rail-row-pct${lp?.state === 'done' ? ' is-done' : ''}`}>
                    {rightText}
                  </span>
                </>
              )}
            </a>
          );
        })}
      </div>
    );
  };

  const renderNestedSectionRow = (row) => {
    const sec = row.sec;
    const idx = indexMap.get(sec.id) || '';
    const isCustomWfStep = sec.kind === 'custom-workflow';
    const isCurrent = sectionId === sec.id || (isCustomWfStep && sectionId.startsWith(`${sec.id}/`));
    const lp = lessonProgressByPath.get(sec.id) || null;
    const locked = isSectionLocked(sec);
    const pct = lp ? lp.percent : 0;
    const ringState = locked ? 'locked' : (lp?.state || 'open');
    const childType = lp?.nested?.child_type || (sec.id === 'wildcard-workflow' ? 'Wildcard' : 'URL');
    const lessonsEach = isCustomWfStep
      ? (sec.nestedWorkflow?.sections?.length ?? lp?.nested?.found ?? 0)
      : (lp?.nested?.lessons_each || (childType === 'Wildcard' ? 10 : 24));
    const foundCount = lp?.nested?.found ?? null;
    const subLabel = isCustomWfStep
      ? `Workflow, ${lessonsEach} ${lessonsEach === 1 ? 'lesson' : 'lessons'}`
      : (locked || foundCount === null
          ? `Workflow, ${lessonsEach} lessons`
          : `Workflow, ${foundCount} ${childNounFor(childType, foundCount)}`);

    const nestedNewCount = Number(lp?.nested?.new) || 0;
    const rowCat = lp?.category || sec.category || defaultCategoryForBase(wfKey);
    const rowAlso = Array.isArray(lp?.also) && lp.also.length > 0
      ? lp.also
      : (Array.isArray(sec.also) ? sec.also : []);
    const rowCatNames = [rowCat, ...rowAlso].map(categoryName).filter(Boolean).join(' and ');

    if (mode === 'collapsed') {
      const label = `${idx} ${sec.title}${rowCatNames ? `, ${rowCatNames}` : ''}${locked ? ', locked' : `, ${pct}%`}${nestedNewCount > 0 ? `, ${nestedNewCount} new` : ''}`;
      return (
        <a
          key={row.id}
          ref={isCurrent ? currentItemRef : null}
          className={`af-rail-item${locked ? ' af-rail-item--lock' : ''}`}
          href={hrefFor(sec.id)}
          aria-current={isCurrent ? 'page' : undefined}
          title={label}
          aria-label={label}
        >
          <ProgressRing percent={pct} state={ringState} size={22} />
        </a>
      );
    }

    const openKey = isCustomWfStep
      ? `nestcw:${activeTargetId || wfKey}:${sec.id}`
      : `nest:${activeTargetId || wfKey}:${sec.id}`;
    const canExpand = !locked && mode === 'expanded' && !isFiltering && (isCustomWfStep || foundCount === null || foundCount > 0);
    const isOpen = canExpand && Boolean(storedFolds[openKey]);
    const cacheKey = `${activeTargetId}:${childType}`;
    const sectionChildren = progressCtx?.sectionChildrenMap?.[cacheKey] || ws?.childTargetsBySection?.[`${wfKey}/${sec.id}`] || null;
    const rightText = locked ? '' : lp?.state === 'skipped' ? 'Skipped' : lp?.state === 'nothing' ? '' : `${pct}%`;

    const navigateToNested = () => {
      const targetHash = hrefFor(sec.id);
      if (typeof onNavigate === 'function') onNavigate(targetHash);
      else if (typeof ws?.navigate === 'function') ws.navigate(targetHash);
      else window.location.hash = targetHash;
    };

    return (
      <div
        key={row.id}
        className={`af-rail-wf-box${isOpen ? ' is-open' : ''}`}
        data-rail-nested={sec.id}
      >
        {!isOpen && (
          <>
            <span className="af-rail-wf-stack-back" aria-hidden="true" />
            <span className="af-rail-wf-stack-mid" aria-hidden="true" />
          </>
        )}
        <div
          className={`af-rail-wf-box-card${isCurrent ? ' is-current' : ''}${locked ? ' is-locked' : ''}`}
        >
          <a
            ref={sectionId === sec.id ? currentItemRef : null}
            className={`af-rail-row-main${locked ? ' is-muted' : ''}`}
            href={hrefFor(sec.id)}
            aria-current={sectionId === sec.id ? 'page' : undefined}
            title={`${sec.title}: ${subLabel}`}
          >
            <ProgressRing percent={pct} state={ringState} size={24} />
            <span className="af-rail-row-copy">
              <span className="af-rail-row-head is-strong">
                {idx && <span className="af-rail-row-idx">{idx}</span>}
                {idx ? ' ' : null}
                <span className="af-rail-title af-rail-title--wrap">{sec.title}</span>
              </span>{' '}
              <span className="af-rail-row-sub is-wf">
                <NestedLayersIcon size={13} />
                {nestedNewCount > 0 && mode !== 'strip' && (
                  <>
                    <span className="af-fresh-pill">{`${nestedNewCount} new`}</span>{' '}
                  </>
                )}
                <span>{subLabel}</span>
              </span>
            </span>
            {nestedNewCount > 0 && mode === 'strip' && (
              <>
                {' '}
                <span className="af-fresh-pill">{`${nestedNewCount} new`}</span>
              </>
            )}
            <span className="af-rail-cat-icons">
              <CategoryIcon category={rowCat} size={13} />
              {rowAlso.map((extra) => (
                <CategoryIcon key={extra} category={extra} size={13} />
              ))}
            </span>
            {rightText && (
              <>
                {' '}
                <span className={`af-rail-row-pct${lp?.state === 'done' ? ' is-done' : ''}`}>
                  {rightText}
                </span>
              </>
            )}
          </a>
          {canExpand && (
            <button
              type="button"
              className="af-rail-row-chev"
              aria-expanded={isOpen}
              aria-label={`${isOpen ? 'Close' : 'Open'} ${sec.title}`}
              onClick={() =>
                toggleFoldKey(openKey, () => {
                  if (!isCustomWfStep && activeTargetId) {
                    progressCtx?.loadSectionChildren?.(activeTargetId, childType);
                  }
                })
              }
            >
              <ChevronSvg />
            </button>
          )}
        </div>
        {isOpen && (
          <div className="af-rail-wf-body">
            {isCustomWfStep
              ? renderNestedLessonTree(lp?.nested?.lessons || [], sec.nestedWorkflow, sec.id, 2)
              : renderNestedTargetsList(sectionChildren, childType, navigateToNested, 2)}
          </div>
        )}
      </div>
    );
  };

  const renderSectionRow = (row) => {
    const sec = row.sec;
    if (sec.kind === 'workflow' || sec.kind === 'custom-workflow') {
      return renderNestedSectionRow(row);
    }

    const idx = indexMap.get(sec.id) || '';
    const isCurrent = sectionId === sec.id;
    const stats = sectionStats.get(sec.id) || { running: false, failed: 0, needsSetupChosen: 0 };
    const lp = lessonProgressByPath.get(sec.id) || null;
    const locked = isSectionLocked(sec);
    const freshly = isSectionFreshlyUnlocked(sec);
    const needsMeta = sec.needs ? dataKeyMeta(sec.needs) : null;
    const whyText = locked && needsMeta
      ? needsMeta.railHint
      : lp?.state === 'nothing'
        ? 'Nothing to do'
        : null;
    const showTree = mode === 'expanded' && !isFiltering;
    const guides = showTree ? (guideMap.get(row.id)?.guides || []) : [];
    const stem = showTree && Boolean(guideMap.get(row.id)?.hasChildren);

    const pct = lp ? lp.percent : 0;
    const runsAgain = !locked && lp?.state === 'done' && stats.running;
    const ringState = locked ? 'locked' : runsAgain ? 'running' : (lp?.state || 'open');
    const rightText = locked
      ? ''
      : lp?.state === 'skipped'
        ? 'Skipped'
        : lp?.state === 'nothing'
          ? ''
          : lp
            ? `${pct}%`
            : '';

    const lessonNewCount = Number(ws?.lessonNewCounts?.[sec.id]) || 0;
    const rowCat = lp?.category || sec.category || defaultCategoryForBase(wfKey);
    const rowAlso = Array.isArray(lp?.also) && lp.also.length > 0
      ? lp.also
      : (Array.isArray(sec.also) ? sec.also : []);
    const rowCatNames = [rowCat, ...rowAlso].map(categoryName).filter(Boolean).join(' and ');

    const collapsedAccessibleParts = [idx, sec.title];
    if (rowCatNames) collapsedAccessibleParts.push(`${rowCatNames}.`);
    if (locked && needsMeta) collapsedAccessibleParts.push(`locked, ${needsMeta.railHint.toLowerCase()}.`);
    else if (lp?.state === 'skipped') collapsedAccessibleParts.push('Skipped.');
    else if (lp?.state === 'nothing') collapsedAccessibleParts.push('Nothing to do.');
    else if (lp) collapsedAccessibleParts.push(`${pct}%.`);
    if (lessonNewCount > 0) collapsedAccessibleParts.push(`${lessonNewCount} new.`);
    if (stats.running) collapsedAccessibleParts.push('Running.');
    if (stats.failed > 0) {
      collapsedAccessibleParts.push(stats.failed === 1 ? '1 tool failed.' : `${stats.failed} tools failed.`);
    }
    if (stats.needsSetupChosen > 0) {
      collapsedAccessibleParts.push(
        stats.needsSetupChosen === 1 ? '1 tool needs setup.' : `${stats.needsSetupChosen} tools need setup.`
      );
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
        title={mode === 'collapsed' ? collapsedLabel : (whyText ? `${sec.title}: ${whyText}` : sec.title)}
        aria-label={mode === 'collapsed' ? collapsedLabel : undefined}
      >
        <TreeGuides guides={guides} stem={stem} />
        <ProgressRing percent={pct} state={ringState} size={20} />
        {mode !== 'collapsed' && (
          <>
            <span className="af-rail-tx">
              <span className="af-rail-row-head">
                {idx && <span className="af-rail-row-idx">{idx}</span>}
                {idx ? ' ' : null}
                <span className="af-rail-title af-rail-title--wrap">{sec.title}</span>
              </span>
              {whyText && (
                <>
                  {' '}
                  <span className="af-rail-why">
                    {locked && (
                      <>
                        <span className="visually-hidden">locked,</span>{' '}
                      </>
                    )}
                    {whyText}
                  </span>
                </>
              )}
            </span>{' '}
          </>
        )}
        <span className="af-rail-end">
          {stats.running && (
            <>
              {!runsAgain && <span className="af-rail-spin" aria-hidden="true" />}
              <span className="visually-hidden">Running.</span>{' '}
            </>
          )}
          {stats.failed > 0 && (
            <>
              <i className="bi bi-exclamation-circle af-rail-fail" aria-hidden="true" />
              <span className="visually-hidden">
                {stats.failed === 1 ? '1 tool failed.' : `${stats.failed} tools failed.`}
              </span>{' '}
            </>
          )}
          {stats.needsSetupChosen > 0 && (
            <>
              <span className="af-rail-dot" aria-hidden="true" />
              <span className="visually-hidden">
                {stats.needsSetupChosen === 1 ? '1 tool needs setup.' : `${stats.needsSetupChosen} tools need setup.`}
              </span>{' '}
            </>
          )}
          {mode !== 'collapsed' && lessonNewCount > 0 && (
            <span className="af-fresh-pill">{`${lessonNewCount} new`}</span>
          )}
          {mode !== 'collapsed' && (
            <span className="af-rail-cat-icons">
              <CategoryIcon category={rowCat} size={13} />
              {rowAlso.map((extra) => (
                <CategoryIcon key={extra} category={extra} size={13} />
              ))}
            </span>
          )}
          {mode !== 'collapsed' && rightText && (
            <span className={`af-rail-row-pct${lp?.state === 'done' ? ' is-done' : ''}`}>
              {rightText}
            </span>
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
        onClick={() => toggleFoldKey(parentSec.id)}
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

  const renderHomeCard = () => {
    const isCurrent = sectionId === 'overview';
    const totalPct = progress ? progress.percent : 0;
    const doneLessons = progress ? progress.lessons_done : 0;
    const totalLessons = progress ? progress.lessons_total : orderedSections.length;
    const wfTitle = workflowLabelFor(workflow, ws);
    const subText = `${doneLessons} of ${totalLessons} lessons done`;
    const categories = Array.isArray(progress?.categories) ? progress.categories : [];
    const showCategoryBars = categories.length > 1;
    const isAt100 = totalPct >= 100 && totalLessons > 0;

    const goOverview = () => {
      const targetHash = hrefFor('overview');
      if (typeof onNavigate === 'function') onNavigate(targetHash);
      else if (typeof ws?.navigate === 'function') ws.navigate(targetHash);
      else window.location.hash = targetHash;
    };

    if (mode === 'collapsed') {
      const label = `${wfTitle} overview, ${totalPct}%, ${subText}`;
      return (
        <a
          ref={isCurrent ? currentItemRef : null}
          className="af-rail-item af-rail-overview"
          href={hrefFor('overview')}
          aria-current={isCurrent ? 'page' : undefined}
          title={label}
          aria-label={label}
        >
          <ProgressRing percent={totalPct} state={isAt100 ? 'done' : 'open'} size={22} />
        </a>
      );
    }

    return (
      <div className={`af-rail-home-wrap${isCurrent ? ' is-current' : ''}`}>
        <a
          ref={isCurrent ? currentItemRef : null}
          className="af-rail-home"
          href={hrefFor('overview')}
          aria-current={isCurrent ? 'page' : undefined}
        >
          <span className="af-rail-home-top">
            <span className="af-rail-home-title">{wfTitle}</span>{' '}
            <span className="af-rail-home-pct">{`${totalPct}%`}</span>
          </span>{' '}
          {showCategoryBars ? (
            <span className="af-rail-cat-bars" aria-label="Progress by category">
              {categories.map((cat) => (
                <span key={cat.key} className="af-rail-cat-row">
                  <CategoryIcon category={cat.key} size={12} decorative />
                  <span className="af-rail-cat-name">{categoryName(cat.key)}</span>
                  <span className="af-rail-cat-track" aria-hidden="true">
                    <span className="af-rail-cat-fill" style={{ width: `${cat.percent}%` }} />
                  </span>
                  <span className="af-rail-cat-pct">{`${cat.percent}%`}</span>
                </span>
              ))}
            </span>
          ) : (
            <>
              <span className="af-rail-home-bar" aria-hidden="true">
                <span style={{ width: `${totalPct}%` }} />
              </span>{' '}
              <span className="af-rail-home-sub">{subText}</span>
            </>
          )}
        </a>
        {isAt100 && mode !== 'strip' && (
          <button
            type="button"
            className="af-rail-back-btn"
            onClick={goOverview}
          >
            <svg
              aria-hidden="true"
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <path d="M9 14L4 9l5-5" />
              <path d="M20 20v-7a4 4 0 0 0-4-4H4" />
            </svg>
            <span>Back to recon</span>
          </button>
        )}
      </div>
    );
  };

  return (
    <nav
      id="af-workflow-rail"
      className={`af-rail af-rail--${mode}`}
      data-mode={mode}
      aria-label="Workflow lessons"
    >
      {showFind && (
        <div className="af-rail-find">
          <div className="af-rail-find-wrap">
            <i className="bi bi-search af-rail-find-ico" aria-hidden="true" />
            <input
              ref={findInputRef}
              type="search"
              className="af-input af-rail-find-input"
              aria-label="Find a lesson"
              placeholder="Find a lesson"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={handleFindKeyDown}
            />
          </div>
        </div>
      )}

      <div className="af-rail-list">
        {!isFiltering && renderHomeCard()}

        {isFiltering && visibleRows.length === 0 ? (
          <div className="af-rail-empty">
            <p>{`No lesson matches "${trimmedQuery}".`}</p>
            <Button tier="link" size="sm" onClick={() => setQuery('')}>
              Clear
            </Button>
          </div>
        ) : (
          <div className="af-rail-tree-list">
            {visibleRows.map((row) => {
              if (row.kind === 'fold') return renderFoldRow(row);
              return renderSectionRow(row);
            })}
          </div>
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
