import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { TOOL_NAMES } from '../../data/toolNames';
import { AUTO_SCAN_STEP_SECTION } from '../../utils/autoScanConstants';
import { dataKeyMeta } from './dataKeys';
import { headlineOf, placementsFor, providersForDataKey } from './derive';

function isAutoScanLive(autoScan) {
  const st = autoScan?.status;
  return st === 'running' || st === 'pausing' || st === 'paused' || st === 'resuming' || st === 'cancelling';
}

export function isSectionRunning(section, workflow, ws = {}, store = null) {
  if (!section || !workflow) return false;
  const wfKey = workflow.workflow;
  const sectionKey = `${wfKey}/${section.id}`;

  for (const s of workflow.sections || []) {
    for (const job of s.jobs || []) {
      const targetSecId = typeof job.sectionFor === 'function' ? job.sectionFor(ws || {}) : s.id;
      if (targetSecId !== section.id) continue;
      if (typeof job.busy === 'function' && job.busy(ws || {})) return true;
      if (store) {
        const snap = store.get(job.key);
        if (snap && snap.isLive) {
          const matchesRound = !snap.sectionKey || snap.sectionKey === sectionKey || !job.sectionFor;
          if (matchesRound) return true;
        }
      }
    }
  }

  if (wfKey === 'wildcard' && ws?.autoScan && isAutoScanLive(ws.autoScan)) {
    if (AUTO_SCAN_STEP_SECTION[ws.autoScan.currentStep] === section.id) {
      return true;
    }
  }

  return false;
}

export function sectionHasEverRun(section, workflow, ws = {}, store = null) {
  if (!section || !workflow) return false;
  const wfKey = workflow.workflow;
  const sectionKey = `${wfKey}/${section.id}`;

  for (const job of section.jobs || []) {
    if (store) {
      const snap = store.get(job.key);
      if (snap && (snap.hasEverRun || (snap.status && snap.status !== 'not_run'))) {
        const matchesRound = !snap.sectionKey || snap.sectionKey === sectionKey || !job.sectionFor;
        if (matchesRound) return true;
      }
    }
  }
  const hl = headlineOf(section, ws);
  if (hl && hl.value !== null && hl.value !== undefined) return true;
  return false;
}

export function sectionHasOwnResults(section, ws = {}) {
  if (!section) return false;
  const hl = headlineOf(section, ws);
  return typeof hl?.value === 'number' && hl.value > 0;
}

/**
 * Computes which sections in a workflow are locked.
 * A step is locked ONLY when:
 * - targetData explicitly says `false` for `section.needs` (loading/error/missing key = OPEN)
 * - nothing in the step is currently running
 * - the step has no results of its own
 */
export function computeSectionLocks(workflow, targetData, ws = {}, store = null) {
  const locks = {};
  if (!workflow || !targetData || typeof targetData !== 'object') return locks;

  for (const sec of workflow.sections || []) {
    if (!sec.needs) continue;
    if (targetData[sec.needs] !== false) continue;
    if (isSectionRunning(sec, workflow, ws, store)) continue;
    if (sectionHasOwnResults(sec, ws)) continue;
    const meta = dataKeyMeta(sec.needs);
    locks[sec.id] = {
      locked: true,
      needsKey: sec.needs,
      railHint: meta ? meta.railHint : `Needs ${sec.needs}`,
    };
  }
  return locks;
}

/**
 * Finds the first provider step in the workflow that gives `section.needs`.
 * If that provider is itself locked, walks up its dependency chain to find
 * the first provider step that can actually run right now.
 */
export function resolveRunnableProvider(section, workflow, sectionLocks = {}) {
  if (!section || !workflow || !section.needs) {
    return { immediateProviders: [], runnableProvider: null };
  }
  const immediateProviders = providersForDataKey(section.needs, workflow.sections || []);
  if (immediateProviders.length === 0) {
    return { immediateProviders: [], runnableProvider: null };
  }

  const visited = new Set([section.id]);
  let candidate = immediateProviders[0];
  while (candidate && sectionLocks && sectionLocks[candidate.id]?.locked && candidate.needs) {
    if (visited.has(candidate.id)) break;
    visited.add(candidate.id);
    const upstream = providersForDataKey(candidate.needs, workflow.sections || []);
    if (upstream.length === 0) break;
    candidate = upstream[0];
  }

  return { immediateProviders, runnableProvider: candidate || immediateProviders[0] };
}

/**
 * Builds the heading, explanatory copy, CTA button, and waiting tools list for a locked step.
 */
export function computeLockedStepCopy({
  section,
  workflow,
  targetName = 'this target',
  targetData = null,
  sectionLocks = {},
  store = null,
  ws = {},
}) {
  const displayTarget = targetName || 'this target';

  // If this step is locked by incoming workflow lines (parent / after) rather than missing data:
  const needsMissing = Boolean(section?.needs && targetData && targetData[section.needs] === false);
  const incomingIds = [];
  if (section?.parent) incomingIds.push(section.parent);
  for (const a of section?.after || []) {
    if (a && !incomingIds.includes(a)) incomingIds.push(a);
  }
  if (!needsMissing && incomingIds.length > 0 && workflow?.sections) {
    const byId = new Map(workflow.sections.map((s) => [s.id, s]));
    const lpList = ws?.targetProgress?.lessons || [];
    const lpByPath = new Map(lpList.map((l) => [l.path, l]));
    const unfinished = incomingIds
      .map((id) => byId.get(id))
      .filter((s) => {
        if (!s) return false;
        const st = lpByPath.get(s.id)?.state;
        return st !== 'done' && st !== 'skipped' && st !== 'nothing';
      });
    const firstUp = unfinished[0] || byId.get(incomingIds[0]) || null;
    const names = (unfinished.length > 0 ? unfinished : [firstUp].filter(Boolean)).map((s) => s.title);
    return {
      heading: 'Locked until earlier steps finish',
      body: names.length > 0
        ? `Finish or skip ${names.join(', ')} first. This step opens by itself once every incoming line is done or skipped.`
        : 'Finish or skip every step feeding this one to open it.',
      ctaLabel: firstUp ? `Open ${firstUp.title}` : 'Open Overview',
      ctaSectionId: firstUp ? firstUp.id : 'overview',
      waitingTools: [],
    };
  }

  const meta = dataKeyMeta(section?.needs);
  const label = meta?.label || section?.needs || 'required data';
  const heading = `Locked until there are ${label}`;

  const { immediateProviders, runnableProvider } = resolveRunnableProvider(
    section,
    workflow,
    sectionLocks
  );

  const ctaTarget = runnableProvider || immediateProviders[0] || null;
  const ctaLabel = ctaTarget ? `Open ${ctaTarget.title}` : 'Open Overview';
  const ctaSectionId = ctaTarget ? ctaTarget.id : 'overview';

  const runningProvider = immediateProviders.find((p) => isSectionRunning(p, workflow, ws, store));
  const ranProvider = immediateProviders.find((p) => sectionHasEverRun(p, workflow, ws, store));

  let body;
  if (section?.needs === 'network_ranges' && targetData?.raw_network_ranges === true) {
    const providerName = ctaTarget ? ctaTarget.title : 'ASN and network ranges';
    body = `${displayTarget} has raw network ranges ready to consolidate. Open ${providerName} and run Consolidate network ranges to unlock this step.`;
  } else if (runningProvider) {
    body = `${runningProvider.title} is running now. This step unlocks by itself as soon as it finds ${label}.`;
  } else if (ranProvider && immediateProviders.every((p) => !sectionLocks?.[p.id]?.locked)) {
    body = `${ranProvider.title} ran and found no ${label}. Run another source or add some by hand, and this step unlocks by itself.`;
  } else if (ctaTarget) {
    body = `This step works on ${label}, and ${displayTarget} has none yet. It unlocks by itself as soon as ${ctaTarget.title} finds the first one.`;
  } else {
    body = `This step works on ${label}, and ${displayTarget} has none yet.`;
  }

  const waitingTools = [];
  const seen = new Set();
  for (const p of placementsFor(section, { includeSteps: true })) {
    if (p.kind === 'pipeline' && !p.tool) continue;
    const name = (p.tool && TOOL_NAMES[p.tool]?.name) || p.name || p.title || p.tool;
    if (name && !seen.has(name)) {
      seen.add(name);
      waitingTools.push(name);
    }
  }
  if (waitingTools.length === 0 && section?.kind === 'workflow') {
    waitingTools.push(section.title);
  }

  return {
    heading,
    body,
    ctaLabel,
    ctaSectionId,
    waitingTools,
  };
}

/**
 * Returns section IDs whose `needs` key flipped from false to true between prevData and nextData.
 */
export function diffUnlockedSections(workflow, prevData, nextData) {
  if (!workflow || !prevData || !nextData) return [];
  const unlocked = [];
  for (const sec of workflow.sections || []) {
    if (!sec.needs) continue;
    if (prevData[sec.needs] === false && nextData[sec.needs] === true) {
      unlocked.push(sec.id);
    }
  }
  return unlocked;
}

/**
 * Fetches GET /api/scopetarget/{id}/data and tracks freshly unlocked sections on the same target.
 * Loading, error, or missing key always leaves steps open.
 */
export function useTargetDataLocks({
  activeTarget,
  workflow,
  routeSectionId,
  scanStore,
  refreshSignal,
}) {
  const targetId = activeTarget?.id || null;
  const [targetData, setTargetData] = useState(null);
  const [freshlyUnlockedIds, setFreshlyUnlockedIds] = useState([]);
  const [manualTick, setManualTick] = useState(0);

  const prevDataRef = useRef({ targetId: null, data: null });
  const activeTargetIdRef = useRef(targetId);
  activeTargetIdRef.current = targetId;

  // Reset immediately on target switch so new targets start open while loading
  useEffect(() => {
    setTargetData(null);
    setFreshlyUnlockedIds([]);
    prevDataRef.current = { targetId, data: null };
  }, [targetId]);

  const refreshTargetData = useCallback(() => {
    setManualTick((n) => n + 1);
  }, []);

  // Re-fetch when any live run finishes in scanStore
  useEffect(() => {
    if (!scanStore || typeof scanStore.subscribe !== 'function') return undefined;
    let prevLiveCount = 0;
    const countLive = () => {
      if (typeof scanStore.getAll === 'function') {
        return scanStore.getAll().filter((s) => s && s.isLive).length;
      }
      return 0;
    };
    prevLiveCount = countLive();
    return scanStore.subscribe(() => {
      const nextLiveCount = countLive();
      if (nextLiveCount < prevLiveCount) {
        setManualTick((n) => n + 1);
      }
      prevLiveCount = nextLiveCount;
    });
  }, [scanStore]);

  // Debounced fetch when target, section, data signals, or scan finishes change
  useEffect(() => {
    if (!targetId) return undefined;
    let cancelled = false;
    const controller = typeof AbortController === 'function' ? new AbortController() : null;

    const timer = setTimeout(async () => {
      try {
        const res = await fetch(`/api/scopetarget/${targetId}/data`, {
          signal: controller?.signal,
        });
        if (cancelled || activeTargetIdRef.current !== targetId) return;
        if (!res.ok) {
          setTargetData(null);
          return;
        }
        const nextData = await res.json();
        if (cancelled || activeTargetIdRef.current !== targetId) return;
        if (!nextData || typeof nextData !== 'object') {
          setTargetData(null);
          return;
        }

        const prev = prevDataRef.current;
        if (prev.targetId === targetId && prev.data && workflow) {
          const newlyUnlocked = diffUnlockedSections(workflow, prev.data, nextData);
          if (newlyUnlocked.length > 0) {
            setFreshlyUnlockedIds((existing) => {
              const set = new Set(existing);
              for (const id of newlyUnlocked) set.add(id);
              return [...set];
            });
          }
        }
        prevDataRef.current = { targetId, data: nextData };
        setTargetData(nextData);
      } catch {
        if (!cancelled && activeTargetIdRef.current === targetId) {
          // Network/abort errors fail open so steps never falsely lock
        }
      }
    }, 60);

    return () => {
      cancelled = true;
      clearTimeout(timer);
      controller?.abort();
    };
  }, [targetId, routeSectionId, refreshSignal, manualTick, workflow]);

  // Clear freshly unlocked highlight once the user visits that section
  useEffect(() => {
    if (!routeSectionId) return;
    setFreshlyUnlockedIds((prev) => (prev.includes(routeSectionId) ? prev.filter((id) => id !== routeSectionId) : prev));
  }, [routeSectionId]);

  const dismissUnlockedSection = useCallback((sectionId) => {
    setFreshlyUnlockedIds((prev) => prev.filter((id) => id !== sectionId));
  }, []);

  const freshlyUnlockedSet = useMemo(() => new Set(freshlyUnlockedIds), [freshlyUnlockedIds]);

  return {
    targetData,
    freshlyUnlockedIds,
    freshlyUnlockedSet,
    dismissUnlockedSection,
    refreshTargetData,
  };
}
