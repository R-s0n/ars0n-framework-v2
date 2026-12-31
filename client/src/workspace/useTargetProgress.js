import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { apiFetch } from '../utils/apiClient';

const TargetProgressContext = createContext(null);

const TERMINAL_SCAN_STATUSES = new Set([
  'completed',
  'partial',
  'failed',
  'cancelled',
  'interrupted',
]);

/**
 * Loads server-authoritative target progress from GET /api/scopetarget/{id}/progress
 * and handles mark writes via PUT /api/scopetarget/{id}/progress/marks.
 * The client never calculates percentages on its own.
 */
export function useTargetProgressState({
  targetId = null,
  workflowId = null,
  workflowVersion = '',
  turnedOffSig = '',
  scopeTargetsCount = 0,
  scanStore = null,
  hasRunningChildren = false,
  refreshSignal = '',
} = {}) {
  const [progress, setProgress] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [childProgressMap, setChildProgressMap] = useState({});
  const [sectionChildrenMap, setSectionChildrenMap] = useState({});
  const [markingStep, setMarkingStep] = useState(null);

  const reqSeqRef = useRef(0);
  const targetIdRef = useRef(targetId);
  targetIdRef.current = targetId;
  const childInFlightRef = useRef(new Set());
  const sectionChildrenInFlightRef = useRef(new Set());

  const reload = useCallback(async ({ clearChildCache = false } = {}) => {
    if (!targetId) {
      setProgress(null);
      setLoading(false);
      setError(null);
      return null;
    }
    const seq = ++reqSeqRef.current;
    setLoading((prev) => prev || !progress || progress.target_id !== targetId);
    try {
      const data = await apiFetch(`/api/scopetarget/${encodeURIComponent(targetId)}/progress`);
      if (seq !== reqSeqRef.current) return null;
      if (!data || typeof data !== 'object') {
        throw new Error('Invalid progress response');
      }
      setProgress(data);
      setError(null);
      if (clearChildCache) {
        setChildProgressMap({});
        setSectionChildrenMap({});
      }
      return data;
    } catch (err) {
      if (seq === reqSeqRef.current) {
        setError(err?.message || 'Could not load progress.');
      }
      return null;
    } finally {
      if (seq === reqSeqRef.current) {
        setLoading(false);
      }
    }
  }, [targetId]); // eslint-disable-line react-hooks/exhaustive-deps

  // Reload on target switch, workflow change, tool preference change, or child target list changes.
  useEffect(() => {
    setChildProgressMap({});
    setSectionChildrenMap({});
    if (!targetId) {
      setProgress(null);
      setLoading(false);
      setError(null);
      return;
    }
    reload();
  }, [targetId, workflowId, workflowVersion, turnedOffSig, scopeTargetsCount, reload]);

  // Reload whenever any scan finishes in the scan store.
  useEffect(() => {
    if (!scanStore || typeof scanStore.onTransition !== 'function' || !targetId) {
      return undefined;
    }
    return scanStore.onTransition((evt) => {
      if (!evt) return;
      if (TERMINAL_SCAN_STATUSES.has(evt.to) || TERMINAL_SCAN_STATUSES.has(evt.status)) {
        reload();
      }
    });
  }, [scanStore, targetId, reload]);

  // Reload when something outside the scan store may have finished a step. The first signal of a
  // target is only remembered: the target switch above has already loaded it.
  const lastSignalRef = useRef({ targetId: null, signal: null });
  useEffect(() => {
    const last = lastSignalRef.current;
    lastSignalRef.current = { targetId, signal: refreshSignal };
    if (!targetId || last.targetId !== targetId || last.signal === refreshSignal) return undefined;
    const timer = setTimeout(() => reload(), 150);
    return () => clearTimeout(timer);
  }, [targetId, refreshSignal, reload]);

  // The browser extension records pages in another tab, so look again when this one comes back.
  useEffect(() => {
    if (!targetId || typeof document === 'undefined') return undefined;
    const onVisible = () => {
      if (document.visibilityState === 'visible') reload();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => document.removeEventListener('visibilitychange', onVisible);
  }, [targetId, reload]);

  // Poll at most every 10 seconds while child targets are actively running.
  useEffect(() => {
    if (!targetId || !hasRunningChildren) return undefined;
    const timer = setInterval(() => {
      reload();
    }, 10000);
    return () => clearInterval(timer);
  }, [targetId, hasRunningChildren, reload]);

  const setMark = useCallback(
    async ({ step, item = '', state = '', forTargetId = null }) => {
      const tid = forTargetId || targetId;
      if (!tid || !step) return null;
      const markKey = `${tid}|${step}|${item}`;
      setMarkingStep(markKey);
      try {
        const data = await apiFetch(
          `/api/scopetarget/${encodeURIComponent(tid)}/progress/marks`,
          {
            method: 'PUT',
            body: { step, item, state },
          }
        );
        if (!data || typeof data !== 'object') {
          throw new Error('Invalid progress response');
        }
        if (tid === targetIdRef.current) {
          // A reload that started before this mark was saved must not bring the old state back.
          reqSeqRef.current += 1;
          setLoading(false);
          setError(null);
          setProgress(data);
        } else if (tid !== targetId) {
          setChildProgressMap((prev) => ({ ...prev, [tid]: data }));
          // Also refresh the active parent target since its nested average may have changed.
          reload();
        }
        return data;
      } finally {
        setMarkingStep((prev) => (prev === markKey ? null : prev));
      }
    },
    [targetId, reload]
  );

  // Lazy-load one child target's lessons only when the user opens it in the sidebar.
  const loadChildProgress = useCallback(async (childTargetId, { force = false } = {}) => {
    if (!childTargetId) return null;
    if (!force && childInFlightRef.current.has(childTargetId)) return null;
    childInFlightRef.current.add(childTargetId);
    try {
      const data = await apiFetch(`/api/scopetarget/${encodeURIComponent(childTargetId)}/progress`);
      if (!data || typeof data !== 'object') return null;
      setChildProgressMap((prev) => ({ ...prev, [childTargetId]: data }));
      return data;
    } catch {
      return null;
    } finally {
      childInFlightRef.current.delete(childTargetId);
    }
  }, []);

  // Lazy-load a parent's children list for a nested workflow box in the sidebar.
  const loadSectionChildren = useCallback(async (parentId, childType, { force = false } = {}) => {
    if (!parentId || !childType) return null;
    const cacheKey = `${parentId}:${childType}`;
    if (!force && sectionChildrenInFlightRef.current.has(cacheKey)) return null;
    sectionChildrenInFlightRef.current.add(cacheKey);
    try {
      const data = await apiFetch(
        `/api/scopetarget/${encodeURIComponent(parentId)}/children?type=${encodeURIComponent(childType)}`
      );
      const items = Array.isArray(data?.items) ? data.items : [];
      setSectionChildrenMap((prev) => ({ ...prev, [cacheKey]: items }));
      return items;
    } catch {
      return null;
    } finally {
      sectionChildrenInFlightRef.current.delete(cacheKey);
    }
  }, []);

  const invalidateSectionChildren = useCallback((parentId, childType) => {
    if (!parentId || !childType) return;
    const cacheKey = `${parentId}:${childType}`;
    setSectionChildrenMap((prev) => {
      if (!(cacheKey in prev)) return prev;
      const next = { ...prev };
      delete next[cacheKey];
      return next;
    });
  }, []);

  return useMemo(
    () => ({
      progress,
      loading,
      error,
      reload,
      setMark,
      markingStep,
      childProgressMap,
      loadChildProgress,
      sectionChildrenMap,
      loadSectionChildren,
      invalidateSectionChildren,
    }),
    [
      progress,
      loading,
      error,
      reload,
      setMark,
      markingStep,
      childProgressMap,
      loadChildProgress,
      sectionChildrenMap,
      loadSectionChildren,
      invalidateSectionChildren,
    ]
  );
}

export function TargetProgressProvider({ value, children }) {
  return (
    <TargetProgressContext.Provider value={value}>
      {children}
    </TargetProgressContext.Provider>
  );
}

export function useOptionalTargetProgress() {
  return useContext(TargetProgressContext);
}

export function useTargetProgress() {
  const ctx = useContext(TargetProgressContext);
  if (!ctx) {
    throw new Error('useTargetProgress must be used inside TargetProgressProvider');
  }
  return ctx;
}

export function findLessonProgressAlongTrail(progress, trail) {
  if (!progress || !Array.isArray(trail) || trail.length === 0) return null;
  let lessonsList = Array.isArray(progress.lessons) ? progress.lessons : [];
  let found = null;
  for (let i = 0; i < trail.length; i += 1) {
    const seg = trail[i].segment;
    found = lessonsList.find((l) => l.path === seg) || null;
    if (!found) return null;
    if (i < trail.length - 1) {
      lessonsList = Array.isArray(found.nested?.lessons) ? found.nested.lessons : [];
    }
  }
  return found;
}
