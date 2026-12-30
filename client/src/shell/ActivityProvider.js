import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { useScanActivity } from '../scan/useScanState';
import {
  ACTIVITY_WINDOW_SECONDS,
  DEFAULT_POLL_IDLE_MS,
  DEFAULT_POLL_RUNNING_MS,
  mapServerActivityItem,
  mergeActivityJobs,
} from '../scan/activityMapper';
import { toActivityJob } from './ActivityDrawer';
import { defaultSectionLabelFor } from '../data/toolNames';
import { parseServerTime } from '../utils/formatters';
import useAssistantNotice from '../activity/useAssistantNotice';

const ActivityContext = createContext(null);

/**
 * Holds Activity drawer state, server GET /api/activity poller, and toolbar counts (BUILD-SPEC 1.14, 4.4.6).
 * Uses its own timer independent of cancelAllScanPolls so cross-target runs survive target switches.
 */
export function ActivityProvider({
  activeTarget = null,
  scopeTargets = [],
  autoScan = null,
  onNavigateHash = null,
  onSelectTarget = null,
  sectionLabelFor = defaultSectionLabelFor,
  hasSectionRoutes = false,
  pollServer = true,
  openDrawerRef = null,
  recordFreshFindsRef = null,
  children,
}) {
  const { running: clientRunningScans, recent: clientRecentScans } = useScanActivity();
  const [isOpen, setIsOpen] = useState(false);
  const [scrollToFinishedToken, setScrollToFinishedToken] = useState(0);
  const [serverItems, setServerItems] = useState([]);
  // Set while an AI assistant has used the framework in the last minute.
  const [assistant, setAssistant] = useState(null);
  const [unreadNewCount, setUnreadNewCount] = useState(0);
  const [freshByRun, setFreshByRun] = useState({});
  const activityButtonRef = useRef(null);
  const pollTimerRef = useRef(null);
  const mountedRef = useRef(true);
  const pollNowRef = useRef(null);
  const isOpenRef = useRef(false);
  isOpenRef.current = isOpen;

  const openDrawer = useCallback(({ scrollToFinished = false } = {}) => {
    setIsOpen(true);
    setUnreadNewCount(0);
    if (scrollToFinished) {
      setScrollToFinishedToken((n) => n + 1);
    }
  }, []);

  if (openDrawerRef) {
    openDrawerRef.current = openDrawer;
  }

  const recordFreshFinds = useCallback(({ toolKey, runId, newCount = 0, backCount = 0 } = {}) => {
    const total = (Number(newCount) || 0) + (Number(backCount) || 0);
    if (total <= 0) return;
    if (!isOpenRef.current) {
      setUnreadNewCount((prev) => prev + total);
    }
    if (toolKey) {
      setFreshByRun((prev) => {
        const next = { ...prev };
        const payload = { new: Number(newCount) || 0, back: Number(backCount) || 0 };
        if (runId) next[`${toolKey}:${runId}`] = payload;
        next[`${toolKey}:latest`] = payload;
        return next;
      });
    }
  }, []);

  if (recordFreshFindsRef) {
    recordFreshFindsRef.current = recordFreshFinds;
  }

  const closeDrawer = useCallback((returnFocus = false) => {
    setIsOpen(false);
    if (returnFocus) {
      setTimeout(() => {
        activityButtonRef.current?.focus();
      }, 0);
    }
  }, []);

  const toggleDrawer = useCallback(() => {
    setIsOpen((prev) => {
      const next = !prev;
      if (next) setUnreadNewCount(0);
      return next;
    });
  }, []);

  // Dedicated cross-target Activity poller (4.4.6): respects poll_after_ms and pauses while hidden.
  useEffect(() => {
    mountedRef.current = true;
    if (!pollServer || typeof fetch !== 'function') {
      return () => {
        mountedRef.current = false;
      };
    }

    const clearTimer = () => {
      if (pollTimerRef.current) {
        clearTimeout(pollTimerRef.current);
        pollTimerRef.current = null;
      }
    };

    const scheduleNext = (delayMs) => {
      clearTimer();
      if (!mountedRef.current) return;
      if (typeof document !== 'undefined' && document.hidden) return;
      const clamped = Math.min(60000, Math.max(1000, Number(delayMs) || DEFAULT_POLL_IDLE_MS));
      pollTimerRef.current = setTimeout(() => {
        pollOnce();
      }, clamped);
    };

    const pollOnce = async () => {
      clearTimer();
      if (!mountedRef.current) return;
      if (typeof document !== 'undefined' && document.hidden) return;

      let nextDelay = DEFAULT_POLL_IDLE_MS;
      try {
        const res = await fetch(
          `/api/activity?window_seconds=${ACTIVITY_WINDOW_SECONDS}&include_finished=true`
        );
        if (!mountedRef.current) return;
        if (res && res.ok) {
          const data = await res.json();
          if (!mountedRef.current) return;
          const fetchedAtMs = Date.now();
          const serverTimeMs = parseServerTime(data?.server_time);
          const serverOffsetMs = serverTimeMs !== null ? fetchedAtMs - serverTimeMs : 0;
          const mapped = Array.isArray(data?.items)
            ? data.items
                .map((item) => mapServerActivityItem(item, { serverOffsetMs, sectionLabelFor }))
                .filter(Boolean)
            : [];
          setServerItems(mapped);
          setAssistant(data?.assistant || null);
          nextDelay =
            typeof data?.poll_after_ms === 'number'
              ? data.poll_after_ms
              : (data?.running_count > 0 ? DEFAULT_POLL_RUNNING_MS : DEFAULT_POLL_IDLE_MS);
        }
      } catch {
        // Degrade silently when backend endpoint is unavailable or offline.
      }
      scheduleNext(nextDelay);
    };

    pollNowRef.current = pollOnce;

    const handleVisibility = () => {
      if (typeof document !== 'undefined' && document.hidden) {
        clearTimer();
      } else {
        pollOnce();
      }
    };

    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', handleVisibility);
    }

    pollOnce();

    return () => {
      mountedRef.current = false;
      pollNowRef.current = null;
      clearTimer();
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', handleVisibility);
      }
    };
  }, [pollServer, sectionLabelFor]);

  const refreshActivity = useCallback(() => {
    pollNowRef.current?.();
  }, []);

  const clientRunningJobs = useMemo(
    () => (clientRunningScans || []).map(toActivityJob).filter(Boolean),
    [clientRunningScans]
  );

  const clientRecentJobs = useMemo(
    () => (clientRecentScans || []).map(toActivityJob).filter(Boolean),
    [clientRecentScans]
  );

  const merged = useMemo(
    () =>
      mergeActivityJobs({
        clientRunning: clientRunningJobs,
        clientRecent: clientRecentJobs,
        serverItems,
        activeTargetId: activeTarget?.id || null,
      }),
    [clientRunningJobs, clientRecentJobs, serverItems, activeTarget?.id]
  );

  const running = merged.running;
  const recent = merged.recent;

  const pausedCount = useMemo(
    () => running.filter((s) => s.status === 'paused').length,
    [running]
  );
  const activeRunningCount = running.length - pausedCount;
  const needsOkCount = 0; // Phase 7 approval queue (out of go-live scope)
  const liveCount = running.length + needsOkCount;
  const anyRunning = activeRunningCount > 0;

  const switchToTarget = useCallback(
    (targetId, targetHash = null) => {
      if (!targetId) return;
      const found = (scopeTargets || []).find((t) => String(t.id) === String(targetId));
      if (typeof onSelectTarget === 'function') {
        onSelectTarget(found || { id: targetId }, targetHash);
      }
      if (targetHash && typeof onNavigateHash === 'function') {
        onNavigateHash(targetHash);
      }
    },
    [scopeTargets, onSelectTarget, onNavigateHash]
  );

  useAssistantNotice(assistant, onNavigateHash);

  const value = useMemo(
    () => ({
      isOpen,
      openDrawer,
      closeDrawer,
      toggleDrawer,
      refreshActivity,
      scrollToFinishedToken,
      activityButtonRef,
      running,
      recent,
      liveCount,
      activeRunningCount,
      pausedCount,
      needsOkCount,
      anyRunning,
      unreadNewCount,
      freshByRun,
      recordFreshFinds,
      activeTarget,
      scopeTargets,
      autoScan,
      assistant,
      onNavigateHash,
      onSelectTarget: switchToTarget,
      hasSectionRoutes,
    }),
    [
      isOpen,
      openDrawer,
      closeDrawer,
      toggleDrawer,
      refreshActivity,
      scrollToFinishedToken,
      running,
      recent,
      liveCount,
      activeRunningCount,
      pausedCount,
      needsOkCount,
      anyRunning,
      unreadNewCount,
      freshByRun,
      recordFreshFinds,
      activeTarget,
      scopeTargets,
      autoScan,
      assistant,
      onNavigateHash,
      switchToTarget,
      hasSectionRoutes,
    ]
  );

  return (
    <ActivityContext.Provider value={value}>
      {children}
    </ActivityContext.Provider>
  );
}

export function useActivity() {
  return useContext(ActivityContext);
}

export default ActivityProvider;
