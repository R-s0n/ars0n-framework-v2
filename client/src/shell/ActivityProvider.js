import React, { createContext, useCallback, useContext, useMemo, useRef, useState } from 'react';
import { useScanActivity } from '../scan/useScanState';

const ActivityContext = createContext(null);

/**
 * Holds Activity drawer open/close state and toolbar counts (BUILD-SPEC 1.14).
 * Reads running and recently finished jobs from the single scan store.
 */
export function ActivityProvider({
  activeTarget = null,
  autoScan = null,
  onNavigateHash = null,
  hasSectionRoutes = false,
  openDrawerRef = null,
  children,
}) {
  const { running, recent } = useScanActivity();
  const [isOpen, setIsOpen] = useState(false);
  const [scrollToFinishedToken, setScrollToFinishedToken] = useState(0);
  const activityButtonRef = useRef(null);

  const openDrawer = useCallback(({ scrollToFinished = false } = {}) => {
    setIsOpen(true);
    if (scrollToFinished) {
      setScrollToFinishedToken((n) => n + 1);
    }
  }, []);

  if (openDrawerRef) {
    openDrawerRef.current = openDrawer;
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
    setIsOpen((prev) => !prev);
  }, []);

  const pausedCount = useMemo(
    () => running.filter((s) => s.status === 'paused').length,
    [running]
  );
  const activeRunningCount = running.length - pausedCount;
  const needsOkCount = 0; // Phase 7 approval queue (out of go-live scope)
  const liveCount = running.length + needsOkCount;
  const anyRunning = activeRunningCount > 0;

  const value = useMemo(
    () => ({
      isOpen,
      openDrawer,
      closeDrawer,
      toggleDrawer,
      scrollToFinishedToken,
      activityButtonRef,
      running,
      recent,
      liveCount,
      activeRunningCount,
      pausedCount,
      needsOkCount,
      anyRunning,
      activeTarget,
      autoScan,
      onNavigateHash,
      hasSectionRoutes,
    }),
    [
      isOpen,
      openDrawer,
      closeDrawer,
      toggleDrawer,
      scrollToFinishedToken,
      running,
      recent,
      liveCount,
      activeRunningCount,
      pausedCount,
      needsOkCount,
      anyRunning,
      activeTarget,
      autoScan,
      onNavigateHash,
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
