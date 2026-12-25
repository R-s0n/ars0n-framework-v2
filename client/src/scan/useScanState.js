import { useCallback, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { useScanStoreContext } from './ScanStateProvider';
import { useNow } from './useNow';
import { CANCEL_ROUTES, shouldConfirmCancel, buildCancelConfirm } from './cancelRoutes';
import { WORKFLOW_CARDS } from '../data/workflowCards';
import { showToast } from '../components/ui/ToastProvider';

const noopSubscribe = () => () => {};

function useStoreVersion(store) {
  return useSyncExternalStore(
    store ? store.subscribe : noopSubscribe,
    () => (store ? store.getVersion() : 0),
    () => 0
  );
}

/**
 * Read a single tool's ScanState from the workspace scan store (BUILD-SPEC 2.11.5).
 */
export function useScanState(toolKey) {
  const store = useScanStoreContext();
  useStoreVersion(store);
  if (!store) {
    return {
      toolKey,
      status: 'not_run',
      label: 'Not run',
      tone: 'off',
      isLive: false,
      isBusy: false,
      canCancel: false,
    };
  }
  return store.get(toolKey);
}

/**
 * Live elapsed duration in ms, ticking once per second only while scan.isLive (BUILD-SPEC 2.11.5).
 */
export function useElapsed(scan) {
  const enabled = Boolean(scan?.isLive && scan?.startedAt);
  const now = useNow('second', enabled);
  if (!enabled) return null;
  return Math.max(0, now - scan.startedAt);
}

/**
 * Track whether a card is visible on screen so finish toasts fire only when off-screen (2.11.5).
 */
export function useCardVisibility(toolKey) {
  const store = useScanStoreContext();
  const observerRef = useRef(null);

  return useCallback(
    (node) => {
      if (observerRef.current) {
        observerRef.current.disconnect();
        observerRef.current = null;
      }
      if (!store || !toolKey) return;
      if (!node) {
        store.setVisible(toolKey, false);
        return;
      }
      if (typeof IntersectionObserver === 'undefined') {
        store.setVisible(toolKey, true);
        return;
      }
      const observer = new IntersectionObserver(
        (entries) => {
          const entry = entries[0];
          store.setVisible(toolKey, Boolean(entry && entry.intersectionRatio >= 0.25));
        },
        { threshold: [0, 0.25] }
      );
      observer.observe(node);
      observerRef.current = observer;
    },
    [store, toolKey]
  );
}

/**
 * Summarize live, queued, failed, needs-setup, and turned-off counts for a section (2.11.5).
 */
export function useSectionScanSummary(sectionKey, { extraBusyCount = 0, isTurnedOff = null, needsSetupKeys = null, chosenSetupKeys = null } = {}) {
  const store = useScanStoreContext();
  const version = useStoreVersion(store);

  return useMemo(() => {
    void version;
    const [workflow, section] = String(sectionKey || '').split('/');
    const placements = WORKFLOW_CARDS.filter(
      (p) => p.workflow === workflow && p.section === section && p.tool !== null
    );
    const toolKeys = new Set();
    placements.forEach((p) => {
      (p.toolKeys || []).forEach((k) => toolKeys.add(k));
    });

    let running = extraBusyCount || 0;
    let queued = 0;
    let failed = 0;
    let needsSetup = 0;
    let needsSetupChosen = 0;
    let turnedOff = 0;

    if (store) {
      for (const toolKey of toolKeys) {
        const off = typeof isTurnedOff === 'function' && Boolean(isTurnedOff(toolKey));
        if (off) {
          turnedOff += 1;
          continue;
        }
        const snap = store.get(toolKey);
        if (snap.sectionKey && snap.sectionKey !== sectionKey && toolKey === 'httpx') {
          continue;
        }
        if (snap.status === 'queued' || snap.queuedBehind) {
          queued += 1;
        } else if (snap.isLive) {
          running += 1;
        } else if (snap.status === 'failed') {
          failed += 1;
        }
        if (needsSetupKeys && needsSetupKeys.has(toolKey)) {
          needsSetup += 1;
        }
        if (chosenSetupKeys && chosenSetupKeys.has(toolKey)) {
          needsSetupChosen += 1;
        }
      }
    }

    return {
      running,
      queued,
      failed,
      needsSetup,
      needsSetupChosen,
      turnedOff,
      headline: null,
    };
  }, [store, version, sectionKey, extraBusyCount, isTurnedOff, needsSetupKeys, chosenSetupKeys]);
}

/**
 * Activity drawer data feed (BUILD-SPEC 2.11.9, 1.14).
 * Uses minute ticker so finished jobs age out cleanly after 10 minutes.
 */
export function useScanActivity() {
  const store = useScanStoreContext();
  const version = useStoreVersion(store);
  const minuteNow = useNow('minute', Boolean(store));

  return useMemo(() => {
    void version;
    if (!store) {
      return { running: [], recent: [], count: 0 };
    }
    const all = store.list();
    const running = all.filter((s) => s.isLive);
    const recent = store.getRecent(minuteNow);
    return {
      running,
      recent,
      count: running.length,
    };
  }, [store, version, minuteNow]);
}

/**
 * Scan cancel controller for cards and Activity drawer rows (BUILD-SPEC 2.11.7).
 * `start()` is added in Area 2a.
 */
export function useScanActions(toolKey) {
  const store = useScanStoreContext();
  const scan = useScanState(toolKey);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [confirmConfig, setConfirmConfig] = useState(null);
  const [cancelling, setCancelling] = useState(false);
  const [cancelError, setCancelError] = useState(null);

  const performCancel = useCallback(async () => {
    if (!store || !toolKey) return false;
    const routeFn = CANCEL_ROUTES[toolKey];
    if (!routeFn) return false;

    const current = store.get(toolKey);
    const spec = routeFn(current, { targetId: current.targetId });
    if (!spec) return false;

    setCancelError(null);
    setCancelling(true);
    setConfirmOpen(false);
    store.setOverride(toolKey, 'cancelling', 120000);

    try {
      if (spec.custom) {
        const fn = store.getCancelCallback(spec.custom);
        if (typeof fn === 'function') {
          await fn();
        }
        store.clearOverride(toolKey);
        return true;
      }

      const init = {
        method: spec.method || 'POST',
        headers: spec.body ? { 'Content-Type': 'application/json' } : undefined,
        body: spec.body ? JSON.stringify(spec.body) : undefined,
      };
      const res = await fetch(spec.url, init);
      const data = await res.json().catch(() => ({}));

      if (!res.ok || data.kill_error) {
        const msg = data.kill_error || data.message || data.error || `HTTP ${res.status}`;
        store.clearOverride(toolKey);
        setCancelError(msg);
        showToast({
          variant: 'danger',
          duration: 0,
          title: `Couldn't cancel ${current.name}`,
          message: msg,
        });
        return false;
      }

      if (data.cancelled === false) {
        store.clearOverride(toolKey);
        showToast({
          variant: 'info',
          title: `${current.name} already finished`,
          message: data.message || 'This scan already finished.',
        });
        if (typeof current.refresh === 'function') {
          current.refresh();
        }
        return true;
      }

      return true;
    } catch (err) {
      const msg = err?.message || 'Could not reach the server.';
      store.clearOverride(toolKey);
      setCancelError(msg);
      showToast({
        variant: 'danger',
        duration: 0,
        title: `Couldn't cancel ${current.name}`,
        message: msg,
      });
      return false;
    } finally {
      setCancelling(false);
    }
  }, [store, toolKey]);

  const cancel = useCallback(
    async (ctx = {}) => {
      if (!store || !toolKey) return false;
      const current = store.get(toolKey);
      if (!current.canCancel) return false;
      if (shouldConfirmCancel(current, Date.now())) {
        setConfirmConfig(buildCancelConfirm(current, ctx));
        setConfirmOpen(true);
        return false;
      }
      return performCancel();
    },
    [store, toolKey, performCancel]
  );

  const dismissConfirm = useCallback(() => {
    setConfirmOpen(false);
    setConfirmConfig(null);
  }, []);

  return {
    scan,
    cancel,
    confirmCancel: performCancel,
    dismissConfirm,
    confirmCancelOpen: confirmOpen,
    confirmConfig,
    cancelling,
    cancelError,
  };
}

export default useScanState;
