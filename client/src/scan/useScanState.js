import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import { useScanStoreContext } from './ScanStateProvider';
import { useNow } from './useNow';
import { CANCEL_ROUTES, shouldConfirmCancel, buildCancelConfirm } from './cancelRoutes';
import { WORKFLOW_CARDS } from '../data/workflowCards';
import { TOOL_NAMES } from '../data/toolNames';
import { explainScanError } from './scanErrors';
import { formatRelativeTime } from '../utils/formatters';
import { showToast } from '../components/ui/ToastProvider';

const noopSubscribe = () => () => {};

// Tools that have more than one placement in a single workflow pass `placement` on POST (2.11.6).
const MULTI_PLACEMENT_TOOLS = new Set();
{
  const countsByWorkflow = new Map();
  for (const p of WORKFLOW_CARDS) {
    if (!p?.tool) continue;
    const k = `${p.workflow}:${p.tool}`;
    const c = (countsByWorkflow.get(k) || 0) + 1;
    countsByWorkflow.set(k, c);
    if (c > 1) MULTI_PLACEMENT_TOOLS.add(p.tool);
  }
}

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
export function useSectionScanSummary(sectionKey, { extraBusyCount = 0, isTurnedOff = null, needsSetupKeys = null, chosenSetupKeys = null, leftOut = null } = {}) {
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
        // A tool the custom workflow leaves out counts only while it is running.
        if (leftOut?.has(toolKey) && !store.get(toolKey)?.isLive) continue;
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
  }, [store, version, sectionKey, extraBusyCount, isTurnedOff, needsSetupKeys, chosenSetupKeys, leftOut]);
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
 * Scan start & cancel controller for cards and Activity drawer rows (BUILD-SPEC 2.11.6, 2.11.7).
 */
export function useScanActions(toolKey, options = {}) {
  const { sectionKey = null, isTurnedOff = null } = options || {};
  const store = useScanStoreContext();
  const scan = useScanState(toolKey);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [confirmConfig, setConfirmConfig] = useState(null);
  const [cancelling, setCancelling] = useState(false);
  const [cancelError, setCancelError] = useState(null);
  const [acknowledgePrompt, setAcknowledgePrompt] = useState(null);
  const pendingAckRef = useRef(null);

  // The same card stays on screen for the next run and the next target, so a question does not.
  const { targetId, isLive } = scan;
  useEffect(() => {
    setConfirmOpen(false);
    setConfirmConfig(null);
    setCancelError(null);
  }, [targetId, isLive]);
  useEffect(() => {
    setAcknowledgePrompt(null);
    pendingAckRef.current = null;
  }, [targetId]);

  const start = useCallback(
    async (handler, ...args) => {
      if (typeof handler !== 'function') return { ok: false };
      const current = store && toolKey ? store.get(toolKey) : null;
      if (current?.isBusy) return { ok: false, skipped: 'busy' };
      if (typeof isTurnedOff === 'function' && toolKey && isTurnedOff(toolKey)) {
        return { ok: false, skipped: 'turned_off' };
      }

      if (store && toolKey) {
        store.setStartError(toolKey, null);
        store.setOverride(toolKey, { status: 'running', starting: true, phase: 'Starting\u2026' }, 15000);
      }

      const placement =
        toolKey && MULTI_PLACEMENT_TOOLS.has(toolKey) && sectionKey
          ? sectionKey
          : undefined;
      const callOpts = placement ? { placement } : undefined;

      try {
        const result = callOpts ? await handler(...args, callOpts) : await handler(...args);
        if (result === false) {
          // The handler sent nothing (it asked for configuration first): the card must not say Running.
          if (store && toolKey) store.clearOverride(toolKey);
          return { ok: false, skipped: 'not_started' };
        }
        return { ok: true, result };
      } catch (err) {
        const status = err?.status;
        const body = err?.body || null;
        if (store && toolKey) {
          store.clearOverride(toolKey);
        }

        if (status === 409) {
          if (body?.acknowledgeable) {
            const promptInfo = {
              title: 'Run a large fuzz run?',
              reason: body.reason || body.message || err.message || 'This fuzz run has a large request estimate.',
              estimate: body.estimate || null,
            };
            pendingAckRef.current = { handler, args, callOpts };
            setAcknowledgePrompt(promptInfo);
            return { ok: false, needsAcknowledge: promptInfo };
          }

          if (typeof current?.refresh === 'function') {
            try {
              await current.refresh();
            } catch {
              // Ignore refresh errors during 409 adopt.
            }
          }
          const startedAt = body?.started_at || current?.startedAt || null;
          const rel = startedAt ? formatRelativeTime(startedAt) : null;
          showToast({
            variant: 'info',
            title: 'Already running',
            message: rel && rel !== '-' ? `Showing the current run, started ${rel}.` : 'Showing the current run.',
          });
          return { ok: false, adopted: true };
        }

        // The server's sentence already says what to pick or do first.
        const explained = body?.error === 'nothing_to_test'
          ? { summary: err.message, detail: null }
          : explainScanError(toolKey, err?.message || 'Could not start scan.');
        if (store && toolKey) {
          store.setStartError(toolKey, explained);
        }
        const label = current?.jobLabel || TOOL_NAMES[toolKey]?.name || toolKey || 'Scan';
        showToast({
          variant: 'danger',
          duration: 0,
          title: `${label} didn't start`,
          message: explained?.summary || err?.message || 'Could not start scan.',
        });
        return { ok: false, error: explained };
      }
    },
    [store, toolKey, sectionKey, isTurnedOff]
  );

  const confirmAcknowledge = useCallback(async () => {
    const pending = pendingAckRef.current;
    setAcknowledgePrompt(null);
    pendingAckRef.current = null;
    if (!pending) return { ok: false };
    const nextOpts = { ...(pending.callOpts || {}), acknowledge: true };
    return start(pending.handler, ...pending.args, nextOpts);
  }, [start]);

  const dismissAcknowledge = useCallback(() => {
    setAcknowledgePrompt(null);
    pendingAckRef.current = null;
  }, []);

  const performCancel = useCallback(async () => {
    if (!store || !toolKey) return false;
    const routeFn = CANCEL_ROUTES[toolKey];
    if (!routeFn) return false;

    const current = store.get(toolKey);
    const spec = routeFn(current, { targetId: current.targetId });
    if (!spec) {
      setConfirmOpen(false);
      showToast({
        variant: 'danger',
        title: `Couldn't cancel ${current.name}`,
        message: 'The scan is still starting. Try again in a few seconds.',
      });
      return false;
    }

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
    start,
    cancel,
    confirmCancel: performCancel,
    dismissConfirm,
    confirmCancelOpen: confirmOpen,
    confirmConfig,
    cancelling,
    cancelError,
    acknowledgePrompt,
    confirmAcknowledge,
    dismissAcknowledge,
  };
}

export default useScanState;
