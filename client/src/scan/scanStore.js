import {
  SCAN_STATUS,
  LIVE_STATUS_KEYS,
  TERMINAL_STATUS_KEYS,
  isLiveStatus,
  formatCount,
} from '../utils/formatters';
import { TOOL_NAMES, toolName, jobLabel, defaultSectionLabelFor } from '../data/toolNames';
import { sectionKeyForTool } from '../data/workflowCards';
import {
  AUTO_SCAN_STEP_LABELS,
  AUTO_SCAN_STEP_ORDER,
  AUTO_SCAN_TOOLKEY_BY_STEP,
} from '../utils/autoScanConstants';
import { hasCancelRoute } from './cancelRoutes';

export const RECENT_STORAGE_KEY = 'ars0n.activity.recent';
export const RECENT_WINDOW_MS = 10 * 60 * 1000;
export const BATCH_WINDOW_MS = 10 * 1000;
const MAX_RECENT_ITEMS = 20;

function readRecentStorage(now = Date.now()) {
  try {
    if (typeof sessionStorage === 'undefined') return [];
    const raw = sessionStorage.getItem(RECENT_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const pruned = parsed.filter(
      (item) => item && typeof item.finishedAt === 'number' && now - item.finishedAt < RECENT_WINDOW_MS
    );
    if (pruned.length !== parsed.length) {
      sessionStorage.setItem(RECENT_STORAGE_KEY, JSON.stringify(pruned));
    }
    return pruned;
  } catch {
    return [];
  }
}

function writeRecentStorage(items) {
  try {
    if (typeof sessionStorage === 'undefined') return;
    sessionStorage.setItem(RECENT_STORAGE_KEY, JSON.stringify(items.slice(0, MAX_RECENT_ITEMS)));
  } catch {
    // Ignore private-mode / quota errors.
  }
}

function makeDefaultSnapshot(toolKey, targetId) {
  const statusObj = SCAN_STATUS.not_run;
  const sectionKey = sectionKeyForTool(toolKey);
  return {
    toolKey,
    targetId: targetId || '',
    sectionKey,
    rawStatus: null,
    status: statusObj.key,
    unrecognized: null,
    runId: null,
    startedAt: null,
    finishedAt: null,
    durationMs: null,
    progress: null,
    phase: null,
    currentItem: null,
    newCount: null,
    resultCount: null,
    resultNoun: null,
    lastGood: null,
    hasEverRun: false,
    runCount: 0,
    error: null,
    stop: null,
    startedBy: null,
    partialReason: null,
    statusLabel: null,
    autoScanSessionId: null,
    canCancel: false,
    source: 'legacy-row',
    openResults: null,
    refresh: null,
  };
}

/**
 * Single workspace-level scan store above the section pane (BUILD-SPEC 2.11, 1.14.5).
 * Plain JS store consumed via useSyncExternalStore.
 */
export function createScanStore() {
  const snapshots = new Map();
  const overrides = new Map();
  const overrideTimers = new Map();
  const startErrors = new Map();
  const runMeta = new Map();
  const visible = new Set();
  const emittedTransitions = new Set();
  const finishedRuns = new Set();
  const listeners = new Set();
  const transitionListeners = new Set();

  let version = 0;
  let currentTargetId = null;
  let targetLabel = '';
  let targetType = '';
  let sectionLabelFn = defaultSectionLabelFor;
  let autoScanMeta = { active: false, currentStep: null, enabledSteps: null };
  let cancelCallbacks = {};
  let recent = readRecentStorage();
  let lastBatch = { id: null, at: 0, count: 0 };
  let batchSeq = 1;

  // Cached decorated ScanState per toolKey (invalidated per version bump)
  let stateCacheVersion = -1;
  let stateCache = new Map();

  function notify() {
    version += 1;
    stateCacheVersion = -1;
    listeners.forEach((fn) => fn());
  }

  function clearOverrideTimer(toolKey) {
    const t = overrideTimers.get(toolKey);
    if (t) {
      clearTimeout(t);
      overrideTimers.delete(toolKey);
    }
  }

  function decorate(toolKey, snap) {
    const base = snap || makeDefaultSnapshot(toolKey, currentTargetId);
    const ov = overrides.get(toolKey) || null;
    const startError = startErrors.get(toolKey) || null;
    const effectiveStatus = ov?.status || base.status || 'not_run';
    const statusInfo = SCAN_STATUS[effectiveStatus] || SCAN_STATUS.failed;
    const isLive = LIVE_STATUS_KEYS.has(effectiveStatus);
    const isBusy = isLive || Boolean(ov?.starting);
    const sectionKey = base.sectionKey || sectionKeyForTool(toolKey);
    const name = toolName(toolKey);
    const computedJobLabel = jobLabel(toolKey, sectionKey, sectionLabelFn);

    let partOfAutoScan = false;
    let queuedBehind = null;
    if (autoScanMeta.active && autoScanMeta.currentStep && toolKey !== 'auto-scan') {
      const currentToolKey = AUTO_SCAN_TOOLKEY_BY_STEP[autoScanMeta.currentStep];
      if (currentToolKey === toolKey) {
        partOfAutoScan = true;
      } else {
        const currentIdx = AUTO_SCAN_STEP_ORDER.indexOf(autoScanMeta.currentStep);
        const stepForTool = AUTO_SCAN_STEP_ORDER.find(
          (step) => AUTO_SCAN_TOOLKEY_BY_STEP[step] === toolKey
        );
        if (stepForTool && currentIdx >= 0) {
          const toolIdx = AUTO_SCAN_STEP_ORDER.indexOf(stepForTool);
          const enabled = !autoScanMeta.enabledSteps || autoScanMeta.enabledSteps.has(stepForTool);
          if (toolIdx > currentIdx && enabled && !isLive) {
            queuedBehind = currentToolKey
              ? toolName(currentToolKey)
              : (AUTO_SCAN_STEP_LABELS[autoScanMeta.currentStep] || autoScanMeta.currentStep);
          }
        }
      }
    }

    const canCancel = Boolean(isLive && hasCancelRoute(toolKey));
    const statusLabel = ov?.status ? null : (base.statusLabel || null);
    const effectivePhase = ov?.phase !== undefined ? ov.phase : base.phase;
    const meta = base.runId ? runMeta.get(`${toolKey}:${base.runId}`) : null;

    return {
      ...base,
      status: effectiveStatus,
      phase: effectivePhase,
      sectionKey,
      sectionLabel: sectionLabelFn(sectionKey),
      targetLabel: base.targetId === '*' ? null : (targetLabel || null),
      targetType: base.targetId === '*' ? null : (targetType || null),
      name,
      jobLabel: computedJobLabel,
      statusLabel,
      label: statusLabel || statusInfo.label,
      tone: statusInfo.tone,
      isLive,
      isBusy,
      startError,
      stop: base.stop || meta?.stop || null,
      startedBy: base.startedBy || meta?.startedBy || null,
      resultCount: base.resultCount !== null ? base.resultCount : (meta?.resultCount ?? null),
      resultNoun: base.resultNoun || meta?.resultNoun || null,
      partOfAutoScan,
      queuedBehind,
      canCancel,
    };
  }

  function getCachedDecorated(toolKey) {
    if (stateCacheVersion !== version) {
      stateCache = new Map();
      stateCacheVersion = version;
    }
    if (!stateCache.has(toolKey)) {
      stateCache.set(toolKey, decorate(toolKey, snapshots.get(toolKey)));
    }
    return stateCache.get(toolKey);
  }

  function recordFinish(decorated, prevSnap) {
    const now = Date.now();
    const finishedAt = decorated.finishedAt || now;
    const isCoalesceable = decorated.status === 'completed' || decorated.status === 'partial';
    let batchId = null;

    if (lastBatch.id && now - lastBatch.at <= BATCH_WINDOW_MS) {
      batchId = lastBatch.id;
      lastBatch = { id: batchId, at: now, count: lastBatch.count + 1 };
    } else {
      batchId = `batch-${now}-${batchSeq++}`;
      lastBatch = { id: batchId, at: now, count: 1 };
    }

    const resultSummary = decorated.resultCount !== null && decorated.resultNoun
      ? `${formatCount(decorated.resultCount)} ${decorated.resultNoun}`
      : null;

    const record = {
      id: `${decorated.toolKey}:${decorated.targetId || 'global'}:${decorated.runId || finishedAt}`,
      toolKey: decorated.toolKey,
      runId: decorated.runId || String(finishedAt),
      name: decorated.name,
      jobLabel: decorated.jobLabel,
      targetId: decorated.targetId,
      targetLabel: decorated.targetLabel,
      targetType: decorated.targetType,
      sectionKey: decorated.sectionKey,
      sectionLabel: decorated.sectionLabel,
      status: decorated.status,
      label: decorated.label,
      tone: decorated.tone,
      startedAt: decorated.startedAt || prevSnap?.startedAt || null,
      finishedAt,
      durationMs: decorated.durationMs || (decorated.startedAt ? Math.max(0, finishedAt - decorated.startedAt) : null),
      resultCount: decorated.resultCount,
      resultNoun: decorated.resultNoun,
      resultSummary,
      newCount: decorated.newCount,
      error: decorated.error,
      partialReason: decorated.partialReason,
      statusLabel: decorated.statusLabel,
      stop: decorated.stop,
      startedBy: decorated.startedBy,
      batchId,
      coalesceable: isCoalesceable,
    };

    const pruned = recent.filter(
      (item) => now - item.finishedAt < RECENT_WINDOW_MS && item.id !== record.id
    );
    recent = [record, ...pruned].slice(0, MAX_RECENT_ITEMS);
    writeRecentStorage(recent);

    const event = {
      type: 'transition',
      from: prevSnap.status,
      to: decorated.status,
      scan: decorated,
      record,
      batchId,
      visible: visible.has(decorated.toolKey),
    };
    transitionListeners.forEach((fn) => {
      try {
        fn(event);
      } catch {
        // Listener failure must not break store updates.
      }
    });
  }

  return {
    getVersion() {
      return version;
    },

    subscribe(listener) {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },

    onTransition(listener) {
      transitionListeners.add(listener);
      return () => {
        transitionListeners.delete(listener);
      };
    },

    setTargetContext({ targetId = null, label = '', type = '' } = {}) {
      currentTargetId = targetId;
      targetLabel = label || '';
      targetType = type || '';
    },

    setSectionLabelFor(fn) {
      sectionLabelFn = typeof fn === 'function' ? fn : defaultSectionLabelFor;
    },

    setAutoScanMeta(meta) {
      const next = meta || { active: false, currentStep: null, enabledSteps: null };
      const stepsOf = (m) => (m.enabledSteps ? [...m.enabledSteps].join() : null);
      if (
        autoScanMeta.active !== next.active ||
        autoScanMeta.currentStep !== next.currentStep ||
        stepsOf(autoScanMeta) !== stepsOf(next)
      ) {
        autoScanMeta = next;
        notify();
      }
    },

    setCancelCallbacks(callbacks) {
      cancelCallbacks = callbacks || {};
    },

    getCancelCallback(key) {
      return cancelCallbacks[key] || null;
    },

    publish(toolKey, nextSnapshot) {
      if (!toolKey || !nextSnapshot) return;
      const prev = snapshots.get(toolKey) || null;
      const prevOv = overrides.get(toolKey) || null;
      const prevEffectiveStatus = prevOv?.status || prev?.status || null;
      const nextStatus = nextSnapshot.status || 'not_run';

      // Clear optimistic overrides once backend publishes a confirming live or terminal status
      if (prevOv) {
        if (prevOv.starting && (isLiveStatus(nextStatus) || TERMINAL_STATUS_KEYS.has(nextStatus))) {
          overrides.delete(toolKey);
          clearOverrideTimer(toolKey);
        } else if (prevOv.status === 'cancelling' && TERMINAL_STATUS_KEYS.has(nextStatus)) {
          overrides.delete(toolKey);
          clearOverrideTimer(toolKey);
        }
      }

      if (isLiveStatus(nextStatus) && startErrors.has(toolKey)) {
        startErrors.delete(toolKey);
      }

      snapshots.set(toolKey, nextSnapshot);
      const decorated = decorate(toolKey, nextSnapshot);

      // Detect live -> terminal transition for same runId (or null previous runId)
      const prevWasLive = Boolean(prevEffectiveStatus && LIVE_STATUS_KEYS.has(prevEffectiveStatus));
      const nextIsTerminal = TERMINAL_STATUS_KEYS.has(decorated.status);
      const sameRun = !prev?.runId || !nextSnapshot.runId || prev.runId === nextSnapshot.runId;

      // A refused start shows the last finished run as running for a moment: that run is not news.
      const hasRunId = nextSnapshot.runId && nextSnapshot.runId !== 'current';
      const runKey = hasRunId ? `${toolKey}:${nextSnapshot.runId}` : null;
      const finishedBefore = finishedRuns.has(runKey);
      if (runKey && nextIsTerminal) finishedRuns.add(runKey);

      if (prev && prevWasLive && nextIsTerminal && sameRun && !finishedBefore) {
        const dedupeKey = `${toolKey}:${nextSnapshot.runId || prev.runId || 'current'}:${decorated.status}`;
        if (!emittedTransitions.has(dedupeKey)) {
          emittedTransitions.add(dedupeKey);
          recordFinish(decorated, prev);
        }
      }

      notify();
    },

    get(toolKey) {
      return getCachedDecorated(toolKey);
    },

    list() {
      const result = [];
      for (const toolKey of snapshots.keys()) {
        result.push(getCachedDecorated(toolKey));
      }
      return result;
    },

    getRecent(now = Date.now()) {
      const pruned = recent.filter((item) => now - item.finishedAt < RECENT_WINDOW_MS);
      if (pruned.length !== recent.length) {
        recent = pruned;
        writeRecentStorage(recent);
      }
      return recent;
    },

    reset(nextTargetId = null) {
      currentTargetId = nextTargetId;
      for (const [key, snap] of snapshots.entries()) {
        if (snap.targetId !== '*') {
          snapshots.delete(key);
        }
      }
      for (const key of overrides.keys()) {
        const snap = snapshots.get(key);
        if (!snap || snap.targetId !== '*') {
          overrides.delete(key);
          clearOverrideTimer(key);
        }
      }
      startErrors.clear();
      // Keep `recent` in sessionStorage across target switches (2.18 check 14) and emit no transitions.
      notify();
    },

    getTargetId() {
      return currentTargetId;
    },

    setOverride(toolKey, statusOrObj, ttlMs = null) {
      const ov = typeof statusOrObj === 'string'
        ? { status: statusOrObj }
        : { ...statusOrObj };
      overrides.set(toolKey, ov);
      clearOverrideTimer(toolKey);
      const duration = ttlMs ?? (ov.status === 'cancelling' ? 120000 : 15000);
      if (duration > 0) {
        const t = setTimeout(() => {
          overrides.delete(toolKey);
          overrideTimers.delete(toolKey);
          notify();
        }, duration);
        overrideTimers.set(toolKey, t);
      }
      notify();
    },

    clearOverride(toolKey) {
      const had = overrides.delete(toolKey);
      clearOverrideTimer(toolKey);
      if (had) notify();
    },

    setStartError(toolKey, errObj) {
      if (!errObj) {
        if (startErrors.delete(toolKey)) notify();
        return;
      }
      startErrors.set(toolKey, errObj);
      notify();
    },

    enrichRunMeta(toolKey, runId, meta) {
      if (!toolKey || !runId || !meta) return;
      const key = `${toolKey}:${runId}`;
      const prev = runMeta.get(key) || {};
      const merged = { ...prev, ...meta };
      runMeta.set(key, merged);

      // Update any matching recent Activity entry in place so the drawer shows stop/startedBy immediately
      let recentChanged = false;
      recent = recent.map((item) => {
        if (item.toolKey === toolKey && String(item.runId) === String(runId)) {
          recentChanged = true;
          return {
            ...item,
            stop: merged.stop || item.stop || null,
            startedBy: merged.startedBy || item.startedBy || null,
            resultCount: item.resultCount !== null ? item.resultCount : (merged.resultCount ?? null),
            resultNoun: item.resultNoun || merged.resultNoun || null,
          };
        }
        return item;
      });
      if (recentChanged) {
        writeRecentStorage(recent);
      }
      notify();
    },

    setVisible(toolKey, isVis) {
      if (isVis) visible.add(toolKey);
      else visible.delete(toolKey);
    },

    isVisible(toolKey) {
      return visible.has(toolKey);
    },

    getToolRecord(toolKey) {
      return TOOL_NAMES[toolKey] || null;
    },
  };
}

export default createScanStore;
