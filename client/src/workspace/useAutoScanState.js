import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AUTO_SCAN_STEPS } from '../utils/autoScanConstants';
import { computeAutoScanProgress } from '../utils/autoScanProgress';
import { getHttpxResultsCount } from '../utils/scanMetrics';
import { showToast } from '../components/ui';

const DEFAULT_CONFIG = {
  amass: true,
  sublist3r: true,
  assetfinder: true,
  gau: true,
  ctl: true,
  subfinder: true,
  consolidate_httpx_round1: true,
  shuffledns: true,
  cewl: true,
  consolidate_httpx_round2: true,
  gospider: true,
  subdomainizer: true,
  consolidate_httpx_round3: true,
  nuclei_screenshot: true,
  metadata: true,
  nuclei: true,
  maxConsolidatedSubdomains: 2500,
  maxLiveWebServers: 500,
};

function parseTimeMs(value) {
  if (!value) return null;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  const ms = Date.parse(String(value));
  return Number.isNaN(ms) ? null : ms;
}

function normalizeStep(step) {
  return String(step || '').trim().toLowerCase();
}

function isLiveStep(step) {
  const s = normalizeStep(step);
  return Boolean(s && s !== AUTO_SCAN_STEPS.IDLE && s !== AUTO_SCAN_STEPS.COMPLETED);
}

// 'idle' for a session the server has not closed yet: the run state decides whether it is live.
function endStatusOf(session) {
  const raw = String(session?.status || '').toLowerCase();
  if (!raw || raw === 'running' || raw === 'pending' || raw === 'paused') return 'idle';
  if (raw === 'completed' || raw === 'success') return 'completed';
  if (raw === 'cancelled' || raw === 'canceled') return 'cancelled';
  return 'failed';
}

/**
 * Single Auto scan state hook for TargetBar, Overview AutoScanPanel, WorkflowRail,
 * and the scan store bridge (BUILD-SPEC 1.7.4). Call once in App() and pass through ws.autoScan.
 */
export function useAutoScanState({
  activeTarget,
  consolidatedSubdomains = [],
  mostRecentHttpxScan = null,
  startAutoScan,
  onOpenAutoScanHistory,
  turnedOff = null,
  stepStatus = null,
  onRefreshTargetData = null,
  workflow = null,
} = {}) {
  const targetId = activeTarget?.type === 'Wildcard' ? activeTarget.id : null;

  const [serverState, setServerState] = useState({
    currentStep: AUTO_SCAN_STEPS.IDLE,
    isPaused: false,
    isCancelled: false,
  });
  const [pausing, setPausing] = useState(false);
  const [resuming, setResuming] = useState(false);
  const [cancellingLocal, setCancellingLocal] = useState(false);
  const [config, setConfig] = useState(null);
  const [session, setSession] = useState(null);
  const [showConfigModal, setShowConfigModal] = useState(false);

  const prevStepRef = useRef(null);
  const openTargetRef = useRef(targetId);
  const sessionRef = useRef(null);
  const closingPollsRef = useRef(0);
  const pauseTimeoutRef = useRef(null);
  const resumeTimeoutRef = useRef(null);

  const fetchConfig = useCallback(async () => {
    try {
      const response = await fetch('/api/api/auto-scan-config');
      if (response.ok) {
        const data = await response.json();
        setConfig(data);
        return data;
      }
    } catch {
      // Fall back to default config below.
    }
    setConfig((prev) => prev || DEFAULT_CONFIG);
    return DEFAULT_CONFIG;
  }, []);

  const fetchLatestSession = useCallback(async (id) => {
    if (!id) {
      setSession(null);
      return null;
    }
    try {
      const response = await fetch(`/api/api/auto-scan/sessions?target_id=${encodeURIComponent(id)}`);
      if (!response.ok) return null;
      const data = await response.json();
      const list = Array.isArray(data) ? data : data?.sessions || [];
      const newest = list[0] || null;
      if (openTargetRef.current !== id) return null;
      sessionRef.current = newest;
      setSession(newest);
      return newest;
    } catch {
      return null;
    }
  }, []);

  // Reset per-target state on target switch.
  useEffect(() => {
    setServerState({ currentStep: AUTO_SCAN_STEPS.IDLE, isPaused: false, isCancelled: false });
    setPausing(false);
    setResuming(false);
    setCancellingLocal(false);
    setSession(null);
    openTargetRef.current = targetId;
    sessionRef.current = null;
    prevStepRef.current = null;
    closingPollsRef.current = 0;
    if (pauseTimeoutRef.current) clearTimeout(pauseTimeoutRef.current);
    if (resumeTimeoutRef.current) clearTimeout(resumeTimeoutRef.current);

    if (targetId) {
      fetchConfig();
      fetchLatestSession(targetId);
    }
  }, [targetId, fetchConfig, fetchLatestSession]);

  // Poll /api/api/auto-scan-state/<targetId> every 3s while visible (Wildcard targets only).
  useEffect(() => {
    if (!targetId) return undefined;
    let cancelled = false;

    const poll = async () => {
      if (cancelled || (typeof document !== 'undefined' && document.hidden)) return;
      try {
        const res = await fetch(`/api/api/auto-scan-state/${encodeURIComponent(targetId)}`);
        if (!res.ok || cancelled) return;
        const data = await res.json();
        const nextStep = normalizeStep(data?.current_step) || AUTO_SCAN_STEPS.IDLE;
        const nextPaused = Boolean(data?.is_paused);
        const nextCancelled = Boolean(data?.is_cancelled);

        setServerState({
          currentStep: nextStep,
          isPaused: nextPaused,
          isCancelled: nextCancelled,
        });

        const nowLive = isLiveStep(nextStep);
        if (nextPaused) {
          setPausing(false);
          if (pauseTimeoutRef.current) clearTimeout(pauseTimeoutRef.current);
        }
        if (!nextPaused) {
          setResuming(false);
          if (resumeTimeoutRef.current) clearTimeout(resumeTimeoutRef.current);
        }
        if (!nowLive) {
          setPausing(false);
          setResuming(false);
          setCancellingLocal(false);
        }

        const prevStep = prevStepRef.current;
        prevStepRef.current = nextStep;
        if (nextStep !== prevStep && (nowLive || prevStep !== null)) {
          // Every step writes results, so the cards are read again at each one. On the first answer
          // for a target they have just been loaded.
          fetchLatestSession(targetId);
          if (prevStep !== null) onRefreshTargetData?.();
          closingPollsRef.current = nowLive ? 0 : 5;
        } else if (closingPollsRef.current > 0 && endStatusOf(sessionRef.current) === 'idle') {
          // The server ends the run a moment before it closes the session.
          closingPollsRef.current -= 1;
          fetchLatestSession(targetId);
        }
      } catch {
        // Keep last known state on transient poll failure.
      }
    };

    poll();
    const id = setInterval(poll, 3000);
    const onVis = () => {
      if (!document.hidden) poll();
    };
    document.addEventListener('visibilitychange', onVis);
    return () => {
      cancelled = true;
      clearInterval(id);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [targetId, fetchLatestSession, onRefreshTargetData]);

  useEffect(() => {
    return () => {
      if (pauseTimeoutRef.current) clearTimeout(pauseTimeoutRef.current);
      if (resumeTimeoutRef.current) clearTimeout(resumeTimeoutRef.current);
    };
  }, []);

  const savedConfig = config || DEFAULT_CONFIG;
  const startedAt = parseTimeMs(session?.started_at);
  const endedAt = parseTimeMs(session?.ended_at);

  const liveStep = isLiveStep(serverState.currentStep);
  // A completed session without any recorded step is from before steps were recorded.
  const showsLastRun = !liveStep
    && serverState.currentStep === AUTO_SCAN_STEPS.COMPLETED
    && Array.isArray(session?.steps_run)
    && (session.steps_run.length > 0 || endStatusOf(session) !== 'completed');
  const progressConfig = ((liveStep || showsLastRun) && session?.config_snapshot) || savedConfig;
  let status = 'idle';
  if (liveStep) {
    if (serverState.isCancelled || cancellingLocal) {
      status = 'cancelling';
    } else if (serverState.isPaused) {
      status = resuming ? 'resuming' : 'paused';
    } else {
      status = pausing ? 'pausing' : 'running';
    }
  } else if (session) {
    status = endStatusOf(session);
  }

  const subCount = Array.isArray(consolidatedSubdomains) ? consolidatedSubdomains.length : 0;
  const liveServersCount = mostRecentHttpxScan ? getHttpxResultsCount(mostRecentHttpxScan) : 0;
  const maxSubdomains = Number(savedConfig.maxConsolidatedSubdomains ?? 2500);
  const maxLiveServers = Number(savedConfig.maxLiveWebServers ?? 500);

  const overSubLimit = maxSubdomains > 0 && subCount > maxSubdomains;
  const overLiveLimit = maxLiveServers > 0 && liveServersCount > maxLiveServers;
  const pausedReason =
    status === 'paused' || status === 'resuming'
      ? overSubLimit || overLiveLimit
        ? 'limit'
        : 'user'
      : null;

  const progress = useMemo(
    () =>
      computeAutoScanProgress({
        config: progressConfig,
        currentStep: serverState.currentStep,
        session: liveStep || showsLastRun ? session : null,
        finished: showsLastRun,
        stepStatus: stepStatus || {},
        turnedOff,
        workflow,
      }),
    [progressConfig, serverState.currentStep, session, liveStep, showsLastRun, stepStatus, turnedOff, workflow]
  );

  const start = useCallback(async () => {
    if (!startAutoScan) return;
    try {
      await startAutoScan();
      if (targetId) {
        fetchLatestSession(targetId);
      }
    } catch (err) {
      showToast({
        title: "Auto scan didn't start",
        message: err?.message || 'Could not start Auto scan.',
        variant: 'danger',
      });
    }
  }, [startAutoScan, targetId, fetchLatestSession]);

  const pause = useCallback(async () => {
    if (!targetId) return;
    setPausing(true);
    if (pauseTimeoutRef.current) clearTimeout(pauseTimeoutRef.current);
    pauseTimeoutRef.current = setTimeout(() => setPausing(false), 10000);
    try {
      const res = await fetch(`/api/api/auto-scan-state/${encodeURIComponent(targetId)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          current_step: serverState.currentStep,
          is_paused: true,
          is_cancelled: false,
        }),
      });
      if (!res.ok) {
        const text = await res.text();
        setPausing(false);
        showToast({
          title: "Couldn't pause Auto scan",
          message: text || `Server responded ${res.status}.`,
          variant: 'danger',
        });
      }
    } catch (err) {
      setPausing(false);
      showToast({
        title: "Couldn't pause Auto scan",
        message: err?.message || 'Network error while pausing Auto scan.',
        variant: 'danger',
      });
    }
  }, [targetId, serverState.currentStep]);

  const resume = useCallback(async () => {
    if (!targetId) return;
    setResuming(true);
    if (resumeTimeoutRef.current) clearTimeout(resumeTimeoutRef.current);
    resumeTimeoutRef.current = setTimeout(() => setResuming(false), 10000);
    try {
      const res = await fetch(`/api/api/auto-scan-state/${encodeURIComponent(targetId)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          current_step: serverState.currentStep,
          is_paused: false,
          is_cancelled: false,
        }),
      });
      if (!res.ok) {
        const text = await res.text();
        setResuming(false);
        showToast({
          title: "Couldn't resume Auto scan",
          message: text || `Server responded ${res.status}.`,
          variant: 'danger',
        });
      }
    } catch (err) {
      setResuming(false);
      showToast({
        title: "Couldn't resume Auto scan",
        message: err?.message || 'Network error while resuming Auto scan.',
        variant: 'danger',
      });
    }
  }, [targetId, serverState.currentStep]);

  const cancel = useCallback(async () => {
    if (!targetId) return;
    setCancellingLocal(true);
    try {
      const res = await fetch(`/api/api/auto-scan-state/${encodeURIComponent(targetId)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          current_step: serverState.currentStep,
          is_paused: false,
          is_cancelled: true,
        }),
      });
      if (!res.ok) {
        const text = await res.text();
        setCancellingLocal(false);
        showToast({
          title: "Couldn't cancel Auto scan",
          message: text || `Server responded ${res.status}.`,
          variant: 'danger',
        });
      }
    } catch (err) {
      setCancellingLocal(false);
      showToast({
        title: "Couldn't cancel Auto scan",
        message: err?.message || 'Network error while cancelling Auto scan.',
        variant: 'danger',
      });
    }
  }, [targetId, serverState.currentStep]);

  const openHistory = useCallback(() => {
    onOpenAutoScanHistory?.();
  }, [onOpenAutoScanHistory]);

  const openConfigure = useCallback(async () => {
    await fetchConfig();
    setShowConfigModal(true);
  }, [fetchConfig]);

  const handleConfigSaved = useCallback((nextCfg) => {
    setConfig(nextCfg);
    setShowConfigModal(false);
  }, []);

  const isLive =
    status === 'running' ||
    status === 'pausing' ||
    status === 'paused' ||
    status === 'resuming' ||
    status === 'cancelling';

  return {
    status,
    isLive,
    isRunning: status === 'running' || status === 'pausing' || status === 'cancelling',
    isPaused: status === 'paused' || status === 'resuming',
    isPausing: status === 'pausing',
    isCancelling: status === 'cancelling',
    currentStep: serverState.currentStep,
    stepIndex: progress.stepIndex,
    stepCount: progress.stepCount,
    stepLabel: progress.stepLabel,
    sectionIndex: progress.sectionIndex,
    sectionCount: progress.sectionCount,
    label: progress.label,
    percent: progress.percent,
    steps: progress.steps,
    sections: progress.sections,
    startedAt,
    endedAt,
    sessionId: session?.id || null,
    // How the last run ended, such as "2 of 14 steps failed: Nuclei, Metadata".
    endMessage: (!isLive && endStatusOf(session) !== 'idle' && session?.error_message) || '',
    limits: {
      subdomains: { value: subCount, max: maxSubdomains, over: overSubLimit },
      liveServers: { value: liveServersCount, max: maxLiveServers, over: overLiveLimit },
    },
    pausedReason,
    config: savedConfig,
    showConfigModal,
    setShowConfigModal,
    handleConfigSaved,
    actions: {
      start,
      pause,
      resume,
      cancel,
      openHistory,
      openConfigure,
    },
  };
}

export default useAutoScanState;
