import React, { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import { Form } from 'react-bootstrap';
import {
  Button,
  Callout,
  DataTable,
  MetricGrid,
  SegmentedControl,
  StatusPill,
  Tabs,
  confirmDialog,
  showToast,
} from '../components/ui';
import { NucleiFindingsTable } from '../modals/NucleiResultsModal';
import { useWorkspace } from './WorkspaceContext';
import { AUTO_SCAN_STEP_CONFIG_KEY, AUTO_SCAN_STEP_LABELS } from '../utils/autoScanConstants';
import { formatCount, formatElapsedClock } from '../utils/formatters';

async function fetchStatsForTarget(targetId) {
  const s = { subdomains: 0, webServers: 0, nucleiTotal: 0, nucleiImpactful: 0, autoStatus: null };
  try {
    const [subRes, httpxRes, nucleiRes, autoRes] = await Promise.all([
      fetch(`/api/consolidated-subdomains/${targetId}`).catch(() => null),
      fetch(`/api/scopetarget/${targetId}/scans/httpx`).catch(() => null),
      fetch(`/api/scopetarget/${targetId}/scans/nuclei`).catch(() => null),
      fetch(`/api/api/auto-scan-state/${targetId}`).catch(() => null),
    ]);

    if (subRes?.ok) {
      const data = await subRes.json();
      s.subdomains = data.count || 0;
    }

    if (httpxRes?.ok) {
      const data = await httpxRes.json();
      // A round that is still running has no servers yet, so the last finished one counts.
      const finished = (data.scans || []).filter((sc) => !['pending', 'running'].includes(sc.status));
      if (finished.length > 0) {
        const latest = finished.reduce((a, b) =>
          new Date(b.created_at) > new Date(a.created_at) ? b : a
        );
        if (latest.result) {
          s.webServers = latest.result.split('\n').filter((l) => l.trim()).length;
        }
      }
    }

    if (nucleiRes?.ok) {
      const scans = await nucleiRes.json();
      if (Array.isArray(scans)) {
        const successScans = scans.filter((sc) => sc.status === 'success' && sc.result);
        if (successScans.length > 0) {
          const latest = successScans.reduce((a, b) =>
            new Date(b.created_at) > new Date(a.created_at) ? b : a
          );
          try {
            const findings = JSON.parse(latest.result);
            if (Array.isArray(findings)) {
              s.nucleiTotal = findings.length;
              s.nucleiImpactful = findings.filter(
                (f) => f.info?.severity && ['critical', 'high', 'medium'].includes(f.info.severity.toLowerCase())
              ).length;
            }
          } catch {
            // ignore parse error
          }
        }
      }
    }

    if (autoRes?.ok) {
      const autoData = await autoRes.json();
      const step = String(autoData?.current_step || '').trim().toLowerCase();
      if (step && step !== 'idle') {
        s.autoStatus = step === 'completed'
          ? 'completed'
          : autoData.is_cancelled
            ? 'cancelled'
            : 'running';
      }
    }
  } catch {
    // optional
  }
  return s;
}

async function fetchNucleiFindingsForTarget(targetId, targetName) {
  try {
    const res = await fetch(`/api/scopetarget/${targetId}/scans/nuclei`);
    if (!res?.ok) return [];
    const scans = await res.json();
    if (!Array.isArray(scans)) return [];
    const successScans = scans.filter((sc) => sc.status === 'success' && sc.result);
    if (successScans.length === 0) return [];
    const latest = successScans.reduce((a, b) =>
      new Date(b.created_at) > new Date(a.created_at) ? b : a
    );
    const findings = typeof latest.result === 'string' ? JSON.parse(latest.result) : latest.result;
    if (!Array.isArray(findings)) return [];
    return findings.map((f) => ({
      ...f,
      scope_target: targetName,
      _scopeTargetId: targetId,
      tool: 'Nuclei',
    }));
  } catch {
    return [];
  }
}

function formatStepName(stepKey, config) {
  if (config) {
    const configKey = AUTO_SCAN_STEP_CONFIG_KEY[stepKey];
    if (configKey && config[configKey] === false) {
      return 'Skipping';
    }
  }
  if (!stepKey || stepKey === 'idle') return 'Starting';
  if (stepKey === 'completed') return 'Finished';
  return AUTO_SCAN_STEP_LABELS[stepKey] || stepKey;
}

const PRESET_COPY = {
  wildfire: 'Runs Auto scan on each selected Wildcard target in turn. Targets over subdomain or live-server limits skip automatically. Keep this tab open until the queue finishes.',
  slowburn: 'Uses the HackerOne API to scan random wildcard targets continuously until you cancel it. Keep this tab open while it runs.',
};

export default function GlobalScansPage() {
  const ws = useWorkspace();
  const {
    scopeTargets = [],
    isWildfireRunning = false,
    wildfireProgress = null,
    startWildfire,
    cancelWildfire,
    isSlowburnRunning = false,
    slowburnProgress = null,
    startSlowburn,
    cancelSlowburn,
  } = ws || {};

  const [activeTab, setActiveTab] = useState('runs');
  const [preset, setPreset] = useState(() => (isSlowburnRunning ? 'slowburn' : 'wildfire'));
  const [selectedTargetIds, setSelectedTargetIds] = useState(() => new Set());
  const [selectionInitDone, setSelectionInitDone] = useState(false);
  const [targetStats, setTargetStats] = useState({});
  const [loadingStats, setLoadingStats] = useState(false);
  const [autoScanConfig, setAutoScanConfig] = useState(null);
  const [statusChip, setStatusChip] = useState('all');
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [scannedStep, setScannedStep] = useState('');

  // Findings tab state
  const [allNucleiFindings, setAllNucleiFindings] = useState([]);
  const [loadingFindings, setLoadingFindings] = useState(false);

  // Slowburn config state
  const [slowburnApiKey, setSlowburnApiKey] = useState('');
  const [slowburnApiKeyValid, setSlowburnApiKeyValid] = useState(false);
  const [slowburnApiKeyTesting, setSlowburnApiKeyTesting] = useState(false);
  const [slowburnBountyOnly, setSlowburnBountyOnly] = useState(true);
  const [slowburnLog, setSlowburnLog] = useState([]);
  const prevLogLengthRef = useRef(0);
  const prevCurrentIndexRef = useRef(-1);
  const wasRunningRef = useRef(false);

  const wildcardTargets = useMemo(
    () => (scopeTargets || []).filter((t) => t.type === 'Wildcard'),
    [scopeTargets]
  );

  // Tick elapsed clock while running
  useEffect(() => {
    if (!isWildfireRunning && !isSlowburnRunning) return undefined;
    setNowMs(Date.now());
    const interval = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(interval);
  }, [isWildfireRunning, isSlowburnRunning]);

  // Switch preset automatically if Slowburn starts externally
  useEffect(() => {
    if (isSlowburnRunning) setPreset('slowburn');
    else if (isWildfireRunning) setPreset('wildfire');
  }, [isSlowburnRunning, isWildfireRunning]);

  const fetchAllStats = useCallback(async () => {
    if (wildcardTargets.length === 0) return;
    setLoadingStats(true);
    const stats = {};
    await Promise.all(
      wildcardTargets.map(async (target) => {
        stats[target.id] = await fetchStatsForTarget(target.id);
      })
    );
    setTargetStats(stats);
    setLoadingStats(false);
  }, [wildcardTargets]);

  const fetchAllNucleiFindings = useCallback(async () => {
    if (wildcardTargets.length === 0) {
      setAllNucleiFindings([]);
      return;
    }
    setLoadingFindings(true);
    const results = await Promise.all(
      wildcardTargets.map((t) => fetchNucleiFindingsForTarget(t.id, t.scope_target))
    );
    setAllNucleiFindings(results.flat());
    setLoadingFindings(false);
  }, [wildcardTargets]);

  useEffect(() => {
    fetch('/api/api/auto-scan-config')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data) setAutoScanConfig(data);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (
      Array.isArray(ws.globalScansInitialTargetIds) &&
      ws.globalScansInitialTargetIds.length > 0 &&
      !isWildfireRunning
    ) {
      const allowed = new Set(wildcardTargets.map((t) => String(t.id)));
      const picked = ws.globalScansInitialTargetIds
        .map((id) => String(id))
        .filter((id) => allowed.has(id));
      if (picked.length > 0) {
        setPreset('wildfire');
        setSelectedTargetIds(new Set(picked));
        setSelectionInitDone(true);
        ws.clearGlobalScansInitialTargetIds?.();
        return;
      }
    }
    if (!selectionInitDone && wildcardTargets.length > 0 && !isWildfireRunning) {
      setSelectedTargetIds(new Set(wildcardTargets.map((t) => String(t.id))));
      setSelectionInitDone(true);
    }
  }, [
    wildcardTargets,
    selectionInitDone,
    isWildfireRunning,
    ws.globalScansInitialTargetIds,
    ws.clearGlobalScansInitialTargetIds,
  ]);

  useEffect(() => {
    fetchAllStats();
    fetchAllNucleiFindings();
  }, [fetchAllStats, fetchAllNucleiFindings]);

  useEffect(() => {
    if (!isWildfireRunning && wasRunningRef.current) {
      fetchAllStats();
      fetchAllNucleiFindings();
    }
    wasRunningRef.current = isWildfireRunning;
  }, [isWildfireRunning, fetchAllStats, fetchAllNucleiFindings]);

  useEffect(() => {
    if (!wildfireProgress || !isWildfireRunning) {
      prevCurrentIndexRef.current = -1;
      return;
    }
    const currentIdx = wildfireProgress.currentIndex;
    const prevIdx = prevCurrentIndexRef.current;
    if (currentIdx > prevIdx && prevIdx >= 0) {
      const completedTarget = wildfireProgress.targets[prevIdx];
      if (completedTarget) {
        fetchStatsForTarget(completedTarget.id).then((stats) => {
          setTargetStats((prev) => ({ ...prev, [completedTarget.id]: stats }));
        });
      }
    }
    prevCurrentIndexRef.current = currentIdx;
  }, [wildfireProgress, isWildfireRunning]);

  // Another target can be open while the queue runs, so the page reads the step and the numbers of the
  // scanned target itself.
  const scannedTargetId = isWildfireRunning
    ? wildfireProgress?.currentTarget?.id
    : isSlowburnRunning ? slowburnProgress?.currentTargetId : null;
  useEffect(() => {
    setScannedStep('');
    if (!scannedTargetId) return undefined;
    let current = true;
    let timer = null;
    let lastStep = null;
    let started = false;
    const read = async () => {
      const state = await fetch(`/api/api/auto-scan-state/${scannedTargetId}`)
        .then((res) => (res.ok ? res.json() : null))
        .catch(() => null);
      if (!current) return;
      if (state) {
        const step = state.current_step || '';
        if (step !== 'completed') started = true;
        // Until this run starts, the state is still the one of the run before it.
        setScannedStep(started ? step : '');
        if (step !== lastStep) {
          lastStep = step;
          const stats = await fetchStatsForTarget(scannedTargetId);
          if (!current) return;
          setTargetStats((prev) => ({ ...prev, [scannedTargetId]: stats }));
        }
      }
      timer = setTimeout(read, 3000);
    };
    read();
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [scannedTargetId]);

  useEffect(() => {
    if (slowburnProgress?.log && slowburnProgress.log.length > 0) {
      if (slowburnProgress.log.length < prevLogLengthRef.current) {
        setSlowburnLog((prev) => [...prev, ...slowburnProgress.log]);
        prevLogLengthRef.current = slowburnProgress.log.length;
      } else {
        const newEntries = slowburnProgress.log.slice(prevLogLengthRef.current);
        if (newEntries.length > 0) {
          setSlowburnLog((prev) => [...prev, ...newEntries]);
        }
        prevLogLengthRef.current = slowburnProgress.log.length;
      }
    }
  }, [slowburnProgress]);

  useEffect(() => {
    if (slowburnProgress?.lastCompletedTarget) {
      fetchAllNucleiFindings();
    }
  }, [slowburnProgress?.lastCompletedTarget, fetchAllNucleiFindings]);

  const testSlowburnApiKey = async () => {
    if (!slowburnApiKey) return;
    setSlowburnApiKeyTesting(true);
    try {
      const res = await fetch('/api/api/hackerone/test-key', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: slowburnApiKey }),
      });
      if (res.ok) {
        const data = await res.json();
        setSlowburnApiKeyValid(data.success === true);
        if (data.success) {
          showToast({ tone: 'success', title: 'HackerOne API key verified.' });
        }
      } else {
        setSlowburnApiKeyValid(false);
      }
    } catch {
      setSlowburnApiKeyValid(false);
    } finally {
      setSlowburnApiKeyTesting(false);
    }
  };

  const handleStartWildfire = () => {
    const targets = wildcardTargets.filter((t) => selectedTargetIds.has(String(t.id)));
    if (targets.length === 0) return;
    startWildfire?.(targets);
  };

  const handleStartSlowburn = () => {
    if (!slowburnApiKeyValid || !slowburnApiKey) return;
    startSlowburn?.({
      apiKey: slowburnApiKey,
      bountyOnly: slowburnBountyOnly,
    });
  };

  const handleCancelWildfire = async () => {
    const confirmed = await confirmDialog({
      title: 'Cancel Wildfire?',
      body: 'The running Auto scan stops and remaining queued targets will not start. Results already saved stay in place.',
      confirmLabel: 'Cancel Wildfire',
      cancelLabel: 'Keep running',
      tone: 'danger',
    });
    if (confirmed) {
      cancelWildfire?.();
    }
  };

  const handleCancelSlowburn = async () => {
    const confirmed = await confirmDialog({
      title: 'Cancel Slowburn?',
      body: 'The current target stops and Slowburn will not pick another program. Saved results stay in place.',
      confirmLabel: 'Cancel Slowburn',
      cancelLabel: 'Keep running',
      tone: 'danger',
    });
    if (confirmed) {
      cancelSlowburn?.();
    }
  };

  const scannedStats = targetStats[scannedTargetId] || {};
  const maxSubdomains = autoScanConfig?.maxConsolidatedSubdomains ?? 2500;
  const maxLiveServers = autoScanConfig?.maxLiveWebServers ?? 500;
  const stepLabel = formatStepName(scannedStep, autoScanConfig);

  // Build Wildfire target rows (running or idle)
  const wildfireRows = useMemo(() => {
    const list = isWildfireRunning && wildfireProgress?.targets
      ? wildfireProgress.targets
      : wildcardTargets;

    return list.map((target, idx) => {
      const stats = targetStats[target.id] || {};
      let status = stats.autoStatus || 'idle';
      let step = '-';

      if (isWildfireRunning && wildfireProgress) {
        if (idx === wildfireProgress.currentIndex) {
          status = 'running';
          step = stepLabel;
        } else if (idx > wildfireProgress.currentIndex) {
          status = 'queued';
        } else if (wildfireProgress.limitSkipped?.[target.id]) {
          status = 'skipped';
        } else if (wildfireProgress.startFailed?.[target.id]) {
          status = 'failed';
        } else {
          status = stats.autoStatus && stats.autoStatus !== 'running' ? stats.autoStatus : 'completed';
        }
      }

      return {
        id: String(target.id),
        target: target.scope_target || '',
        status,
        step,
        subdomains: stats.subdomains ?? null,
        live: stats.webServers ?? null,
        findings: stats.nucleiTotal ?? null,
        impact: stats.nucleiImpactful ?? null,
      };
    });
  }, [isWildfireRunning, wildfireProgress, wildcardTargets, targetStats, stepLabel]);

  const presentStatuses = useMemo(() => {
    const counts = new Map();
    for (const r of wildfireRows) {
      if (r.status && r.status !== 'idle') {
        counts.set(r.status, (counts.get(r.status) || 0) + 1);
      }
    }
    return counts;
  }, [wildfireRows]);

  const visibleWildfireRows = useMemo(() => {
    if (statusChip === 'all') return wildfireRows;
    return wildfireRows.filter((r) => r.status === statusChip);
  }, [wildfireRows, statusChip]);

  const wildfireColumns = useMemo(
    () => [
      { key: 'target', label: 'Target', type: 'host', identifier: true },
      {
        key: 'status',
        label: 'Status',
        type: 'status-pill',
        render: (r) => {
          if (!r.status || r.status === 'idle') return <span className="af-a5-muted">-</span>;
          if (r.status === 'skipped') return <StatusPill status="partial" label="Skipped" />;
          return <StatusPill status={r.status} />;
        },
      },
      {
        key: 'step',
        label: 'Step',
        type: 'text',
        render: (r) => (r.step && r.step !== '-' ? r.step : <span className="af-a5-muted">-</span>),
      },
      { key: 'subdomains', label: 'Subdomains', type: 'count' },
      { key: 'live', label: 'Live', type: 'count' },
      { key: 'findings', label: 'Findings', type: 'count' },
      { key: 'impact', label: 'Impact', type: 'count' },
    ],
    []
  );

  const slowburnColumns = useMemo(
    () => [
      { key: 'program', label: 'Program', type: 'text' },
      { key: 'target', label: 'Target', type: 'host', identifier: true },
      { key: 'subdomains', label: 'Subdomains', type: 'count' },
      { key: 'webServers', label: 'Live', type: 'count' },
      { key: 'nucleiTotal', label: 'Findings', type: 'count' },
    ],
    []
  );

  const slowburnRows = useMemo(
    () =>
      (slowburnProgress?.scannedTargets || []).map((st, idx) => ({
        id: `${st.program || 'prog'}-${st.target || idx}-${idx}`,
        program: st.program || '-',
        target: st.target || '-',
        subdomains: st.subdomains ?? null,
        webServers: st.webServers ?? null,
        nucleiTotal: st.nucleiTotal ?? null,
      })),
    [slowburnProgress]
  );

  const findingsTotalAcrossTargets = useMemo(() => {
    let sum = 0;
    for (const s of Object.values(targetStats)) {
      sum += s?.nucleiTotal || 0;
    }
    return sum || allNucleiFindings.length;
  }, [targetStats, allNucleiFindings.length]);

  const elapsedMs = isWildfireRunning && wildfireProgress?.startedAt
    ? Math.max(0, nowMs - wildfireProgress.startedAt)
    : isSlowburnRunning && slowburnProgress?.startedAt
      ? Math.max(0, nowMs - slowburnProgress.startedAt)
      : 0;

  const activeHeadAction = isWildfireRunning ? (
    <Button tier="danger" size="lg" onClick={handleCancelWildfire}>
      Cancel Wildfire
    </Button>
  ) : isSlowburnRunning ? (
    <Button tier="danger" size="lg" onClick={handleCancelSlowburn}>
      Cancel Slowburn
    </Button>
  ) : preset === 'wildfire' ? (
    <Button
      tier="primary"
      size="lg"
      disabled={selectedTargetIds.size === 0}
      onClick={handleStartWildfire}
    >
      Start Wildfire ({formatCount(selectedTargetIds.size)} {selectedTargetIds.size === 1 ? 'target' : 'targets'})
    </Button>
  ) : (
    <Button
      tier="primary"
      size="lg"
      disabled={!slowburnApiKeyValid}
      onClick={handleStartSlowburn}
    >
      Start Slowburn
    </Button>
  );

  const statusChipsBar = presentStatuses.size > 0 ? (
    <div className="af-a5-inline" role="group" aria-label="Target status filter">
      <button
        type="button"
        className={`af-chip${statusChip === 'all' ? ' is-active' : ''}`}
        aria-pressed={statusChip === 'all'}
        onClick={() => setStatusChip('all')}
      >
        <span>All</span>
        <span className="af-chip-n">{formatCount(wildfireRows.length)}</span>
      </button>
      {[...presentStatuses.entries()].map(([stateKey, count]) => (
        <button
          key={stateKey}
          type="button"
          className={`af-chip${statusChip === stateKey ? ' is-active' : ''}`}
          aria-pressed={statusChip === stateKey}
          onClick={() => setStatusChip(stateKey)}
        >
          <span style={{ textTransform: 'capitalize' }}>{stateKey}</span>
          <span className="af-chip-n">{formatCount(count)}</span>
        </button>
      ))}
    </div>
  ) : null;

  return (
    <div className="af-global-page">
      <header className="af-global-head">
        <div>
          <h1 className="af-global-title">Global scans</h1>
          <p className="af-global-lead">
            Run the Wildcard methodology across many targets, one after another.
          </p>
        </div>
        <div className="af-a5-inline">{activeHeadAction}</div>
      </header>

      {(isWildfireRunning || isSlowburnRunning) && (
        <div className="af-global-status-line" role="status" aria-live="polite">
          <StatusPill status="running" />
          <span>{formatElapsedClock(elapsedMs)}</span>
          <span>&middot;</span>
          {isWildfireRunning && wildfireProgress ? (
            <span>
              Wildfire &middot; target {formatCount(Math.min(wildfireProgress.currentIndex + 1, wildfireProgress.totalTargets))} of{' '}
              {formatCount(wildfireProgress.totalTargets)}: {wildfireProgress.currentTarget?.scope_target || '-'}, {stepLabel}
            </span>
          ) : (
            <span>
              Slowburn &middot; {slowburnProgress?.currentProgram || 'Selecting program'}
              {slowburnProgress?.currentTarget ? `: ${slowburnProgress.currentTarget}, ${stepLabel}` : ''}
            </span>
          )}
        </div>
      )}

      <Tabs
        tabs={[
          { id: 'runs', label: 'Runs' },
          { id: 'findings', label: 'Findings', count: allNucleiFindings.length },
        ]}
        active={activeTab}
        onChange={setActiveTab}
      />

      {activeTab === 'runs' && (
        <div className="af-a5-stack">
          <div className="af-a5-split-head">
            <div className="af-a5-inline">
              <SegmentedControl
                ariaLabel="Global scan preset"
                value={preset}
                onChange={setPreset}
                disabled={isWildfireRunning || isSlowburnRunning}
                options={[
                  { value: 'wildfire', label: 'Wildfire' },
                  { value: 'slowburn', label: 'Slowburn' },
                ]}
              />
              <span className="af-a5-hint">{PRESET_COPY[preset]}</span>
            </div>
          </div>

          {preset === 'wildfire' && (
            <div className="af-a5-stack">
              <MetricGrid
                columns={3}
                metrics={[
                  {
                    label: 'Targets',
                    value: isWildfireRunning && wildfireProgress
                      ? `${formatCount(Math.min(wildfireProgress.currentIndex + 1, wildfireProgress.totalTargets))} of ${formatCount(wildfireProgress.totalTargets)}`
                      : `${formatCount(selectedTargetIds.size)} of ${formatCount(wildcardTargets.length)}`,
                  },
                  {
                    label: 'Elapsed',
                    value: isWildfireRunning ? formatElapsedClock(elapsedMs) : '-',
                  },
                  {
                    label: 'Current target',
                    value: isWildfireRunning ? (wildfireProgress?.currentTarget?.scope_target || '-') : '-',
                  },
                  {
                    label: 'Subdomains on this target',
                    value: isWildfireRunning ? `${formatCount(scannedStats.subdomains ?? 0)} / ${formatCount(maxSubdomains)}` : '-',
                  },
                  {
                    label: 'Live web servers',
                    value: isWildfireRunning ? `${formatCount(scannedStats.webServers ?? 0)} / ${formatCount(maxLiveServers)}` : '-',
                  },
                  {
                    label: 'Findings so far',
                    value: formatCount(findingsTotalAcrossTargets),
                  },
                ]}
              />

              {statusChipsBar}

              <DataTable
                tableId="global-scans-wildfire"
                rows={visibleWildfireRows}
                columns={wildfireColumns}
                rowKey={(r) => r.id}
                columnCap={7}
                selectable={!isWildfireRunning}
                selectedKeys={selectedTargetIds}
                onSelectionChange={setSelectedTargetIds}
                status={loadingStats && wildfireRows.length === 0 ? 'loading' : 'ready'}
                loadingLabel="Loading Wildcard targets..."
                filter="simple"
                searchPlaceholder="Filter Wildcard targets..."
                empty={{
                  title: 'No Wildcard scope targets yet',
                  body: 'Add Wildcard scope targets from the target bar before starting Wildfire.',
                }}
              />
            </div>
          )}

          {preset === 'slowburn' && (
            <div className="af-a5-stack">
              {isSlowburnRunning && slowburnProgress ? (
                <>
                  <MetricGrid
                    columns={3}
                    metrics={[
                      { label: 'Programs scanned', value: formatCount(slowburnProgress.programsScanned || 0) },
                      { label: 'Targets scanned', value: formatCount(slowburnProgress.targetsScanned || 0) },
                      { label: 'Elapsed', value: formatElapsedClock(elapsedMs) },
                      { label: 'Current target', value: slowburnProgress.currentTarget || '-' },
                      {
                        label: 'Subdomains on this target',
                        value: `${formatCount(scannedStats.subdomains ?? 0)} / ${formatCount(maxSubdomains)}`,
                      },
                      {
                        label: 'Live web servers',
                        value: `${formatCount(scannedStats.webServers ?? 0)} / ${formatCount(maxLiveServers)}`,
                      },
                    ]}
                  />

                  <DataTable
                    tableId="global-scans-slowburn"
                    rows={slowburnRows}
                    columns={slowburnColumns}
                    rowKey={(r) => r.id}
                    columnCap={5}
                    filter="simple"
                    searchPlaceholder="Filter completed targets..."
                    empty={{
                      title: 'No completed targets yet',
                      body: 'Targets appear here as Slowburn completes each Auto scan.',
                    }}
                  />

                  <div className="af-a5-card">
                    <strong className="af-a5-card-title">
                      Activity log ({formatCount(slowburnLog.length)})
                    </strong>
                    <pre className="af-a5-well" style={{ maxHeight: '16rem', overflowY: 'auto' }}>
                      {slowburnLog.length === 0
                        ? 'Waiting for activity...'
                        : slowburnLog
                            .slice()
                            .reverse()
                            .map((entry) => `${entry.time}  ${entry.message}`)
                            .join('\n')}
                    </pre>
                  </div>
                </>
              ) : (
                <div className="af-a5-card">
                  <div className="af-a5-stack">
                    <div>
                      <Form.Label htmlFor="slowburn-h1-key">HackerOne API key</Form.Label>
                      <div className="af-a5-inline">
                        <Form.Control
                          id="slowburn-h1-key"
                          type="password"
                          placeholder="username:api_token"
                          value={slowburnApiKey}
                          onChange={(e) => {
                            setSlowburnApiKey(e.target.value);
                            setSlowburnApiKeyValid(false);
                          }}
                          style={{ maxWidth: '28rem' }}
                        />
                        <Button
                          tier="secondary"
                          size="md"
                          busy={slowburnApiKeyTesting}
                          disabled={!slowburnApiKey || slowburnApiKeyTesting}
                          onClick={testSlowburnApiKey}
                        >
                          {slowburnApiKeyValid ? 'Verified' : 'Verify key'}
                        </Button>
                      </div>
                      <div className="af-a5-hint mt-1">
                        Format: <code>username:api_token</code> from HackerOne Settings &gt; API Token.
                      </div>
                    </div>

                    <Form.Check
                      type="switch"
                      id="slowburn-bounty-only"
                      label="Only scan programs that pay a bounty"
                      checked={slowburnBountyOnly}
                      onChange={(e) => setSlowburnBountyOnly(e.target.checked)}
                    />

                    {slowburnApiKey && !slowburnApiKeyValid && !slowburnApiKeyTesting && (
                      <Callout tone="warning" compact>
                        Verify the HackerOne API key before starting Slowburn.
                      </Callout>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {activeTab === 'findings' && (
        <NucleiFindingsTable
          findings={allNucleiFindings}
          tableId="global-scans-findings"
          showToolColumn
          showScopeTargetColumn
          status={loadingFindings && allNucleiFindings.length === 0 ? 'loading' : 'ready'}
          onRetry={fetchAllNucleiFindings}
          extraActions={
            <Button
              tier="secondary"
              size="sm"
              icon="bi-arrow-clockwise"
              busy={loadingFindings}
              onClick={fetchAllNucleiFindings}
            >
              Refresh
            </Button>
          }
          empty={{
            title: 'No findings across Wildcard targets yet',
            body: 'Run Wildfire, Slowburn, or a per-target Nuclei scan to see findings here.',
          }}
        />
      )}
    </div>
  );
}
