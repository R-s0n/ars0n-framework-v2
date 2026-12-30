import {
  normalizeScanStatus,
  isLiveStatus,
  parseServerTime,
  parseDurationMs,
} from '../utils/formatters';
import { explainScanError } from './scanErrors';
import { hasCancelRoute } from './cancelRoutes';
import { unprovenRun } from './unprovenRun';
import { triageCardLine } from '../utils/triageCardHelpers';

export const METADATA_STEP_LABELS = Object.freeze({
  initializing: 'Starting',
  names: 'Finding out who each server is',
  screenshots: 'Capturing screenshots',
  katana: 'Crawling with Katana',
  ssl: 'Checking TLS certificates',
  technology: 'Detecting technologies',
  ffuf: 'Fuzzing directories',
});

// The Company scan always runs all of its steps, in this order, and names them itself.
const COMPANY_METADATA_STEPS = Object.freeze({
  'Names and certificates': 'names',
  Screenshots: 'screenshots',
  'Katana crawl': 'katana',
  'TLS certificates': 'ssl',
  Technologies: 'technology',
  'ffuf scan': 'ffuf',
});

// The other steps give all servers to one tool at once, so their count stays at 0 until they end.
const METADATA_STEPS_THAT_COUNT = ['names', 'katana', 'ffuf'];

/**
 * Count non-empty lines in a scan result string (or sql.NullString).
 * Returns null for null/undefined/empty input.
 */
export function countLines(text) {
  const raw = text && typeof text === 'object' && 'String' in text
    ? (text.Valid === false ? '' : text.String)
    : text;
  if (raw === null || raw === undefined || raw === '') return null;
  const lines = String(raw)
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0);
  return lines.length;
}

/**
 * Return the newest row whose status normalizes to `completed`, or null.
 */
export function lastGood(rows) {
  if (!Array.isArray(rows) || rows.length === 0) return null;
  for (const row of rows) {
    if (!row) continue;
    const norm = normalizeScanStatus(row.status, { pendingMeans: 'running' });
    if (norm.key === 'completed') return row;
  }
  return null;
}

function unwrapNullString(val) {
  if (val === null || val === undefined) return null;
  if (typeof val === 'object' && 'String' in val) {
    return val.Valid ? val.String : null;
  }
  return String(val);
}

function makeBaseSnapshot({
  toolKey,
  targetId,
  sectionKey = null,
  rawStatus = null,
  status = 'not_run',
  unrecognized = null,
  runId = null,
  startedAt = null,
  finishedAt = null,
  durationMs = null,
  progress = null,
  phase = null,
  currentItem = null,
  newCount = null,
  resultCount = null,
  resultNoun = null,
  lastGoodRow = null,
  hasEverRun = false,
  runCount = 0,
  error = null,
  partialReason = null,
  statusLabel = null,
  autoScanSessionId = null,
  source = 'legacy-row',
  openResults = null,
  refresh = null,
}) {
  const live = isLiveStatus(status);
  return {
    toolKey,
    targetId: targetId || '',
    sectionKey,
    rawStatus,
    status,
    unrecognized,
    runId: runId ? String(runId) : null,
    startedAt,
    finishedAt,
    durationMs,
    progress,
    phase,
    currentItem,
    newCount,
    resultCount: typeof resultCount === 'number' && Number.isFinite(resultCount) ? resultCount : null,
    resultNoun,
    lastGood: lastGoodRow,
    hasEverRun: Boolean(hasEverRun),
    runCount: Number.isFinite(Number(runCount)) ? Number(runCount) : 0,
    error,
    stop: null,
    startedBy: null,
    partialReason,
    statusLabel,
    autoScanSessionId: autoScanSessionId ? String(autoScanSessionId) : null,
    canCancel: Boolean(live && hasCancelRoute(toolKey)),
    source,
    openResults,
    refresh,
  };
}

/**
 * Adapter for legacy scan rows (Discovery, Company, URL crawlers, Nuclei, etc.).
 */
export function fromLegacyRow({
  toolKey,
  targetId,
  sectionKey = null,
  row = null,
  rows = [],
  statusOverride = null,
  isScanning = false,
  resultCount = null,
  lastGoodCount = resultCount,
  resultNoun = null,
  progress = null,
  phase = null,
  currentItem = null,
  partialReason = null,
  openResults = null,
  refresh = null,
}) {
  const list = Array.isArray(rows) ? rows : [];
  const rawStatus = statusOverride || row?.status || null;
  let norm = normalizeScanStatus(rawStatus, { pendingMeans: 'running' });
  let finalPhase = phase;

  if (isScanning && !isLiveStatus(norm.key)) {
    norm = normalizeScanStatus('running');
    if (!finalPhase) finalPhase = 'Starting\u2026';
  } else if (String(rawStatus || '').trim().toLowerCase() === 'processing' && !finalPhase) {
    finalPhase = 'Processing a large result set';
  }

  const runId = row?.scan_id || row?.id || null;
  const startedAt = parseServerTime(row?.created_at || row?.started_at);
  const durationMs = parseDurationMs(unwrapNullString(row?.execution_time));
  const completedAt = parseServerTime(row?.completed_at || row?.finished_at);
  const finishedAt = completedAt || (startedAt && durationMs !== null && !isLiveStatus(norm.key)
    ? startedAt + durationMs
    : null);

  const rawError = unwrapNullString(row?.error) || unwrapNullString(row?.error_message) || null;
  const error = norm.unrecognized
    ? { summary: `Unrecognized status "${norm.unrecognized}".`, detail: norm.unrecognized }
    : (norm.key === 'failed' || rawError ? explainScanError(toolKey, rawError) : null);
  const missedPart = norm.key === 'completed' && error?.partial ? error.partial : null;

  const goodRow = lastGood(list);
  const lastGoodSummary = goodRow
    ? {
        runId: String(goodRow.scan_id || goodRow.id || ''),
        finishedAt: parseServerTime(goodRow.completed_at || goodRow.created_at),
        resultCount: typeof lastGoodCount === 'number' ? lastGoodCount : countLines(goodRow.result),
      }
    : null;

  const hasEverRun = Boolean(row || list.length > 0 || isScanning);

  return makeBaseSnapshot({
    toolKey,
    targetId,
    sectionKey,
    rawStatus,
    status: missedPart ? 'partial' : norm.key,
    unrecognized: norm.unrecognized || null,
    runId,
    startedAt,
    finishedAt,
    durationMs,
    progress,
    phase: finalPhase,
    currentItem,
    resultCount,
    resultNoun,
    lastGoodRow: lastGoodSummary,
    hasEverRun,
    runCount: list.length || (row ? 1 : 0),
    error,
    partialReason: partialReason || missedPart,
    autoScanSessionId: row?.auto_scan_session_id || null,
    source: 'legacy-row',
    openResults,
    refresh,
  });
}

/**
 * Adapter for Wildcard and Company metadata scans (BUILD-SPEC 2.11.4).
 */
export function fromMetadataRow({
  toolKey = 'metadata',
  targetId,
  sectionKey = 'wildcard/decision-point',
  row = null,
  rows = [],
  isScanning = false,
  openResults = null,
}) {
  const totalUrls = Number(row?.total_urls || 0);
  const processedUrls = Number(row?.processed_urls || 0);
  const step = COMPANY_METADATA_STEPS[row?.current_step] || row?.current_step || null;
  const steps = toolKey === 'company-metadata' ? Object.values(COMPANY_METADATA_STEPS) : null;
  const stepName = step ? (METADATA_STEP_LABELS[step] || step) : null;
  let phase = null;
  if (stepName) {
    if (steps && steps.length > 0) {
      const idx = steps.indexOf(step);
      phase = idx >= 0 ? `Step ${idx + 1} of ${steps.length}: ${stepName}` : stepName;
    } else {
      phase = stepName;
    }
  }
  const statusOverride = row?.cancel_requested && isLiveStatus(row?.status, { pendingMeans: 'running' })
    ? 'cancelling'
    : null;
  const progress = totalUrls > 0 && (!step || METADATA_STEPS_THAT_COUNT.includes(step))
    ? { done: processedUrls, total: totalUrls, noun: 'Server', step: phase }
    : null;
  const resultCount = row && (row.status === 'success' || row.status === 'completed' || row.status === 'cancelled')
    ? totalUrls
    : null;

  return fromLegacyRow({
    toolKey,
    targetId,
    sectionKey,
    row,
    rows,
    statusOverride,
    isScanning,
    resultCount,
    resultNoun: 'servers profiled',
    progress,
    phase,
    currentItem: row?.current_url || null,
    openResults,
  });
}

/**
 * Adapter for Arjun and x8 hidden-parameter scans (BUILD-SPEC 2.11.4).
 */
export function fromParamScan({
  toolKey,
  targetId,
  sectionKey = 'url/hidden-vectors-chunking',
  row = null,
  rows = [],
  isScanning = false,
  openResults = null,
}) {
  const done = Number(row?.processed_endpoints || 0);
  const total = Number(row?.total_endpoints || 0);
  const progress = done > 0 && total > 0 ? { done, total, noun: 'Endpoint' } : null;
  const phase = isScanning && !progress ? 'Scanning' : null;
  const resultCount = typeof row?.parameters_found === 'number' ? row.parameters_found : null;
  const norm = normalizeScanStatus(row?.status, { pendingMeans: 'running' });
  const partialReason = norm.key === 'partial'
    ? (row?.partial_reason || 'Some passes failed.')
    : null;

  return fromLegacyRow({
    toolKey,
    targetId,
    sectionKey,
    row,
    rows,
    isScanning,
    resultCount,
    resultNoun: 'parameters',
    progress,
    phase,
    partialReason,
    openResults,
  });
}

const SCAN_UNIT_LABELS = {
  vector: 'Vector',
  url: 'URL',
  endpoint: 'Endpoint',
  repository: 'Repository',
  request: 'Request',
  token: 'Token',
};

/**
 * Adapter for URL attack tool vector scans (BUILD-SPEC 2.11.4).
 */
export function fromVectorStatus({
  toolKey,
  targetId,
  sectionKey,
  data = null,
  runs = [],
  openResults = null,
}) {
  const scan = data?.scan || null;
  const elig = data?.eligibility || null;
  const rawStatus = scan?.status || null;
  const norm = normalizeScanStatus(rawStatus);
  const unitKey = String(elig?.scan_unit || 'vector').toLowerCase();
  const unit = SCAN_UNIT_LABELS[unitKey] || 'Vector';
  const total = Number(scan?.eligible_vectors || 0);
  const done = Number(scan?.completed_vectors || 0);
  const progress = isLiveStatus(norm.key) && total > 0
    ? { done, total, noun: unit, found: Number(scan?.finding_count || 0) }
    : null;

  const startedAt = parseServerTime(scan?.created_at || scan?.started_at);
  const finishedAt = parseServerTime(scan?.completed_at || scan?.finished_at);
  const durationMs = startedAt && finishedAt && finishedAt >= startedAt
    ? finishedAt - startedAt
    : parseDurationMs(scan?.execution_time);
  const rawError = scan?.error || null;
  const unproven = unprovenRun(scan);
  let error = null;
  if (norm.unrecognized) {
    error = { summary: `Unrecognized status "${norm.unrecognized}".`, detail: norm.unrecognized };
  } else if (unproven) {
    error = { summary: unproven.summary, detail: unproven.reason };
  } else if (norm.key === 'failed' || rawError) {
    error = explainScanError(toolKey, rawError);
  }

  return makeBaseSnapshot({
    toolKey,
    targetId,
    sectionKey,
    rawStatus,
    status: unproven?.status || norm.key,
    statusLabel: unproven?.label || null,
    partialReason: unproven?.summary || null,
    unrecognized: norm.unrecognized || null,
    runId: scan?.scan_id || scan?.id || null,
    startedAt,
    finishedAt,
    durationMs,
    progress,
    currentItem: scan?.current_host || null,
    resultCount: typeof scan?.finding_count === 'number' ? scan.finding_count : null,
    resultNoun: 'findings',
    hasEverRun: Boolean(scan),
    runCount: Array.isArray(runs) ? runs.length : 0,
    error,
    source: 'run',
    openResults,
  });
}

/**
 * Adapter for ffuf flow runs (BUILD-SPEC 2.11.4).
 */
export function fromFuzzRun({
  targetId,
  sectionKey = 'url/hidden-vectors-brute-force',
  run = null,
  isRunning = false,
  findingCount = null,
  openResults = null,
}) {
  const rawStatus = run?.status || (run?.running || isRunning ? 'running' : null);
  let norm = normalizeScanStatus(rawStatus);
  if ((run?.running || isRunning) && !isLiveStatus(norm.key)) {
    norm = normalizeScanStatus('running');
  }
  const stepsBlocked = Number(run?.steps_blocked || 0);
  let status = norm.key;
  let partialReason = null;
  if (status === 'completed' && stepsBlocked > 0) {
    status = 'partial';
    partialReason = `${stepsBlocked} ${stepsBlocked === 1 ? 'step was' : 'steps were'} refused before the run started.`;
  }

  const total = Number(run?.steps_total || 0);
  const done = Number(run?.steps_done || 0);
  const progress = isLiveStatus(status) && total > 0
    ? { done, total, noun: 'Scan', found: Number(run?.findings_new || 0) }
    : null;
  const startedAt = parseServerTime(run?.started_at || run?.created_at);
  const finishedAt = parseServerTime(run?.completed_at || run?.finished_at);
  const durationMs = startedAt && finishedAt && finishedAt >= startedAt ? finishedAt - startedAt : null;
  const currentItem = run?.current_step?.host || run?.current_step?.name || null;
  const error = norm.unrecognized
    ? { summary: `Unrecognized status "${norm.unrecognized}".`, detail: norm.unrecognized }
    : (status === 'failed' || run?.error ? explainScanError('ffuf', run?.error || 'The fuzz run failed.') : null);

  return makeBaseSnapshot({
    toolKey: 'ffuf',
    targetId,
    sectionKey,
    rawStatus,
    status,
    unrecognized: norm.unrecognized || null,
    runId: run?.id || run?.run_id || null,
    startedAt,
    finishedAt,
    durationMs,
    progress,
    currentItem,
    newCount: typeof run?.findings_new === 'number' ? run.findings_new : null,
    resultCount: typeof findingCount === 'number' ? findingCount : (typeof run?.findings_new === 'number' ? run.findings_new : null),
    resultNoun: 'findings',
    hasEverRun: Boolean(run),
    runCount: 0,
    error,
    partialReason,
    source: 'run',
    openResults,
  });
}

/**
 * Adapter for active HTTP flow detection (BUILD-SPEC 2.11.4).
 */
export function fromDetectRun({
  targetId,
  sectionKey = 'url/request-flows',
  run = null,
  flowCount = null,
  openResults = null,
}) {
  const rawStatus = run?.status || null;
  const norm = normalizeScanStatus(rawStatus);
  const planned = Number(run?.planned || 0);
  const sent = Number(run?.sent || 0);
  const progress = isLiveStatus(norm.key) && planned > 0
    ? { done: sent, total: planned, noun: 'Detecting flows' }
    : null;
  const phase = isLiveStatus(norm.key)
    ? (run?.redirects ? `${run.redirects} redirects` : null)
    : null;
  const rawError = run?.last_error || run?.abort_reason || null;
  const error = norm.unrecognized
    ? { summary: `Unrecognized status "${norm.unrecognized}".`, detail: norm.unrecognized }
    : (norm.key === 'failed' ? explainScanError('flow-detection', rawError || 'Flow detection failed.') : null);

  return makeBaseSnapshot({
    toolKey: 'flow-detection',
    targetId,
    sectionKey,
    rawStatus,
    status: norm.key,
    unrecognized: norm.unrecognized || null,
    runId: run?.run_id || run?.id || (run ? 'current' : null),
    startedAt: parseServerTime(run?.started_at || run?.created_at),
    finishedAt: parseServerTime(run?.completed_at || run?.finished_at),
    progress,
    phase,
    resultCount: typeof flowCount === 'number' ? flowCount : null,
    resultNoun: 'flows',
    hasEverRun: Boolean(run && norm.key !== 'not_run'),
    runCount: 0,
    error,
    source: 'run',
    openResults,
  });
}

/**
 * Adapter for URL endpoint validation & investigation (BUILD-SPEC 2.11.4).
 */
export function fromEndpointScan({
  targetId,
  sectionKey = 'url/endpoints',
  run = null,
  isRunning = false,
  endpointCount = null,
  openResults = null,
}) {
  const rawStatus = run?.status || (isRunning ? 'running' : null);
  let norm = normalizeScanStatus(rawStatus);
  if (isRunning && !isLiveStatus(norm.key)) {
    norm = normalizeScanStatus('running');
  }
  const phaseKey = run?.phase;
  const phase = phaseKey === 'investigate'
    ? 'Investigating'
    : phaseKey === 'validate'
      ? 'Validating'
      : (isLiveStatus(norm.key) ? 'Starting\u2026' : null);
  const sub = phaseKey === 'investigate' ? run?.investigation : run?.validation;
  const total = Number(sub?.total_endpoints || run?.total || 0);
  const done = Number(sub?.processed_endpoints || run?.done || 0);
  const progress = isLiveStatus(norm.key) && total > 0
    ? { done, total, noun: phase || 'Endpoint' }
    : null;
  const rawError = run?.error || null;
  const error = norm.unrecognized
    ? { summary: `Unrecognized status "${norm.unrecognized}".`, detail: norm.unrecognized }
    : (norm.key === 'failed' || rawError ? explainScanError('endpoint-scan', rawError) : null);

  return makeBaseSnapshot({
    toolKey: 'endpoint-scan',
    targetId,
    sectionKey,
    rawStatus,
    status: norm.key,
    unrecognized: norm.unrecognized || null,
    runId: run?.run_id || run?.id || null,
    startedAt: parseServerTime(run?.started_at || run?.created_at),
    finishedAt: parseServerTime(run?.completed_at || run?.finished_at),
    progress,
    phase,
    resultCount: typeof endpointCount === 'number' ? endpointCount : null,
    resultNoun: 'endpoints',
    hasEverRun: Boolean(run),
    runCount: 0,
    error,
    source: 'run',
    openResults,
  });
}

/**
 * Adapter for attack vector reflection probe (BUILD-SPEC 2.11.4).
 */
export function fromReflection({
  targetId,
  sectionKey = 'url/attack-vectors',
  state = null,
  isProbing = false,
  errorText = null,
  openResults = null,
}) {
  const isCancelling = Boolean(state?.cancel_requested && (state?.running || isProbing));
  const rawStatus = isCancelling
    ? 'cancelling'
    : (state?.running || isProbing ? 'running' : (state?.status || (state?.run_error || errorText ? 'failed' : null)));
  const norm = normalizeScanStatus(rawStatus);
  const phase = state?.phase === 'passive'
    ? 'Reading stored responses'
    : (isLiveStatus(norm.key) ? 'Probing' : null);
  const total = Number(state?.progress?.total || 0);
  const done = Number(state?.progress?.done || 0);
  const progress = isLiveStatus(norm.key) && total > 0
    ? { done, total, noun: 'Probing' }
    : null;
  const rawError = state?.run_error || errorText || null;
  const error = norm.unrecognized
    ? { summary: `Unrecognized status "${norm.unrecognized}".`, detail: norm.unrecognized }
    : (norm.key === 'failed' || rawError ? explainScanError('reflection-probe', rawError) : null);

  return makeBaseSnapshot({
    toolKey: 'reflection-probe',
    targetId,
    sectionKey,
    rawStatus,
    status: norm.key,
    unrecognized: norm.unrecognized || null,
    runId: state?.run_id || (state?.running ? 'current' : null),
    startedAt: parseServerTime(state?.started_at || state?.created_at),
    finishedAt: parseServerTime(state?.completed_at || state?.finished_at),
    progress,
    phase,
    resultCount: typeof state?.probed === 'number' ? state.probed : null,
    resultNoun: 'vectors probed',
    hasEverRun: Boolean(state && (state.running || state.status || state.run_id)),
    runCount: 0,
    error,
    source: 'run',
    openResults,
  });
}

/**
 * Adapter for attack vector triage classifier pass (BUILD-SPEC 2.11.4).
 */
export function fromTriage({
  targetId,
  sectionKey = 'url/attack-vectors',
  state = null,
  errorText = null,
  openResults = null,
}) {
  const isCancelling = Boolean(state?.cancelling && state?.running);
  const rawStatus = isCancelling
    ? 'cancelling'
    : (state?.running ? 'running' : (state?.status || (state?.error || errorText ? 'failed' : null)));
  const norm = normalizeScanStatus(rawStatus);
  const total = Number(state?.planned || 0);
  const done = Number(state?.completed || 0);
  const progress = isLiveStatus(norm.key) && total > 0
    ? { done, total, noun: 'Question' }
    : null;
  const line = triageCardLine(state);
  const rawError = state?.error || errorText || null;
  const error = norm.unrecognized
    ? { summary: `Unrecognized status "${norm.unrecognized}".`, detail: norm.unrecognized }
    : (norm.key === 'failed' || rawError ? explainScanError('triage', rawError) : null);

  return makeBaseSnapshot({
    toolKey: 'triage',
    targetId,
    sectionKey,
    rawStatus,
    status: norm.key,
    unrecognized: norm.unrecognized || null,
    runId: state?.runId || null,
    startedAt: parseServerTime(state?.createdAt),
    progress,
    phase: line?.text || null,
    resultCount: typeof state?.coverage?.Positive === 'number' ? state.coverage.Positive : null,
    resultNoun: 'vectors flagged',
    hasEverRun: Boolean(state?.hasRun),
    runCount: 0,
    error,
    // The server's own reason is long and stays under View details.
    partialReason: norm.key === 'partial'
      ? 'not every question was answered. Triage coverage shows which ones and why'
      : null,
    source: 'run',
    openResults,
  });
}

/**
 * Adapter for Routing and WAF probe scans (BUILD-SPEC 2.11.4).
 */
export function fromWafScan({
  targetId,
  sectionKey = 'url/starting-point',
  row = null,
  rows = [],
  isScanning = false,
  runError = '',
  openResults = null,
}) {
  const snap = fromLegacyRow({
    toolKey: 'waf-probe',
    targetId,
    sectionKey,
    row,
    rows,
    isScanning,
    resultCount: typeof row?.targets_scanned === 'number' ? row.targets_scanned : null,
    resultNoun: 'targets scanned',
    phase: isScanning ? 'Probing the target' : null,
    openResults,
  });
  if (runError && !snap.error) {
    snap.error = explainScanError('waf-probe', runError);
  }
  // A run over several endpoints is one row per endpoint: Cancel has to stop the batch.
  const liveRow = rows?.find((r) => r?.run_id && isLiveStatus(r.status, { pendingMeans: 'running' }));
  snap.batchRunId = liveRow ? String(liveRow.run_id) : null;
  return snap;
}

/**
 * Adapter for Wildcard Auto scan (BUILD-SPEC 1.14.6, 2.11.4).
 */
export function fromAutoScan({ targetId, autoScan = null }) {
  if (!autoScan) {
    return makeBaseSnapshot({
      toolKey: 'auto-scan',
      targetId,
      sectionKey: 'wildcard/overview',
      source: 'auto-scan',
    });
  }

  let status = 'not_run';
  let phase = autoScan.progress?.label || null;
  if (autoScan.isCancelling) {
    status = 'cancelling';
  } else if (autoScan.isResuming) {
    status = 'paused';
    phase = 'Resuming\u2026';
  } else if (autoScan.isPausing) {
    status = 'running';
    phase = 'Pausing\u2026';
  } else if (autoScan.isPaused) {
    status = 'paused';
    if (autoScan.pausedReason === 'limit' && autoScan.limitMessage) {
      phase = `Paused at a limit: ${autoScan.limitMessage}`;
    }
  } else if (autoScan.isRunning) {
    status = 'running';
  } else if (autoScan.status === 'completed') {
    status = 'completed';
  } else if (autoScan.status === 'cancelled') {
    status = 'cancelled';
  } else if (autoScan.status === 'failed') {
    status = 'failed';
  }

  const prog = autoScan.progress || null;
  const progress = prog && prog.stepCount > 0 && isLiveStatus(status)
    ? { done: Math.max(0, (prog.stepIndex || 1) - 1), total: prog.stepCount, noun: 'Step' }
    : null;

  return makeBaseSnapshot({
    toolKey: 'auto-scan',
    targetId,
    sectionKey: 'wildcard/overview',
    rawStatus: autoScan.status || status,
    status,
    runId: autoScan.sessionId || (isLiveStatus(status) ? 'current' : null),
    startedAt: parseServerTime(autoScan.startedAt),
    progress,
    phase,
    hasEverRun: Boolean(autoScan.sessionId || status !== 'not_run'),
    source: 'auto-scan',
  });
}

/**
 * Adapter for global Wildfire scan (BUILD-SPEC 1.14.2).
 */
export function fromWildfire({ isRunning = false, progress = null }) {
  const status = isRunning ? 'running' : 'not_run';
  const total = Number(progress?.totalTargets || 0);
  const currentIdx = Number(progress?.currentIndex || 0);
  const done = Math.min(total, currentIdx + 1);
  const currentTarget = progress?.currentTarget?.scope_target || progress?.currentTarget || null;

  return makeBaseSnapshot({
    toolKey: 'wildfire',
    targetId: '*',
    sectionKey: 'global-scans',
    rawStatus: status,
    status,
    runId: isRunning ? `wildfire-${progress?.startedAt || 'current'}` : null,
    startedAt: parseServerTime(progress?.startedAt),
    progress: isRunning && total > 0 ? { done, total, noun: 'Target' } : null,
    phase: isRunning && total > 0 ? `Target ${done} of ${total}` : null,
    currentItem: currentTarget ? String(currentTarget) : null,
    hasEverRun: Boolean(isRunning || progress),
    source: 'global',
  });
}

/**
 * Adapter for global Slowburn scan (BUILD-SPEC 1.14.2).
 */
export function fromSlowburn({ isRunning = false, progress = null }) {
  const status = isRunning ? 'running' : 'not_run';
  const programs = Number(progress?.programsScanned || 0);
  const targets = Number(progress?.targetsScanned || 0);
  const currentItem = progress?.currentTarget || progress?.currentProgram || null;

  return makeBaseSnapshot({
    toolKey: 'slowburn',
    targetId: '*',
    sectionKey: 'global-scans',
    rawStatus: status,
    status,
    runId: isRunning ? `slowburn-${progress?.startedAt || 'current'}` : null,
    startedAt: parseServerTime(progress?.startedAt),
    progress: null,
    phase: isRunning ? `${programs} programs \u00b7 ${targets} targets` : null,
    currentItem: currentItem ? String(currentItem) : null,
    hasEverRun: Boolean(isRunning || progress),
    source: 'global',
  });
}
