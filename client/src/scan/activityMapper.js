import { TOOL_NAMES, defaultSectionLabelFor, jobLabel } from '../data/toolNames';
import {
  countOf,
  nounFor,
  formatCount,
  formatDuration,
  isLiveStatus,
  parseServerTime,
} from '../utils/formatters';

export const ACTIVITY_WINDOW_SECONDS = 600;
export const DEFAULT_POLL_RUNNING_MS = 3000;
export const DEFAULT_POLL_IDLE_MS = 15000;

// Map backend ScanKind keys -> client toolKey (for non-vector kinds)
const TOOL_KEY_BY_KIND = new Map();
for (const [toolKey, entry] of Object.entries(TOOL_NAMES)) {
  if (entry?.kind && entry.kind !== 'vector_scan' && !TOOL_KEY_BY_KIND.has(entry.kind)) {
    TOOL_KEY_BY_KIND.set(entry.kind, toolKey);
  }
}

/**
 * Resolve a server Activity item (4.4.5) to its client toolKey (4.4.6).
 */
export function resolveToolKeyForActivityItem(item) {
  if (!item) return '';
  if (item.kind === 'vector_scan') {
    const metaTool = item.meta?.tool || item.tool || '';
    if (metaTool && TOOL_NAMES[metaTool]) return metaTool;
    return metaTool || 'vector_scan';
  }
  if (item.kind === 'scan_approval') {
    const reqKind = item.meta?.requested_kind || '';
    return TOOL_KEY_BY_KIND.get(reqKind) || reqKind || 'scan_approval';
  }
  if (item.kind && TOOL_KEY_BY_KIND.has(item.kind)) {
    return TOOL_KEY_BY_KIND.get(item.kind);
  }
  if (item.tool && TOOL_NAMES[item.tool]) {
    return item.tool;
  }
  return item.kind || item.tool || '';
}

const SAFETY_LIMIT_REASONS = {
  rate_limited: 'when the target started rate limiting',
  target_degraded: 'when the target slowed down',
  transport_collapse: 'when connections to the target kept failing',
  target_blocking: 'when the target started blocking automated traffic',
};

// The server sends the run limit in whole seconds.
function runLimitReason(detail) {
  const seconds = Number(detail);
  if (!(seconds > 0)) return 'at the run limit';
  if (seconds % 3600 === 0) return `at the ${seconds / 3600}-hour run limit`;
  return `at the ${Math.max(1, Math.round(seconds / 60))}-minute run limit`;
}

/**
 * Normalize backend `stop` + `result` (4.2.12, 4.4.5) into RunStrip's `stop` shape.
 */
export function mapServerStop(stop, result = null) {
  if (!stop || typeof stop !== 'object') return null;
  let actor = null;
  let actorName = null;
  let reason = null;

  if (stop.by === 'user') {
    if (stop.you) {
      actor = 'you';
    } else {
      actor = 'user';
      actorName = stop.name || 'another user';
    }
  } else if (stop.by === 'agent') {
    actor = 'agent';
    actorName = stop.name || null;
  } else if (stop.reason === 'approval_timeout') {
    actor = 'no_answer';
  } else if (stop.by === 'limit') {
    actor = 'limit';
    if (stop.reason === 'run_time_limit') {
      reason = runLimitReason(stop.detail);
    } else if (stop.reason === 'safety_limit') {
      reason = SAFETY_LIMIT_REASONS[stop.detail] || 'by a safety limit';
    } else {
      reason = 'by a limit';
    }
  } else if (stop.reason === 'declined') {
    actor = 'declined';
  } else if (stop.reason === 'expired' || stop.reason === 'no_answer') {
    actor = 'no_answer';
  }

  let results = stop.results || null;
  if (results === 'none') results = 'nothing_stored';

  const keptCount =
    results === 'kept' && result && typeof result.count === 'number'
      ? result.count
      : undefined;

  return {
    actor,
    actorName,
    reason,
    detail: stop.detail || null,
    results,
    keptCount,
  };
}

/**
 * Format a finished server or client job's cancelled line for ActivityDrawer (4.2.12, 4.4.6).
 */
export function formatActivityCancelledLine(job) {
  const stop = job?.stop;
  const dur = job?.durationMs ? formatDuration(job.durationMs) : null;
  const afterDur = dur && dur !== '-' ? ` after ${dur}` : '';

  if (stop?.actor === 'declined') {
    return 'You declined \u00b7 Nothing ran';
  }
  if (stop?.actor === 'no_answer') {
    return 'No answer in 10 minutes \u00b7 Nothing ran';
  }

  let who = 'Cancelled';
  if (stop?.actor === 'you') {
    who = `Cancelled by you${afterDur}`;
  } else if (stop?.actor === 'agent') {
    who = `Cancelled by AI agent${afterDur}`;
  } else if (stop?.actor === 'user' && stop?.actorName) {
    who = `Cancelled by ${stop.actorName}${afterDur}`;
  } else if (stop?.actor === 'limit' && stop?.reason) {
    who = `Cancelled ${stop.reason}`;
  } else if (afterDur) {
    who = `Cancelled${afterDur}`;
  }

  let survived = '';
  if (stop?.results === 'nothing_stored') {
    survived = 'Nothing was stored';
  } else if (stop?.results === 'discarded') {
    survived = 'Results from this run were discarded';
  } else if (typeof stop?.keptCount === 'number' && job?.resultNoun) {
    survived = `${countOf(stop.keptCount, job.resultNoun)} kept`;
  } else if (job?.resultSummary && stop?.results !== 'discarded') {
    survived = `${job.resultSummary} kept`;
  } else if (stop?.results === 'kept') {
    survived = 'Results found so far are kept';
  }

  return survived ? `${who} \u00b7 ${survived}` : who;
}

/**
 * Convert one server item from GET /api/activity (4.4.5) into an ActivityJob.
 */
export function mapServerActivityItem(
  item,
  { serverOffsetMs = 0, sectionLabelFor = defaultSectionLabelFor } = {}
) {
  if (!item) return null;
  const toolKey = resolveToolKeyForActivityItem(item);
  const kind = item.kind === 'auto_scan' ? 'auto_scan' : 'tool';
  const sectionKey = item.section || null;
  const sectionId =
    sectionKey && sectionKey.includes('/')
      ? sectionKey.split('/').slice(1).join('/')
      : sectionKey;
  const sectionHash = sectionKey ? `#/${sectionKey}` : null;
  const sectionLabel = sectionKey ? sectionLabelFor(sectionKey) : null;

  const rawStartedAt = parseServerTime(item.started_at);
  const rawFinishedAt = parseServerTime(item.finished_at);
  // Adjust server timestamps into client clock space so (Date.now() - startedAt) equals server elapsed
  const startedAt = rawStartedAt !== null ? rawStartedAt + serverOffsetMs : null;
  const finishedAt = rawFinishedAt !== null ? rawFinishedAt + serverOffsetMs : null;
  const durationMs =
    rawStartedAt !== null && rawFinishedAt !== null && rawFinishedAt >= rawStartedAt
      ? rawFinishedAt - rawStartedAt
      : null;

  const prog = item.progress || null;
  const progress =
    prog && typeof prog.done === 'number'
      ? {
          done: prog.done,
          total: typeof prog.total === 'number' ? prog.total : null,
          noun: prog.unit || null,
        }
      : null;

  let progressLabel = prog?.label || null;
  if (!progressLabel && prog && typeof prog.done === 'number' && !prog.total) {
    progressLabel = `${formatCount(prog.done)} found so far`;
  }
  if (item.waiting_for === 'your_input') progressLabel = 'Needs your input';

  const resultCount = typeof item.result?.count === 'number' ? item.result.count : null;
  // The server's nouns are plural: "1 subdomain", "2 subdomains".
  const resultNoun = item.result?.noun ? nounFor(resultCount, item.result.noun) : null;
  const resultSummary =
    resultCount !== null && resultNoun
      ? `${formatCount(resultCount)} ${resultNoun}`
      : null;

  const label = item.label || TOOL_NAMES[toolKey]?.name || toolKey || item.kind;
  const displayTitle = TOOL_NAMES[toolKey]
    ? jobLabel(toolKey, sectionKey, sectionLabelFor)
    : label;

  const stop = mapServerStop(item.stop, item.result);
  const status = item.state || 'running';

  return {
    id: item.key || `${item.kind}:${item.run_id}`,
    kind,
    serverKind: item.kind,
    jobKey: toolKey,
    runId: item.run_id ? String(item.run_id) : null,
    label,
    displayTitle,
    scopeTargetId: item.scope_target?.id || null,
    scopeTargetLabel: item.scope_target?.name || null,
    scopeTargetType: item.scope_target?.type || null,
    sectionKey,
    sectionHash,
    sectionId,
    sectionLabel,
    status,
    isLive: isLiveStatus(status),
    startedAt,
    finishedAt,
    durationMs,
    progress,
    progressLabel,
    currentItem: prog?.item || null,
    resultCount,
    resultNoun,
    resultSummary,
    error: item.error || null,
    unrecognizedStatus: item.unrecognized_status || null,
    partialReason: status === 'partial' ? item.error || null : null,
    stop,
    startedBy: item.started_by || null,
    canCancel: Boolean(item.cancel?.allowed),
    cancelUrl: item.cancel?.url || null,
    cancelMethod: item.cancel?.method || 'POST',
    cancelStops: item.cancel?.stops || 'now',
    cancelResults: item.cancel?.results || 'kept',
    confirmCancel: kind === 'auto_scan' || Boolean(item.parent),
    parent: item.parent || null,
    stale: Boolean(item.stale),
    waitingFor: item.waiting_for || null,
    batchId: null,
    source: 'server',
    rawScan: {
      toolKey,
      status,
      isLive: isLiveStatus(status),
      startedAt,
      finishedAt,
      durationMs,
      runId: item.run_id ? String(item.run_id) : null,
      progress,
      phase: progressLabel,
      resultNoun,
      partOfAutoScan: Boolean(item.parent),
    },
  };
}

/**
 * Merge active-target client jobs (client-wins) with server GET /api/activity items (1.14.8, 4.4.6).
 */
export function mergeActivityJobs({
  clientRunning = [],
  clientRecent = [],
  serverItems = [],
  activeTargetId = null,
}) {
  const serverLive = [];
  const serverFinished = [];
  for (const item of serverItems) {
    if (!item) continue;
    // Approval queue items are Phase 7; ignore defensively if ever sent
    if (item.waitingFor === 'your_ok') continue;
    if (item.isLive) serverLive.push(item);
    else serverFinished.push(item);
  }

  // Enrich active-target client running jobs with server startedBy / stop metadata when matched
  const matchedServerLiveIds = new Set();
  const mergedRunning = clientRunning.map((cJob) => {
    const match = serverLive.find((sJob) => {
      if (cJob.scopeTargetId && sJob.scopeTargetId && cJob.scopeTargetId !== sJob.scopeTargetId) {
        return false;
      }
      if (cJob.rawScan?.runId && sJob.runId && cJob.rawScan.runId === sJob.runId) {
        return true;
      }
      return Boolean(
        activeTargetId &&
          sJob.scopeTargetId === activeTargetId &&
          cJob.jobKey === sJob.jobKey
      );
    });
    if (!match) return cJob;
    matchedServerLiveIds.add(match.id);
    return {
      ...cJob,
      startedBy: cJob.startedBy || match.startedBy || null,
      stop: cJob.stop || match.stop || null,
      cancelUrl: cJob.cancelUrl || match.cancelUrl || null,
      cancelStops: match.cancelStops || cJob.cancelStops,
      cancelResults: match.cancelResults || cJob.cancelResults,
    };
  });

  // Append unmatched server live items (other targets, MCP/other-tab active-target runs, global server items)
  for (const sJob of serverLive) {
    if (!matchedServerLiveIds.has(sJob.id)) {
      mergedRunning.push(sJob);
    }
  }

  // Merge finished lists (client recent wins on matching runId + jobKey, enriched with server stop/startedBy)
  const matchedServerFinIds = new Set();
  const mergedRecent = clientRecent.map((cJob) => {
    const match = serverFinished.find(
      (sJob) =>
        (cJob.rawScan?.runId && sJob.runId && cJob.rawScan.runId === sJob.runId && cJob.jobKey === sJob.jobKey) ||
        (cJob.id === sJob.id)
    );
    if (!match) return cJob;
    matchedServerFinIds.add(match.id);
    return {
      ...cJob,
      stop: cJob.stop || match.stop || null,
      startedBy: cJob.startedBy || match.startedBy || null,
      resultSummary: cJob.resultSummary || match.resultSummary || null,
    };
  });

  for (const sJob of serverFinished) {
    if (!matchedServerFinIds.has(sJob.id)) {
      mergedRecent.push(sJob);
    }
  }

  mergedRecent.sort((a, b) => (b.finishedAt || 0) - (a.finishedAt || 0));

  return {
    running: mergedRunning,
    recent: mergedRecent,
  };
}
