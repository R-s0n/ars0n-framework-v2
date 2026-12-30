import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Button,
  Callout,
  EmptyState,
  InlineConfirm,
  StatusPill,
  TimeAgo,
  showToast,
} from '../components/ui';
import { useActivity } from './ActivityProvider';
import { useElapsed, useScanActions } from '../scan/useScanState';
import { buildCancelConfirm, shouldConfirmCancel } from '../scan/cancelRoutes';
import { formatActivityCancelledLine } from '../scan/activityMapper';
import { cancelDiscards } from '../data/toolNames';
import { formatFreshStepBadge } from '../utils/freshDates';
import {
  countOf,
  formatCount,
  formatDuration,
  formatElapsedClock,
  formatPercent,
  formatProgress,
} from '../utils/formatters';

const GROUP_PAGE_SIZE = 5;

const OUTCOME_PRIORITY = {
  failed: 5,
  interrupted: 4,
  partial: 3,
  cancelled: 2,
  completed: 1,
};

/**
 * Convert a ScanState (or recent finish record) into an ActivityJob view (BUILD-SPEC 1.14.1).
 */
export function toActivityJob(scan) {
  if (!scan) return null;
  if (scan.source === 'server' || scan.source === 'client') return scan;

  const toolKey = scan.toolKey || '';
  const kind = toolKey === 'auto-scan'
    ? 'auto_scan'
    : toolKey === 'wildfire'
      ? 'wildfire'
      : toolKey === 'slowburn'
        ? 'slowburn'
        : 'tool';

  const sectionKey = scan.sectionKey || null;
  const sectionId = sectionKey && sectionKey.includes('/')
    ? sectionKey.split('/').slice(1).join('/')
    : sectionKey;
  const sectionHash = sectionKey ? `#/${sectionKey}` : null;

  let progressLabel = scan.phase || null;
  if (!progressLabel && scan.progress) {
    progressLabel = formatProgress(scan.progress);
  }
  if (!progressLabel && kind === 'tool' && scan.status === 'running') {
    progressLabel = cancelDiscards(toolKey) ? 'Results appear when it finishes' : 'Running';
  }

  const resultSummary = scan.resultSummary || (
    typeof scan.resultCount === 'number' && scan.resultNoun
      ? countOf(scan.resultCount, scan.resultNoun)
      : null
  );

  return {
    id: scan.id || `${toolKey}:${scan.targetId || 'global'}:${scan.runId || 'current'}`,
    kind,
    jobKey: toolKey,
    runId: scan.runId || null,
    label: scan.name || toolKey,
    displayTitle: scan.jobLabel || scan.name || toolKey,
    scopeTargetId: scan.targetId === '*' ? null : (scan.targetId || null),
    scopeTargetLabel: scan.targetLabel || null,
    scopeTargetType: scan.targetType || null,
    sectionHash,
    sectionId,
    sectionLabel: scan.sectionLabel || null,
    status: scan.status,
    startedAt: scan.startedAt ?? null,
    finishedAt: scan.finishedAt ?? null,
    durationMs: scan.durationMs ?? null,
    progress: scan.progress ? { done: scan.progress.done, total: scan.progress.total } : null,
    progressLabel,
    currentItem: scan.currentItem || null,
    resultNoun: scan.resultNoun || null,
    resultSummary,
    error: typeof scan.error === 'string' ? scan.error : (scan.error?.summary || null),
    partialReason: scan.partialReason || null,
    stop: scan.stop || null,
    canCancel: Boolean(scan.canCancel),
    confirmCancel: kind === 'auto_scan' || kind === 'wildfire' || kind === 'slowburn' || Boolean(scan.partOfAutoScan),
    startedBy: scan.startedBy || null,
    needsOk: null,
    batchId: scan.batchId || null,
    source: 'client',
    rawScan: scan,
  };
}

function isAgentStarted(startedBy) {
  if (!startedBy) return false;
  if (startedBy === 'agent') return true;
  return startedBy?.via === 'mcp';
}

export function RunningJobRow({
  job,
  autoScan,
  activeTargetId,
  hasSectionRoutes,
  onNavigateHash,
  onSelectTarget,
  onCloseDrawer,
  onRefreshActivity,
}) {
  const isServerOnly = job.source === 'server';
  const clientActions = useScanActions(isServerOnly ? null : job.jobKey);
  const [serverConfirmOpen, setServerConfirmOpen] = useState(false);
  const [serverConfirmConfig, setServerConfirmConfig] = useState(null);
  const [serverCancelling, setServerCancelling] = useState(false);
  const [serverCancelError, setServerCancelError] = useState(null);

  const elapsedMs = useElapsed(job.rawScan);

  const isGlobal = job.kind === 'wildfire' || job.kind === 'slowburn' || !job.scopeTargetId;
  const isOtherTarget = Boolean(job.scopeTargetId && activeTargetId && job.scopeTargetId !== activeTargetId);
  const isPaused = job.status === 'paused';
  const isCancelling = job.status === 'cancelling' || (isServerOnly ? serverCancelling : clientActions.cancelling);
  const pillSuffix = job.status === 'running' && elapsedMs !== null
    ? formatElapsedClock(elapsedMs)
    : null;

  let linkText = job.sectionLabel || '';
  let linkHref = null;
  if (job.kind === 'wildfire') {
    const total = job.progress?.total || 0;
    linkText = total > 0 ? countOf(total, 'targets') : 'Global scans';
    linkHref = '#/global-scans';
  } else if (job.kind === 'slowburn') {
    linkText = 'HackerOne programs';
    linkHref = '#/global-scans';
  } else if (job.kind === 'auto_scan') {
    linkText = 'Overview';
    linkHref = hasSectionRoutes ? '#/wildcard/overview' : null;
  } else if (hasSectionRoutes && job.sectionHash) {
    linkHref = job.sectionHash;
  }

  const pct = job.progress && job.progress.total
    ? formatPercent(job.progress.done, job.progress.total)
    : null;
  const barMuted = isPaused || isCancelling;

  const handleLinkClick = (e) => {
    if (!linkHref) return;
    e.preventDefault();
    if (isOtherTarget && job.scopeTargetId) {
      onSelectTarget?.(job.scopeTargetId, linkHref);
    } else {
      onNavigateHash?.(linkHref);
    }
    onCloseDrawer?.(false);
  };

  const performServerCancel = async () => {
    if (!job.cancelUrl) return;
    setServerCancelError(null);
    setServerCancelling(true);
    setServerConfirmOpen(false);
    try {
      const res = await fetch(job.cancelUrl, { method: job.cancelMethod || 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || data.kill_error) {
        setServerCancelError(data.kill_error || data.message || data.error || `HTTP ${res.status}`);
        return;
      }
      if (data.cancelled === false) {
        showToast({
          variant: 'info',
          title: `${job.label} already finished`,
          message: data.message || 'This scan already finished.',
        });
      }
      onRefreshActivity?.();
    } catch (err) {
      setServerCancelError(err?.message || 'Could not reach the server.');
    } finally {
      setServerCancelling(false);
    }
  };

  const handleCancelClick = () => {
    if (!isServerOnly) {
      clientActions.cancel({
        stepLabel: autoScan?.progress?.label || job.progressLabel,
        currentTarget: job.currentItem,
        scopeTargetLabel: job.scopeTargetLabel,
        outsideTargetView: isOtherTarget,
      });
      return;
    }

    const needConfirm = shouldConfirmCancel(job.rawScan, Date.now()) || job.confirmCancel;
    if (needConfirm) {
      const cfg = buildCancelConfirm(job.rawScan, {
        stepLabel: job.progressLabel,
        currentTarget: job.currentItem,
        scopeTargetLabel: job.scopeTargetLabel,
        outsideTargetView: isOtherTarget,
      });
      setServerConfirmConfig(cfg);
      setServerConfirmOpen(true);
    } else {
      performServerCancel();
    }
  };

  const confirmOpen = isServerOnly ? serverConfirmOpen : clientActions.confirmCancelOpen;
  const confirmConfig = isServerOnly ? serverConfirmConfig : clientActions.confirmConfig;
  const cancelError = isServerOnly ? serverCancelError : clientActions.cancelError;

  return (
    <div className="af-activity-job" data-job-key={job.jobKey} data-job-source={job.source}>
      <div className="af-activity-row-head">
        <span className="af-activity-job-title">{job.displayTitle}</span>
        <StatusPill status={isCancelling ? 'cancelling' : job.status} suffix={pillSuffix} />
      </div>

      {linkText && (
        linkHref ? (
          <a
            href={linkHref}
            className="af-activity-sec-link"
            onClick={handleLinkClick}
          >
            {linkText}
          </a>
        ) : (
          <span className="af-activity-sec-text">{linkText}</span>
        )
      )}

      {isAgentStarted(job.startedBy) && (
        <span className="af-activity-hint">Started by AI agent</span>
      )}

      {(job.kind === 'wildfire' || job.kind === 'slowburn') && (
        <span className="af-activity-hint">
          Runs in this browser tab. Closing or refreshing the tab stops it.
        </span>
      )}

      <div className="af-activity-run">
        <div className="af-activity-run-line">
          <span className="af-activity-run-text">
            {isCancelling ? 'Stopping the scan.' : (job.progressLabel || 'Running')}
            {job.currentItem && (
              <>
                <span className="af-activity-sep" aria-hidden="true">{'\u00b7'}</span>
                <span className="af-mono">{job.currentItem}</span>
              </>
            )}
          </span>

          <span className="af-activity-run-actions">
            {isPaused && job.kind === 'auto_scan' && !isOtherTarget && autoScan?.actions?.resume && (
              <Button
                tier="link"
                size="sm"
                onClick={() => autoScan.actions.resume()}
              >
                Resume
              </Button>
            )}
            {job.canCancel && (
              <Button
                tier="link"
                size="sm"
                disabled={isCancelling}
                onClick={handleCancelClick}
              >
                {isCancelling ? 'Cancelling\u2026' : 'Cancel'}
              </Button>
            )}
          </span>
        </div>

        <div
          className={`af-activity-bar${barMuted ? ' is-still' : ''}${pct === null ? ' is-indeterminate' : ''}`}
          role="progressbar"
          aria-valuenow={pct !== null ? pct : undefined}
          aria-valuemin={pct !== null ? 0 : undefined}
          aria-valuemax={pct !== null ? 100 : undefined}
          aria-valuetext={pct === null ? (job.progressLabel || 'Running') : undefined}
          aria-label={`${job.displayTitle} progress`}
        >
          <span style={{ width: `${pct !== null ? pct : 30}%` }} />
        </div>
      </div>

      {confirmOpen && confirmConfig && (
        <InlineConfirm
          open={confirmOpen}
          title={confirmConfig.title}
          body={confirmConfig.body}
          confirmLabel={confirmConfig.confirmLabel}
          cancelLabel={confirmConfig.cancelLabel}
          tone={confirmConfig.tone}
          onConfirm={isServerOnly ? performServerCancel : clientActions.confirmCancel}
          onCancel={isServerOnly ? () => setServerConfirmOpen(false) : clientActions.dismissConfirm}
        />
      )}

      {cancelError && (
        <Callout tone="danger" compact>
          Couldn&apos;t cancel {job.label}: {cancelError}
        </Callout>
      )}
    </div>
  );
}

function FinishedJobRow({
  job,
  activeTargetId,
  hasSectionRoutes,
  onNavigateHash,
  onSelectTarget,
  onCloseDrawer,
  freshCounts = null,
}) {
  const metaParts = [];
  // The reason of a failure can take several lines, so it gets its own line above the time.
  const failure = job.status === 'failed' ? job.error : '';
  if (job.status === 'completed') {
    if (job.resultSummary) metaParts.push(job.resultSummary);
    if (job.durationMs) metaParts.push(formatDuration(job.durationMs));
  } else if (job.status === 'partial') {
    if (job.partialReason) metaParts.push(job.partialReason);
  } else if (job.status === 'cancelled') {
    if (job.stop) {
      metaParts.push(formatActivityCancelledLine(job));
    } else if (cancelDiscards(job.jobKey)) {
      metaParts.push('Cancelled \u00b7 results discarded');
    } else if (job.resultSummary) {
      metaParts.push(`Cancelled \u00b7 ${job.resultSummary} kept`);
    } else {
      metaParts.push('Cancelled');
    }
  } else if (job.status === 'interrupted') {
    metaParts.push('Interrupted');
  }

  const locationText = [job.scopeTargetLabel, job.sectionLabel].filter(Boolean).join(' \u00b7 ');
  const linkHref = hasSectionRoutes && job.sectionHash ? job.sectionHash : null;
  const isOtherTarget = Boolean(job.scopeTargetId && activeTargetId && job.scopeTargetId !== activeTargetId);
  const freshLabel = freshCounts ? formatFreshStepBadge(freshCounts.new || 0, freshCounts.back || 0) : '';

  return (
    <div className="af-activity-fin" data-finished-key={job.jobKey}>
      <div className="af-activity-row-head">
        <span className="af-activity-job-title">{job.displayTitle}</span>
        <span className="d-inline-flex align-items-center gap-2">
          {freshLabel && <span className="af-fresh-pill">{freshLabel}</span>}
          <StatusPill status={job.status} label={job.rawScan?.statusLabel} />
        </span>
      </div>
      {locationText && (
        linkHref ? (
          <a
            href={linkHref}
            className="af-activity-sec-link"
            onClick={(e) => {
              e.preventDefault();
              if (isOtherTarget && job.scopeTargetId) {
                onSelectTarget?.(job.scopeTargetId, linkHref);
              } else {
                onNavigateHash?.(linkHref);
              }
              onCloseDrawer?.(false);
            }}
          >
            {locationText}
          </a>
        ) : (
          <span className="af-activity-sec-text">{locationText}</span>
        )
      )}
      {isAgentStarted(job.startedBy) && (
        <span className="af-activity-hint">Started by AI agent</span>
      )}
      {failure && <div className="af-activity-hint">{failure}</div>}
      <div className="af-activity-hint">
        {metaParts.length > 0 && (
          <>
            <span>{metaParts.join(' \u00b7 ')}</span>
            <span className="af-activity-sep" aria-hidden="true">{'\u00b7'}</span>
          </>
        )}
        <TimeAgo value={job.finishedAt} />
      </div>
    </div>
  );
}

function CoalescedBatchRow({
  batch,
  activeTargetId,
  hasSectionRoutes,
  onNavigateHash,
  onSelectTarget,
  onCloseDrawer,
}) {
  const [expanded, setExpanded] = useState(false);
  const { jobs, batchId } = batch;

  const worstStatus = jobs.reduce((worst, job) => {
    const curRank = OUTCOME_PRIORITY[job.status] || 0;
    const worstRank = OUTCOME_PRIORITY[worst] || 0;
    return curRank > worstRank ? job.status : worst;
  }, 'completed');

  const completedCount = jobs.filter((j) => j.status === 'completed').length;
  const partialCount = jobs.filter((j) => j.status === 'partial').length;
  const failedCount = jobs.filter((j) => j.status === 'failed').length;
  const allCompleted = completedCount === jobs.length;

  const targets = new Set(jobs.map((j) => j.scopeTargetLabel).filter(Boolean));
  const sections = new Set(jobs.map((j) => j.sectionLabel).filter(Boolean));
  let where = '';
  if (targets.size <= 1 && sections.size === 1) {
    where = [...sections][0];
  } else if (targets.size === 1) {
    where = [...targets][0];
  } else {
    where = `${Math.max(1, targets.size)} targets`;
  }

  let summaryLine = '';
  if (allCompleted) {
    const names = jobs.map((j) => j.displayTitle);
    const list = names.length <= 3
      ? names.join(', ')
      : `${names.slice(0, 3).join(', ')} and ${names.length - 3} more`;
    summaryLine = `${where} \u00b7 ${list}`;
  } else {
    const parts = [];
    if (completedCount > 0) parts.push(`${completedCount} completed`);
    if (partialCount > 0) parts.push(`${partialCount} partial`);
    if (failedCount > 0) parts.push(`${failedCount} failed`);
    summaryLine = `${where} \u00b7 ${parts.join(' \u00b7 ')}`;
  }

  const latestAt = jobs.reduce((max, j) => Math.max(max, j.finishedAt || 0), 0);

  return (
    <div className="af-activity-fin" data-batch-id={batchId}>
      <div className="af-activity-row-head">
        <span className="af-activity-job-title">{jobs.length} scans finished</span>
        <StatusPill status={worstStatus} />
      </div>
      <span className="af-activity-sec-text">{summaryLine}</span>
      <div className="af-activity-hint">
        <TimeAgo value={latestAt} />
        <span className="af-activity-sep" aria-hidden="true">{'\u00b7'}</span>
        <Button
          tier="link"
          size="sm"
          onClick={() => setExpanded((prev) => !prev)}
        >
          {expanded ? 'Hide details' : `Show all ${jobs.length}`}
        </Button>
      </div>
      {expanded && (
        <div className="af-activity-batch-items">
          {jobs.map((j) => (
            <FinishedJobRow
              key={j.id}
              job={j}
              activeTargetId={activeTargetId}
              hasSectionRoutes={hasSectionRoutes}
              onNavigateHash={onNavigateHash}
              onSelectTarget={onSelectTarget}
              onCloseDrawer={onCloseDrawer}
            />
          ))}
        </div>
      )}
    </div>
  );
}

function JobGroup({
  caption,
  typeTag = null,
  jobs,
  collapsible = false,
  defaultCollapsed = false,
  onSwitchTarget = null,
  renderRow,
}) {
  const [collapsed, setCollapsed] = useState(defaultCollapsed);
  const [expanded, setExpanded] = useState(false);
  if (!jobs || jobs.length === 0) return null;
  const visibleJobs = expanded ? jobs : jobs.slice(0, GROUP_PAGE_SIZE);
  const hiddenCount = jobs.length - visibleJobs.length;

  return (
    <section className="af-activity-group">
      <div className="af-activity-grp-cap" style={{ justifyContent: 'space-between' }}>
        <span className="af-a5-inline">
          {collapsible && (
            <Button
              tier="ghost"
              size="sm"
              icon={collapsed ? 'bi-chevron-right' : 'bi-chevron-down'}
              aria-expanded={!collapsed}
              aria-label={collapsed ? `Expand ${caption}` : `Collapse ${caption}`}
              onClick={() => setCollapsed((prev) => !prev)}
            />
          )}
          {typeTag && <span className="af-type-tag">{typeTag}</span>}
          <span className={typeTag ? 'af-mono' : undefined}>{caption}</span>
          {collapsible && (
            <span className="af-a5-hint af-tabular">({formatCount(jobs.length)})</span>
          )}
        </span>
        {onSwitchTarget && (
          <Button tier="link" size="sm" onClick={onSwitchTarget}>
            Switch to target
          </Button>
        )}
      </div>
      {!collapsed && (
        <>
          {visibleJobs.map(renderRow)}
          {jobs.length > GROUP_PAGE_SIZE && (
            <div className="af-activity-more">
              <Button
                tier="link"
                size="sm"
                onClick={() => setExpanded((prev) => !prev)}
              >
                {expanded ? 'Show fewer' : `Show ${hiddenCount} more`}
              </Button>
            </div>
          )}
        </>
      )}
    </section>
  );
}

/**
 * Toolbar Activity button (BUILD-SPEC 1.6.1, 1.14.4).
 */
export function ActivityButton() {
  const activity = useActivity();
  if (!activity) return null;

  const {
    isOpen,
    toggleDrawer,
    activityButtonRef,
    liveCount,
    activeRunningCount,
    pausedCount,
    anyRunning,
    unreadNewCount = 0,
  } = activity;

  let ariaLabel = 'Activity, nothing running';
  if (liveCount > 0 || unreadNewCount > 0) {
    const parts = [];
    if (activeRunningCount > 0) parts.push(`${activeRunningCount} running`);
    if (pausedCount > 0) parts.push(`${pausedCount} paused`);
    if (unreadNewCount > 0) parts.push(`${unreadNewCount} new`);
    ariaLabel = `Activity, ${parts.join(', ')}`;
  }

  return (
    <button
      ref={activityButtonRef}
      type="button"
      className="af-tb-btn af-tb-activity-btn"
      aria-label={ariaLabel}
      aria-expanded={isOpen}
      aria-controls="af-activity-drawer"
      onClick={toggleDrawer}
    >
      {anyRunning && <span className="af-tb-spin" aria-hidden="true" />}
      {!anyRunning && <i className="bi bi-activity af-tb-phone-ico" aria-hidden="true" />}
      <span className="af-tb-label">Activity</span>
      {unreadNewCount > 0 && (
        <span className="af-fresh-pill">{`${formatCount(unreadNewCount)} new`}</span>
      )}
      {liveCount > 0 && (
        <span className="af-badge af-tb-activity-count">{formatCount(liveCount)}</span>
      )}
    </button>
  );
}

/**
 * Non-modal right-edge Activity drawer (BUILD-SPEC 1.14.3, 4.4.6, Activity board).
 */
export default function ActivityDrawer() {
  const activity = useActivity();
  const titleRef = useRef(null);
  const finishedRef = useRef(null);
  const [showAllFinished, setShowAllFinished] = useState(false);

  const isOpen = Boolean(activity?.isOpen);
  const scrollToFinishedToken = activity?.scrollToFinishedToken || 0;
  const activeTargetId = activity?.activeTarget?.id || null;

  useEffect(() => {
    if (isOpen) {
      titleRef.current?.focus();
    }
  }, [isOpen]);

  useEffect(() => {
    if (isOpen && scrollToFinishedToken > 0 && finishedRef.current?.scrollIntoView) {
      finishedRef.current.scrollIntoView({ block: 'start' });
    }
  }, [isOpen, scrollToFinishedToken]);

  const runningJobs = useMemo(
    () => (activity?.running || []).map(toActivityJob).filter(Boolean),
    [activity?.running]
  );

  const globalJobs = useMemo(() => {
    const order = { wildfire: 0, slowburn: 1 };
    return runningJobs
      .filter((j) => j.kind === 'wildfire' || j.kind === 'slowburn' || !j.scopeTargetId)
      .sort((a, b) => (order[a.kind] ?? 9) - (order[b.kind] ?? 9));
  }, [runningJobs]);

  const activeTargetJobs = useMemo(() => {
    return runningJobs
      .filter((j) => {
        if (j.kind === 'wildfire' || j.kind === 'slowburn' || !j.scopeTargetId) return false;
        if (!activeTargetId) return true;
        return j.scopeTargetId === activeTargetId;
      })
      .sort((a, b) => {
        if (a.kind === 'auto_scan' && b.kind !== 'auto_scan') return -1;
        if (b.kind === 'auto_scan' && a.kind !== 'auto_scan') return 1;
        return 0;
      });
  }, [runningJobs, activeTargetId]);

  const otherTargetGroups = useMemo(() => {
    if (!activeTargetId) return [];
    const byTarget = new Map();
    for (const job of runningJobs) {
      if (job.kind === 'wildfire' || job.kind === 'slowburn' || !job.scopeTargetId) continue;
      if (job.scopeTargetId === activeTargetId) continue;
      if (!byTarget.has(job.scopeTargetId)) {
        byTarget.set(job.scopeTargetId, {
          targetId: job.scopeTargetId,
          label: job.scopeTargetLabel || job.scopeTargetId,
          type: job.scopeTargetType || null,
          jobs: [],
        });
      }
      byTarget.get(job.scopeTargetId).jobs.push(job);
    }
    return [...byTarget.values()];
  }, [runningJobs, activeTargetId]);

  const finishedEntries = useMemo(() => {
    const jobs = (activity?.recent || []).map(toActivityJob).filter(Boolean);
    const batchCounts = new Map();
    for (const job of jobs) {
      if (job.batchId && (job.status === 'completed' || job.status === 'partial')) {
        batchCounts.set(job.batchId, (batchCounts.get(job.batchId) || 0) + 1);
      }
    }

    const entries = [];
    const emittedBatches = new Set();
    for (const job of jobs) {
      const canCoalesce = job.batchId && (job.status === 'completed' || job.status === 'partial');
      if (canCoalesce && (batchCounts.get(job.batchId) || 0) >= 3) {
        if (emittedBatches.has(job.batchId)) continue;
        emittedBatches.add(job.batchId);
        const batchJobs = jobs.filter(
          (j) => j.batchId === job.batchId && (j.status === 'completed' || j.status === 'partial')
        );
        entries.push({ type: 'batch', batchId: job.batchId, jobs: batchJobs });
      } else {
        entries.push({ type: 'single', job });
      }
    }
    return entries;
  }, [activity?.recent]);

  if (!activity || !isOpen) return null;

  const {
    closeDrawer,
    refreshActivity,
    activeRunningCount,
    pausedCount,
    freshByRun = {},
    activeTarget,
    autoScan,
    onNavigateHash,
    onSelectTarget,
    hasSectionRoutes,
  } = activity;

  const freshCountsForJob = (job) => {
    if (!job) return null;
    if (job.runId && freshByRun[`${job.jobKey}:${job.runId}`]) {
      return freshByRun[`${job.jobKey}:${job.runId}`];
    }
    if (job.jobKey && freshByRun[`${job.jobKey}:latest`]) {
      return freshByRun[`${job.jobKey}:latest`];
    }
    return null;
  };

  const headParts = [`${activeRunningCount} running`];
  if (pausedCount > 0) headParts.push(`${pausedCount} paused`);
  if (otherTargetGroups.length > 0) {
    headParts.push('across targets');
  } else if (activeTarget?.scope_target) {
    headParts.push(`${activeTarget.scope_target} and global runs`);
  } else {
    headParts.push('global runs');
  }

  const handleKeyDown = (e) => {
    if (e.key === 'Escape') {
      e.stopPropagation();
      closeDrawer(true);
    }
  };

  const visibleFinished = showAllFinished
    ? finishedEntries
    : finishedEntries.slice(0, GROUP_PAGE_SIZE);
  const hiddenFinishedCount = finishedEntries.length - visibleFinished.length;
  const isEmpty = runningJobs.length === 0 && finishedEntries.length === 0;

  return (
    <aside
      id="af-activity-drawer"
      className="af-activity-drawer"
      aria-labelledby="af-activity-title"
      onKeyDown={handleKeyDown}
    >
      <div className="af-activity-head">
        <div className="af-activity-head-copy">
          <h2 id="af-activity-title" ref={titleRef} tabIndex={-1}>
            Activity
          </h2>
          <p className="af-activity-head-hint">{headParts.join(' \u00b7 ')}</p>
          <p className="af-activity-head-links">
            <a href="#/activity" onClick={() => closeDrawer(false)}>History</a>
            <a href="#/ai" onClick={() => closeDrawer(false)}>AI mode</a>
          </p>
        </div>
        <button
          type="button"
          className="af-activity-close"
          aria-label="Close activity"
          onClick={() => closeDrawer(true)}
        >
          <i className="bi bi-x-lg" aria-hidden="true" />
        </button>
      </div>

      <div className="af-activity-body">
        {isEmpty ? (
          <EmptyState
            title="Nothing is running"
            description="Scans you start show here with a live clock and a Cancel link."
          />
        ) : (
          <>
            <JobGroup
              caption="Global"
              jobs={globalJobs}
              renderRow={(job) => (
                <RunningJobRow
                  key={job.id}
                  job={job}
                  autoScan={autoScan}
                  activeTargetId={activeTargetId}
                  hasSectionRoutes={hasSectionRoutes}
                  onNavigateHash={onNavigateHash}
                  onSelectTarget={onSelectTarget}
                  onCloseDrawer={closeDrawer}
                  onRefreshActivity={refreshActivity}
                />
              )}
            />

            <JobGroup
              caption={activeTarget?.scope_target || 'Active target'}
              typeTag={activeTarget?.type || null}
              jobs={activeTargetJobs}
              renderRow={(job) => (
                <RunningJobRow
                  key={job.id}
                  job={job}
                  autoScan={autoScan}
                  activeTargetId={activeTargetId}
                  hasSectionRoutes={hasSectionRoutes}
                  onNavigateHash={onNavigateHash}
                  onSelectTarget={onSelectTarget}
                  onCloseDrawer={closeDrawer}
                  onRefreshActivity={refreshActivity}
                />
              )}
            />

            {otherTargetGroups.map((group) => (
              <JobGroup
                key={group.targetId}
                caption={group.label}
                typeTag={group.type}
                jobs={group.jobs}
                collapsible
                defaultCollapsed
                onSwitchTarget={() => {
                  onSelectTarget?.(group.targetId);
                  closeDrawer(false);
                }}
                renderRow={(job) => (
                  <RunningJobRow
                    key={job.id}
                    job={job}
                    autoScan={autoScan}
                    activeTargetId={activeTargetId}
                    hasSectionRoutes={hasSectionRoutes}
                    onNavigateHash={onNavigateHash}
                    onSelectTarget={onSelectTarget}
                    onCloseDrawer={closeDrawer}
                    onRefreshActivity={refreshActivity}
                  />
                )}
              />
            ))}

            {finishedEntries.length > 0 && (
              <section className="af-activity-group" ref={finishedRef}>
                <div className="af-activity-grp-cap">
                  <span>Finished in the last 10 minutes</span>
                </div>
                {visibleFinished.map((entry) =>
                  entry.type === 'batch' ? (
                    <CoalescedBatchRow
                      key={entry.batchId}
                      batch={entry}
                      activeTargetId={activeTargetId}
                      hasSectionRoutes={hasSectionRoutes}
                      onNavigateHash={onNavigateHash}
                      onSelectTarget={onSelectTarget}
                      onCloseDrawer={closeDrawer}
                    />
                  ) : (
                    <FinishedJobRow
                      key={entry.job.id}
                      job={entry.job}
                      activeTargetId={activeTargetId}
                      hasSectionRoutes={hasSectionRoutes}
                      onNavigateHash={onNavigateHash}
                      onSelectTarget={onSelectTarget}
                      onCloseDrawer={closeDrawer}
                      freshCounts={freshCountsForJob(entry.job)}
                    />
                  )
                )}
                {finishedEntries.length > GROUP_PAGE_SIZE && (
                  <div className="af-activity-more">
                    <Button
                      tier="link"
                      size="sm"
                      onClick={() => setShowAllFinished((prev) => !prev)}
                    >
                      {showAllFinished ? 'Show fewer' : `Show ${hiddenFinishedCount} more`}
                    </Button>
                  </div>
                )}
              </section>
            )}
          </>
        )}
      </div>
    </aside>
  );
}
