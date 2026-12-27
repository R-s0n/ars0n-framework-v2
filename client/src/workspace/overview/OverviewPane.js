import React, { useMemo, useState, useSyncExternalStore } from 'react';
import { Button, Callout, DataTable, InlineConfirm, StatusPill } from '../../components/ui';
import CopyText from '../../shell/CopyText';
import Pager from '../../shell/Pager';
import SectionHeader from '../../shell/SectionHeader';
import { useScanStoreContext } from '../../scan/ScanStateProvider';
import { useScanActions, useScanActivity } from '../../scan/useScanState';
import { useNow } from '../../scan/useNow';
import { partialTitle } from '../../scan/unprovenRun';
import { TARGET_TYPES } from '../../data/targetTypes';
import { TOOL_NAMES } from '../../data/toolNames';
import { AUTO_SCAN_STEP_SECTION } from '../../utils/autoScanConstants';
import {
  formatCount,
  formatElapsedClock,
  formatExactTime,
  formatTimestamp,
} from '../../utils/formatters';
import { useWorkspace } from '../WorkspaceContext';
import {
  displayIndex,
  getSection,
  headlineOf,
  isChosen,
  orderSections,
  toolPlacements,
  toolsCellText,
} from '../sections';

const noopSubscribe = () => () => {};

function useStoreVersion(store) {
  return useSyncExternalStore(
    store ? store.subscribe : noopSubscribe,
    () => (store ? store.getVersion() : 0),
    () => 0
  );
}

function buildOverviewLead(workflow, activeTarget, sectionCount) {
  const typeRec = TARGET_TYPES.find((t) => t.id === workflow.type);
  const typeLabel = typeRec ? typeRec.label : workflow.type;
  const targetName = activeTarget?.scope_target || '';
  const base = `${targetName ? `${targetName} \u00b7 ` : ''}${typeLabel} target \u00b7 ${sectionCount} ${sectionCount === 1 ? 'section' : 'sections'}`;
  if (workflow.workflow === 'company') {
    return `${base}. Every number here comes from the section cards; select a row to open its section.`;
  }
  return base;
}

function formatTableTime(tsMs, nowMs) {
  if (!tsMs) return '-';
  return formatTimestamp(tsMs, nowMs, { empty: '-' });
}

function isAutoScanLiveStatus(st) {
  return st === 'running' || st === 'pausing' || st === 'paused' || st === 'resuming' || st === 'cancelling';
}

function evaluateSectionRow(section, workflow, ws, store, { needsSetupTools, isTurnedOff }) {
  const wfKey = workflow.workflow;
  const sectionKey = `${wfKey}/${section.id}`;
  const offCheck = (k) => typeof isTurnedOff === 'function' && Boolean(isTurnedOff(k));

  const routedJobs = [];
  for (const s of workflow.sections || []) {
    for (const job of s.jobs || []) {
      const targetSecId = typeof job.sectionFor === 'function' ? job.sectionFor(ws || {}) : s.id;
      if (targetSecId === section.id) {
        routedJobs.push(job);
      }
    }
  }

  const placements = toolPlacements(section);
  const hasJobs = routedJobs.length > 0 || (wfKey === 'wildcard' && placements.length > 0);
  const activePlacements = placements.filter((p) => !p.tool || !offCheck(p.tool));

  let running = 0;
  let cancelling = 0;
  let paused = 0;
  let failed = 0;
  let partial = 0;
  let completed = 0;
  let earliestLiveStartedAt = null;
  let newestStartedAt = null;
  let needsSetupChosen = 0;

  for (const job of routedJobs) {
    if (offCheck(job.key)) continue;
    if (section.offTools?.has(job.key) && !store?.get(job.key)?.isLive) continue;
    if (typeof job.busy === 'function') {
      if (job.busy(ws || {})) running += 1;
      continue;
    }
    if (!store) continue;
    const snap = store.get(job.key);
    if (!snap) continue;
    if (snap.sectionKey && snap.sectionKey !== sectionKey && job.sectionFor) continue;

    if (snap.startedAt && (!newestStartedAt || snap.startedAt > newestStartedAt)) {
      newestStartedAt = snap.startedAt;
    }

    if (snap.status === 'running') {
      running += 1;
      if (snap.startedAt && (!earliestLiveStartedAt || snap.startedAt < earliestLiveStartedAt)) {
        earliestLiveStartedAt = snap.startedAt;
      }
    } else if (snap.status === 'cancelling') {
      cancelling += 1;
    } else if (snap.status === 'paused') {
      paused += 1;
    } else if (snap.status === 'failed') {
      failed += 1;
    } else if (snap.status === 'partial') {
      partial += 1;
    } else if (snap.status === 'completed' || snap.status === 'cancelled' || snap.status === 'interrupted') {
      completed += 1;
    }
  }

  // Wildcard Auto scan active step lights running; later enabled sections read Queued
  let autoScanQueued = false;
  if (wfKey === 'wildcard' && ws?.autoScan && isAutoScanLiveStatus(ws.autoScan.status)) {
    const activeSec = AUTO_SCAN_STEP_SECTION[ws.autoScan.currentStep];
    if (activeSec === section.id) {
      running += 1;
      if (ws.autoScan.startedAt && (!earliestLiveStartedAt || ws.autoScan.startedAt < earliestLiveStartedAt)) {
        earliestLiveStartedAt = ws.autoScan.startedAt;
      }
    } else if (Array.isArray(ws.autoScan.sections)) {
      const secEntry = ws.autoScan.sections.find((s) => s.sectionId === section.id);
      if (secEntry && secEntry.state === 'next' && secEntry.stepsEnabled > 0) {
        autoScanQueued = true;
      }
    }
  }

  const setupSet = needsSetupTools || ws?.needsSetupTools || null;
  if (setupSet && setupSet.size > 0) {
    for (const p of activePlacements) {
      if (!p.tool || !setupSet.has(p.tool)) continue;
      const snap = store ? store.get(p.tool) : null;
      if (isChosen(p, ws || {}, snap)) {
        needsSetupChosen += 1;
      }
    }
  }

  let stateKey = null;
  if (!hasJobs || (placements.length > 0 && activePlacements.length === 0)) {
    stateKey = null;
  } else if (running > 0) {
    stateKey = 'running';
  } else if (cancelling > 0) {
    stateKey = 'cancelling';
  } else if (paused > 0) {
    stateKey = 'paused';
  } else if (failed > 0) {
    stateKey = 'failed';
  } else if (partial > 0) {
    stateKey = 'partial';
  } else if (autoScanQueued) {
    stateKey = 'queued';
  } else if (completed > 0) {
    stateKey = 'completed';
  } else {
    stateKey = 'not_run';
  }

  return {
    hasJobs,
    stateKey,
    earliestLiveStartedAt,
    newestStartedAt,
    summary: { running, failed, partial, needsSetupChosen },
  };
}

function RunningJobStrip({ job, nowMs }) {
  const {
    cancel,
    cancelling,
    cancelError,
    confirmCancelOpen,
    confirmConfig,
    confirmCancel,
    dismissConfirm,
  } = useScanActions(job.toolKey);
  const elapsed = job.startedAt ? formatElapsedClock(Math.max(0, nowMs - job.startedAt)) : null;
  const pct =
    job.progress && job.progress.total > 0
      ? Math.min(100, Math.round((job.progress.done / job.progress.total) * 100))
      : null;

  return (
    <div className="af-overview-run-strip">
      <div className="af-overview-run-line">
        <span className="af-overview-run-title">{job.jobLabel || job.name}</span>
        {elapsed && (
          <>
            <span className="af-overview-sep" aria-hidden="true">{'\u00b7'}</span>
            <span className="af-mono">{elapsed}</span>
          </>
        )}
        {job.progressLabel && (
          <>
            <span className="af-overview-sep" aria-hidden="true">{'\u00b7'}</span>
            <span>{job.progressLabel}</span>
          </>
        )}
        {job.currentItem && (
          <span className="af-mono af-overview-run-item" title={job.currentItem}>
            {job.currentItem}
          </span>
        )}
        {job.canCancel && job.status !== 'cancelling' && (
          <span className="af-overview-run-cancel">
            <Button
              tier="link"
              size="sm"
              disabled={cancelling}
              onClick={() => cancel()}
            >
              {cancelling ? 'Cancelling…' : 'Cancel'}
            </Button>
          </span>
        )}
      </div>
      <div
        className={`af-activity-bar${pct === null ? ' is-indeterminate' : ''}${job.status === 'cancelling' || job.status === 'paused' ? ' is-still' : ''}`}
        role="progressbar"
        aria-label={`${job.jobLabel || job.name} progress`}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={pct !== null ? pct : undefined}
      >
        <span style={{ width: `${pct !== null ? pct : 30}%` }} />
      </div>
      {job.canCancel && confirmCancelOpen && confirmConfig && (
        <InlineConfirm
          open
          tone="danger"
          title={confirmConfig.title}
          body={confirmConfig.body}
          confirmLabel={`Cancel ${String(confirmConfig.confirmLabel || 'scan').replace(/^Cancel\s+/i, '')}`}
          cancelLabel={confirmConfig.cancelLabel || 'Keep running'}
          pending={cancelling}
          error={cancelError}
          onConfirm={confirmCancel}
          onCancel={dismissConfirm}
        />
      )}
    </div>
  );
}

/**
 * Read-only workflow Overview pane: KPI band, optional AutoScanPanel, Pipeline DataTable,
 * Running now, and Needs attention (BUILD-SPEC 1.11).
 */
export default function OverviewPane({
  workflow,
  ws: wsProp = null,
  overviewExtra = null,
  needsSetupTools = null,
  needsSetupDetails = null,
  isTurnedOff = null,
}) {
  const ctxWs = useWorkspace();
  const ws = wsProp || ctxWs || {};
  const store = useScanStoreContext();
  const storeVersion = useStoreVersion(store);
  const { running: activeRunningList } = useScanActivity();
  const [moreOpen, setMoreOpen] = useState(false);
  const [showAllProblems, setShowAllProblems] = useState(false);

  const orderedSections = useMemo(
    () => (workflow ? orderSections(workflow.sections || []) : []),
    [workflow]
  );

  const wfKey = workflow?.workflow || '';
  const targetId = ws.activeTarget?.id || null;

  const rowStates = useMemo(() => {
    void storeVersion;
    const map = new Map();
    if (!workflow) return map;
    for (const sec of orderedSections) {
      map.set(
        sec.id,
        evaluateSectionRow(sec, workflow, ws, store, { needsSetupTools, isTurnedOff })
      );
    }
    return map;
  }, [workflow, orderedSections, ws, store, storeVersion, needsSetupTools, isTurnedOff]);

  const anyRowRunning = useMemo(() => {
    for (const st of rowStates.values()) {
      if (st.stateKey === 'running') return true;
    }
    return false;
  }, [rowStates]);

  const targetRunningJobs = useMemo(
    () =>
      (activeRunningList || []).filter(
        (j) =>
          j.sectionKey &&
          j.sectionKey.startsWith(`${wfKey}/`) &&
          (!targetId || !j.targetId || j.targetId === targetId)
      ),
    [activeRunningList, wfKey, targetId]
  );

  const nowMs = useNow('second', anyRowRunning || targetRunningJobs.length > 0);

  // Needs attention items: failed -> partial -> chosen needs setup (1.11.3)
  const problems = useMemo(() => {
    void storeVersion;
    if (!workflow) return [];
    const failedItems = [];
    const partialItems = [];
    const setupItems = [];
    const offCheck = (k) => typeof isTurnedOff === 'function' && Boolean(isTurnedOff(k));
    const setupSet = needsSetupTools || ws?.needsSetupTools || null;
    const detailMap = needsSetupDetails || ws?.needsSetupDetails || {};

    for (const sec of orderedSections) {
      const secHref = `#/${wfKey}/${sec.id}`;
      const secKey = `${wfKey}/${sec.id}`;

      for (const job of sec.jobs || []) {
        if (offCheck(job.key) || sec.offTools?.has(job.key) || typeof job.busy === 'function' || !store) continue;
        const snap = store.get(job.key);
        if (!snap) continue;
        if (snap.sectionKey && snap.sectionKey !== secKey && job.sectionFor) continue;
        const label = snap.jobLabel || snap.name || TOOL_NAMES[job.key]?.name || job.key;
        if (snap.status === 'failed') {
          const reason = snap.error?.summary || `${label} stopped with an error.`;
          failedItems.push({
            id: `fail:${sec.id}:${job.key}`,
            tone: 'danger',
            sectionId: sec.id,
            sectionTitle: sec.title,
            sectionHref: secHref,
            text: `${label} failed: ${reason}`,
          });
        } else if (snap.status === 'partial') {
          const reason = snap.partialReason || 'part of the scan failed.';
          partialItems.push({
            id: `partial:${sec.id}:${job.key}`,
            tone: 'warning',
            sectionId: sec.id,
            sectionTitle: sec.title,
            sectionHref: secHref,
            text: `${partialTitle(label, snap.statusLabel)}: ${reason}`,
          });
        }
      }

      if (setupSet && setupSet.size > 0) {
        for (const p of toolPlacements(sec)) {
          if (!p.tool || offCheck(p.tool) || !setupSet.has(p.tool)) continue;
          const snap = store ? store.get(p.tool) : null;
          if (!isChosen(p, ws || {}, snap)) continue;
          const label = TOOL_NAMES[p.tool]?.name || p.name || p.tool;
          const detail = detailMap[p.tool] || {};
          const reasonText = detail.text || 'Needs setup before running.';
          setupItems.push({
            id: `setup:${sec.id}:${p.tool}`,
            tone: 'warning',
            sectionId: sec.id,
            sectionTitle: sec.title,
            sectionHref: secHref,
            text: `${label} needs setup: ${reasonText}`,
            action: detail.action || null,
          });
        }
      }
    }

    return [...failedItems, ...partialItems, ...setupItems];
  }, [workflow, orderedSections, wfKey, ws, store, storeVersion, needsSetupTools, needsSetupDetails, isTurnedOff]);

  if (!workflow) return null;

  const sectionById = new Map(orderedSections.map((s) => [s.id, s]));

  const resolveFromIds = (tile) => {
    const raw = typeof tile.from === 'function' ? tile.from(ws) : tile.from;
    return Array.isArray(raw) ? raw : [];
  };

  const renderFromFooter = (tile) => {
    if (typeof tile.footer === 'function') {
      const custom = tile.footer(ws);
      if (custom) {
        return (
          <CopyText
            text={custom}
            workflow={wfKey}
            workflowDef={workflow}
            target={ws.activeTarget?.scope_target || ''}
          />
        );
      }
    }
    const fromIds = resolveFromIds(tile);
    if (fromIds.length === 0) return null;
    // A custom workflow can leave out the step a number comes from.
    const first = sectionById.get(fromIds[0]) || getSection(wfKey, fromIds[0]);
    const firstTitle = first?.title || fromIds[0];
    const impactful = typeof tile.impactful === 'function' ? tile.impactful(ws) : 0;
    const fromText =
      fromIds.length === 1
        ? `from ${firstTitle}`
        : `from ${firstTitle} and ${fromIds.length - 1} more`;

    if (impactful > 0) {
      return (
        <>
          <span className="af-kpi-impactful">{formatCount(impactful)} impactful</span>
          {' \u00b7 '}
          {fromText}
        </>
      );
    }
    return fromText;
  };

  const moreResults = Array.isArray(workflow.moreResults) ? workflow.moreResults : [];
  const moreSummaryNames = (() => {
    if (moreResults.length === 0) return '';
    const labels = moreResults.map((r) => r.label);
    if (labels.length <= 3) return labels.join(', ');
    return `${labels.slice(0, 3).join(', ')} +${labels.length - 3} more`;
  })();

  const pipelineColumns = [
    {
      key: 'section',
      label: 'Section',
      sortable: false,
      render: (sec) => {
        const idx = displayIndex(sec, workflow);
        return (
          <a className="af-overview-sec-link" href={`#/${wfKey}/${sec.id}`}>
            <span className="af-rail-idx">{idx}</span>
            <span className="af-overview-sec-title">{sec.title}</span>
          </a>
        );
      },
    },
    {
      key: 'tools',
      label: 'Tools',
      sortable: false,
      render: (sec) => {
        const st = rowStates.get(sec.id);
        if (!st?.hasJobs) return <span className="af-overview-muted">-</span>;
        return (
          <span className="af-overview-muted">
            {toolsCellText(sec, st.summary, isTurnedOff)}
          </span>
        );
      },
    },
    {
      key: 'state',
      label: 'State',
      sortable: false,
      render: (sec) => {
        const st = rowStates.get(sec.id);
        if (!st?.stateKey) return <span className="af-overview-muted">-</span>;
        const suffix =
          st.stateKey === 'running' && st.earliestLiveStartedAt
            ? formatElapsedClock(Math.max(0, nowMs - st.earliestLiveStartedAt))
            : undefined;
        return <StatusPill status={st.stateKey} suffix={suffix} />;
      },
    },
    {
      key: 'result',
      label: 'Result',
      align: 'end',
      sortable: false,
      render: (sec) => {
        const st = rowStates.get(sec.id);
        const hl = headlineOf(sec, ws);
        if (hl.value === null || hl.value === undefined) {
          return <span className="af-overview-muted">-</span>;
        }
        const impactful = typeof sec.impactfulValue === 'function' ? sec.impactfulValue(ws) : 0;
        const parts = [`${formatCount(hl.value)} ${hl.unit}`.trim()];
        if (impactful > 0) parts.push(`(${formatCount(impactful)} impactful)`);
        if (st?.stateKey === 'running') parts.push('so far');
        return <span className="af-tabular">{parts.join(' ')}</span>;
      },
    },
    {
      key: 'lastRun',
      label: 'Last run',
      align: 'end',
      sortable: false,
      render: (sec) => {
        const st = rowStates.get(sec.id);
        if (st?.stateKey === 'running') {
          return <span className="af-overview-quiet">now</span>;
        }
        if (!st?.newestStartedAt) {
          return <span className="af-overview-quiet">-</span>;
        }
        return (
          <span
            className="af-overview-quiet"
            title={formatExactTime(st.newestStartedAt)}
          >
            {formatTableTime(st.newestStartedAt, nowMs)}
          </span>
        );
      },
    },
  ];

  // Group running jobs by section for Running now panel
  const runningBySection = new Map();
  for (const job of targetRunningJobs) {
    const secId = job.sectionKey.split('/')[1] || 'overview';
    const list = runningBySection.get(secId) || [];
    list.push(job);
    runningBySection.set(secId, list);
  }

  const visibleProblems = showAllProblems ? problems : problems.slice(0, 3);
  const hiddenProblemsCount = Math.max(0, problems.length - visibleProblems.length);

  const matchingCustomWorkflows = Array.isArray(ws.customWorkflows)
    ? ws.customWorkflows.filter((w) => w && w.base === wfKey)
    : [];

  return (
    <div className="af-section-pane af-overview-pane" data-section="overview">
      <SectionHeader
        isOverview
        title="Overview"
        lead={buildOverviewLead(workflow, ws.activeTarget, orderedSections.length)}
        workflow={workflow}
        ws={ws}
      />

      {matchingCustomWorkflows.length > 0 && ws.activeTarget && typeof ws.assignTargetWorkflow === 'function' && (
        <div className="af-overview-wf-bar">
          <label htmlFor="af-overview-wf-select" className="af-overview-wf-label">
            Workflow
          </label>
          <select
            id="af-overview-wf-select"
            className="af-input af-overview-wf-select"
            value={ws.activeTarget.workflow_id || ''}
            onChange={(e) => {
              ws.assignTargetWorkflow(ws.activeTarget.id, e.target.value || null).catch(() => {});
            }}
          >
            <option value="">{`${ws.activeTarget.type} (default)`}</option>
            {matchingCustomWorkflows.map((cw) => (
              <option key={cw.id} value={cw.id}>
                {cw.name}
              </option>
            ))}
          </select>
          <span className="af-overview-wf-hint">Switching workflows keeps all saved results.</span>
        </div>
      )}

      <div className="af-kpis" role="region" aria-label="Key metrics">
        {(workflow.kpis || []).map((tile) => {
          const val = typeof tile.value === 'function' ? tile.value(ws) : null;
          const missing = val === null || val === undefined;
          const fromIds = resolveFromIds(tile);
          const linkSecId = fromIds[0] || 'overview';
          const href = `#/${wfKey}/${linkSecId}`;
          const customFooter = typeof tile.footer === 'function' ? tile.footer(ws) : null;
          const hasNestedLink = Boolean(customFooter && customFooter.includes('{{section:'));

          if (hasNestedLink) {
            return (
              <div key={tile.kind} className="af-kpi">
                <span className="af-kpi-l">{tile.label}</span>
                <a
                  className={`af-kpi-v af-kpi-v-link${missing ? ' is-empty' : val === 0 ? ' is-zero' : ''}`}
                  href={href}
                  title={missing ? 'Not recorded yet' : undefined}
                >
                  {missing ? '-' : formatCount(val)}
                </a>
                <span className="af-kpi-foot">{renderFromFooter(tile)}</span>
              </div>
            );
          }

          return (
            <a key={tile.kind} className="af-kpi" href={href}>
              <span className="af-kpi-l">{tile.label}</span>
              <span
                className={`af-kpi-v${missing ? ' is-empty' : val === 0 ? ' is-zero' : ''}`}
                title={missing ? 'Not recorded yet' : undefined}
              >
                {missing ? '-' : formatCount(val)}
              </span>
              <span className="af-kpi-foot">{renderFromFooter(tile)}</span>
            </a>
          );
        })}

        {moreResults.length > 0 && (
          <button
            type="button"
            className="af-kpi af-kpi-more"
            aria-expanded={moreOpen}
            aria-controls="af-more-results"
            onClick={() => setMoreOpen((prev) => !prev)}
          >
            <span className="af-kpi-l">More results</span>
            <span className="af-kpi-v">
              {moreResults.length} {moreResults.length === 1 ? 'kind' : 'kinds'}
            </span>
            <span className="af-kpi-foot">{moreSummaryNames}</span>
            <span className="af-kpi-more-cta">
              {moreOpen ? 'Close the list' : 'Open the list'}
            </span>
          </button>
        )}
      </div>

      {moreResults.length > 0 && moreOpen && (
        <div id="af-more-results" className="af-more-results">
          {moreResults.map((item) => {
            const val = typeof item.value === 'function' ? item.value(ws) : null;
            const missing = val === null || val === undefined;
            const fromIds = resolveFromIds(item);
            const firstId = fromIds[0];
            const firstSec = firstId ? sectionById.get(firstId) : null;
            return (
              <div key={item.kind} className="af-more-results-row">
                <span className="af-more-results-label">{item.label}</span>
                <span className={`af-more-results-val${missing ? ' is-empty' : ''}`}>
                  {missing ? '-' : formatCount(val)}
                </span>
                {firstSec && (
                  <span className="af-more-results-from">
                    from{' '}
                    <a className="af-inline-link" href={`#/${wfKey}/${firstSec.id}`}>
                      {firstSec.title}
                    </a>
                  </span>
                )}
              </div>
            );
          })}
        </div>
      )}

      {overviewExtra}

      <section className="af-overview-pipeline" aria-label="Pipeline">
        <h2>Pipeline</h2>
        <DataTable
          columns={pipelineColumns}
          rows={orderedSections}
          rowKey={(sec) => sec.id}
          maxHeight={null}
        />
      </section>

      {(targetRunningJobs.length > 0 || problems.length > 0) && (
        <div className="af-overview-split">
          {targetRunningJobs.length > 0 && (
            <section className="af-overview-box" aria-label="Running now">
              <div className="af-overview-box-head">
                <h3>Running now</h3>
                <span className="af-badge">{targetRunningJobs.length}</span>
              </div>
              <div className="af-overview-box-body">
                {[...runningBySection.entries()].map(([secId, jobs]) => {
                  const sec = sectionById.get(secId);
                  const secTitle = sec?.title || (secId === 'overview' ? 'Overview' : secId);
                  return (
                    <div key={secId} className="af-overview-run-group">
                      <a className="af-inline-link af-overview-group-link" href={`#/${wfKey}/${secId}`}>
                        {secTitle}
                      </a>
                      {jobs.map((job) => (
                        <RunningJobStrip key={job.toolKey} job={job} nowMs={nowMs} />
                      ))}
                    </div>
                  );
                })}
              </div>
            </section>
          )}

          {problems.length > 0 && (
            <section className="af-overview-box" aria-label="Needs attention">
              <div className="af-overview-box-head">
                <h3>Needs attention</h3>
                <span className="af-badge">{problems.length}</span>
              </div>
              <div className="af-overview-box-body">
                {visibleProblems.map((prob) => (
                  <div key={prob.id} className="af-overview-problem">
                    <a className="af-inline-link af-overview-group-link" href={prob.sectionHref}>
                      {prob.sectionTitle}
                    </a>
                    <Callout
                      tone={prob.tone}
                      compact
                      action={prob.action}
                    >
                      {prob.text}
                    </Callout>
                  </div>
                ))}
                {hiddenProblemsCount > 0 && (
                  <Button
                    tier="link"
                    size="sm"
                    onClick={() => setShowAllProblems(true)}
                  >
                    {hiddenProblemsCount} more
                  </Button>
                )}
                {showAllProblems && problems.length > 3 && (
                  <Button
                    tier="link"
                    size="sm"
                    onClick={() => setShowAllProblems(false)}
                  >
                    Show fewer
                  </Button>
                )}
              </div>
            </section>
          )}
        </div>
      )}

      <Pager workflow={workflow} sectionId="overview" />
    </div>
  );
}
