import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AppModal, Button, Callout, ProgressRing } from '../../components/ui';
import { showToast } from '../../components/ui/ToastProvider';
import { formatCount, formatTimestamp } from '../../utils/formatters';
import {
  formatFreshDate,
  formatFreshStepBadge,
  isAtLeast24HoursAgo,
} from '../../utils/freshDates';
import { useWorkspace } from '../WorkspaceContext';
import { useOptionalTargetProgress } from '../useTargetProgress';
import { CustomToolHistoryModal, CustomToolResultsModal } from './CustomToolResultsModal';
import { givesLowLabel } from './customToolHelpers';
import OwnToolSettings, { ownToolSettingsPayload } from './OwnToolSettings';

function isLiveStatus(status) {
  const s = String(status || '').toLowerCase();
  return s === 'pending' || s === 'running' || s === 'queued' || s === 'scanning';
}

/**
 * Renders one or more custom tool rows inside a lesson (both kind:"custom" lessons and
 * own_tools attached to built-in lessons). Matches standard ToolCard lesson row layout
 * with Run, Run again, Cancel, Results, History, Configure (per-step settings), and Skip / Bring it back.
 */
export default function CustomToolStepRows({
  targetId,
  workflowId,
  sectionId,
  isCustomSection = false,
  workflowKey = '',
  toolRefs = [],
  lessonProgress = null,
  assetChanges = null,
  onSetMark = null,
  startIndex = 1,
}) {
  const ws = useWorkspace();
  const progressCtx = useOptionalTargetProgress();
  const customTools = useMemo(
    () => (Array.isArray(ws.customTools) ? ws.customTools : []),
    [ws.customTools]
  );
  const customWorkflows = useMemo(
    () => (Array.isArray(ws.customWorkflows) ? ws.customWorkflows : []),
    [ws.customWorkflows]
  );
  const toolById = useMemo(() => new Map(customTools.map((t) => [t.id, t])), [customTools]);

  const [runs, setRuns] = useState([]);
  const [startingToolId, setStartingToolId] = useState(null);
  const [cancellingScanId, setCancellingScanId] = useState(null);
  const [resultsModalOpen, setResultsModalOpen] = useState(false);
  const [resultsLoading, setResultsLoading] = useState(false);
  const [resultsError, setResultsError] = useState('');
  const [activeRunDetail, setActiveRunDetail] = useState(null);
  const [historyFor, setHistoryFor] = useState(null); // { toolName, stepKey }
  const [configureFor, setConfigureFor] = useState(null); // { tool, stepRef, stepKey }
  const [configValues, setConfigValues] = useState({});
  const [configSaving, setConfigSaving] = useState(false);
  const [configError, setConfigError] = useState('');

  const stepKeyFor = useCallback(
    (tool) => {
      if (!tool) return '';
      if (isCustomSection && workflowId) {
        return `custom/${workflowId}/${sectionId}/${tool.slug}`;
      }
      return `${workflowKey}/${sectionId}/own-${tool.slug}`;
    },
    [isCustomSection, workflowId, sectionId, workflowKey]
  );

  const fetchRuns = useCallback(async () => {
    if (!targetId) return;
    try {
      const res = await fetch(`/api/scopetarget/${encodeURIComponent(targetId)}/custom-tools/runs`);
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data?.runs)) setRuns(data.runs);
    } catch {
      // ignore transient network errors
    }
  }, [targetId]);

  useEffect(() => {
    fetchRuns();
  }, [fetchRuns]);

  const hasLiveRun = useMemo(() => runs.some((r) => isLiveStatus(r.status)), [runs]);

  useEffect(() => {
    if (!hasLiveRun) return undefined;
    const timer = setInterval(async () => {
      const prevLive = hasLiveRun;
      await fetchRuns();
      if (prevLive) {
        progressCtx?.reload?.();
      }
    }, 2000);
    return () => clearInterval(timer);
  }, [hasLiveRun, fetchRuns, progressCtx]);

  // An own tool just ended: the lesson asks again what is new.
  const wasLiveRef = useRef(false);
  const refreshAssets = ws.refreshAssets;
  useEffect(() => {
    if (wasLiveRef.current && !hasLiveRun) refreshAssets?.();
    wasLiveRef.current = hasLiveRun;
  }, [hasLiveRun, refreshAssets]);

  const stepProgByKey = useMemo(() => {
    const m = new Map();
    for (const st of lessonProgress?.steps || []) {
      if (st?.key) m.set(st.key, st);
    }
    return m;
  }, [lessonProgress]);

  const openRunDetail = async (scanId) => {
    if (!targetId || !scanId) return;
    setResultsModalOpen(true);
    setResultsLoading(true);
    setResultsError('');
    try {
      const res = await fetch(
        `/api/scopetarget/${encodeURIComponent(targetId)}/custom-tools/runs/${encodeURIComponent(scanId)}`
      );
      if (!res.ok) {
        throw new Error(`Could not load results (${res.status})`);
      }
      const data = await res.json();
      setActiveRunDetail(data);
    } catch (err) {
      setResultsError(err?.message || 'Could not load results.');
    } finally {
      setResultsLoading(false);
    }
  };

  // The server reads this step's saved settings itself.
  const handleRunTool = async (tool) => {
    if (!targetId || !tool || startingToolId) return;
    const stepKey = stepKeyFor(tool);
    setStartingToolId(tool.id);
    try {
      const res = await fetch(
        `/api/scopetarget/${encodeURIComponent(targetId)}/custom-tools/${encodeURIComponent(tool.id)}/run`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ step_key: stepKey }),
        }
      );
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        throw new Error(body?.message || `Could not start ${tool.spec?.name || tool.slug}`);
      }
      await fetchRuns();
      progressCtx?.reload?.();
      showToast({ variant: 'success', title: `Started ${tool.spec?.name || tool.slug}` });
    } catch (err) {
      showToast({ variant: 'danger', title: err?.message || 'Could not start tool' });
    } finally {
      setStartingToolId(null);
    }
  };

  const handleCancelRun = async (scanId) => {
    if (!scanId || cancellingScanId) return;
    setCancellingScanId(scanId);
    try {
      const res = await fetch(`/api/scans/custom_tool/${encodeURIComponent(scanId)}/cancel`, {
        method: 'POST',
      });
      if (!res.ok) throw new Error(`Cancel failed (${res.status})`);
      await fetchRuns();
      progressCtx?.reload?.();
      showToast({ variant: 'success', title: 'Cancelled run' });
    } catch (err) {
      showToast({ variant: 'danger', title: err?.message || 'Could not cancel run' });
    } finally {
      setCancellingScanId(null);
    }
  };

  const openConfigure = (tool, stepRef, stepKey) => {
    setConfigValues({ ...(stepRef?.settings || {}) });
    setConfigError('');
    setConfigureFor({ tool, stepRef, stepKey });
  };

  const handleSaveStepConfig = async () => {
    if (!configureFor || configSaving) return;
    const { settings: payloadSettings, error } = ownToolSettingsPayload(configureFor.tool, configValues);
    if (error) {
      setConfigError(error);
      return;
    }
    const wf = customWorkflows.find((w) => w.id === workflowId);
    if (!wf || wf.can_edit === false) {
      setConfigError('You do not have permission to edit this workflow step settings.');
      return;
    }
    setConfigSaving(true);
    setConfigError('');
    try {
      const nextSteps = (wf.steps || []).map((st) => {
        if (st.id !== sectionId) return st;
        const field = isCustomSection ? 'tools' : 'own_tools';
        const list = Array.isArray(st[field]) ? st[field] : [];
        return {
          ...st,
          [field]: list.map((ref) =>
            ref.tool_id === configureFor.tool.id
              ? { ...ref, settings: payloadSettings }
              : ref
          ),
        };
      });
      const res = await fetch(`/api/workflows/${encodeURIComponent(wf.id)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: wf.name,
          base: wf.base,
          steps: nextSteps,
        }),
      });
      if (!res.ok) {
        const msg = await res.text().catch(() => '');
        throw new Error(msg || `Save failed (${res.status})`);
      }
      await ws.fetchCustomWorkflows?.();
      showToast({ variant: 'success', title: `Saved settings for ${configureFor.tool.spec?.name || configureFor.tool.slug}` });
      setConfigureFor(null);
    } catch (err) {
      setConfigError(err?.message || 'Could not save step settings.');
    } finally {
      setConfigSaving(false);
    }
  };

  if (!Array.isArray(toolRefs) || toolRefs.length === 0) return null;

  return (
    <>
      <div className="af-lesson-steps">
        {toolRefs.map((ref, idx) => {
          const tool = toolById.get(ref.tool_id);
          if (!tool) {
            return (
              <article key={`${ref.tool_id}-${idx}`} className="af-lesson-step-row is-muted">
                <div className="af-lesson-step-mainline">
                  <span className="af-lesson-step-badge is-muted">-</span>
                  <div className="af-lesson-step-copy">
                    <h3 className="af-lesson-step-title">Removed custom tool</h3>
                    <p className="af-lesson-step-line">This tool is no longer in the library.</p>
                  </div>
                </div>
              </article>
            );
          }

          const stepKey = stepKeyFor(tool);
          const stepRuns = runs.filter((r) => r.step_key === stepKey);
          const latestRun = stepRuns[0] || null;
          const liveRun = stepRuns.find((r) => isLiveStatus(r.status)) || null;
          const stepProg = stepProgByKey.get(stepKey) || null;
          const isSkipped = stepProg?.state === 'skipped';
          const isDone =
            stepProg?.state === 'done' ||
            (!stepProg && latestRun && (latestRun.status === 'success' || latestRun.status === 'partial'));
          const isFailed = !liveRun && latestRun && (latestRun.status === 'error' || latestRun.status === 'failed');
          const hasSettings = Array.isArray(tool.spec?.settings) && tool.spec.settings.length > 0;
          const toolName = tool.spec?.name || tool.slug;
          const stepFresh =
            assetChanges?.steps?.[stepKey] ||
            assetChanges?.steps?.[`own:${tool.slug}`] ||
            null;
          const ranInFreshRound = Boolean(stepFresh) && !liveRun;
          const freshHits = (Number(stepFresh?.new) || 0) + (Number(stepFresh?.back) || 0);
          const lastAt = stepProg?.at || latestRun?.created_at || null;
          const isStaleDone =
            isDone &&
            !liveRun &&
            !ranInFreshRound &&
            Boolean(lastAt) &&
            isAtLeast24HoursAgo(lastAt);

          const statusLine = (() => {
            if (liveRun) return 'Running in an isolated container...';
            if (isSkipped) return "Skipped. It doesn't count against you.";
            if (isFailed) return latestRun.error || 'The last run stopped with an error.';
            if (latestRun && (latestRun.status === 'success' || latestRun.status === 'partial')) {
              const count = latestRun.item_count ?? 0;
              if (ranInFreshRound) {
                return `Just now. ${formatCount(count)} ${givesLowLabel(latestRun.gives)}.`;
              }
              if (isStaleDone) {
                return `Last run ${formatFreshDate(lastAt)}. ${formatCount(count)} ${givesLowLabel(latestRun.gives)}.`;
              }
              return `${formatCount(count)} ${givesLowLabel(latestRun.gives)} · ${latestRun.execution_time || 'finished'} · ${formatTimestamp(latestRun.created_at)}`;
            }
            return tool.spec?.about || 'Ready to run.';
          })();

          return (
            <article
              key={`${tool.id}-${idx}`}
              className={`af-lesson-step-row${isSkipped ? ' is-muted' : ''}${isFailed ? ' is-failed' : ''}${ranInFreshRound && freshHits > 0 ? ' is-fresh-hit' : ''}`}
              data-custom-tool={tool.slug}
            >
              <div className="af-lesson-step-mainline">
                {liveRun ? (
                  <ProgressRing state="running" size={32} label="Running" />
                ) : isDone ? (
                  <ProgressRing percent={100} state="done" size={32} label="Done" />
                ) : isSkipped ? (
                  <span className="af-lesson-step-badge is-muted" aria-label="Skipped">-</span>
                ) : (
                  <span className="af-lesson-step-badge is-next">{startIndex + idx}</span>
                )}

                <div className="af-lesson-step-copy">
                  <div className="af-lesson-step-title-row">
                    <h3 className="af-lesson-step-title">{toolName}</h3>
                    <span className="af-ct-yours">Yours</span>
                  </div>
                  <p className="af-lesson-step-line">{statusLine}</p>
                </div>

                <div className="af-lesson-step-actions">
                  {liveRun ? (
                    <Button
                      tier="danger"
                      size="md"
                      busy={cancellingScanId === liveRun.scan_id}
                      busyLabel="Stopping..."
                      onClick={() => handleCancelRun(liveRun.scan_id)}
                    >
                      Cancel
                    </Button>
                  ) : isSkipped ? (
                    <Button
                      tier="secondary"
                      size="md"
                      onClick={() => onSetMark?.(stepKey, '')}
                    >
                      Bring it back
                    </Button>
                  ) : (
                    <>
                      {ranInFreshRound && (
                        freshHits > 0 ? (
                          <span className="af-fresh-pill">
                            {formatFreshStepBadge(stepFresh.new || 0, stepFresh.back || 0)}
                          </span>
                        ) : (
                          <span className="af-fresh-nothing">Nothing new</span>
                        )
                      )}
                      {latestRun && (
                        <Button
                          tier="secondary"
                          size="md"
                          onClick={() => openRunDetail(latestRun.scan_id)}
                        >
                          Results
                        </Button>
                      )}
                      {stepRuns.length > 0 && (
                        <Button
                          tier="link"
                          size="sm"
                          onClick={() => setHistoryFor({ toolName, stepRuns })}
                        >
                          History
                        </Button>
                      )}
                      {hasSettings && (
                        <Button
                          tier="link"
                          size="sm"
                          onClick={() => openConfigure(tool, ref, stepKey)}
                        >
                          Configure
                        </Button>
                      )}
                      {!isDone && onSetMark && (
                        <Button
                          tier="link"
                          size="sm"
                          onClick={() => onSetMark(stepKey, 'skipped')}
                        >
                          Skip
                        </Button>
                      )}
                      <Button
                        tier={isDone ? 'secondary' : 'primary'}
                        size="md"
                        busy={startingToolId === tool.id}
                        busyLabel="Starting..."
                        onClick={() => handleRunTool(tool)}
                      >
                        {latestRun ? 'Run again' : 'Run'}
                      </Button>
                    </>
                  )}
                </div>
              </div>
            </article>
          );
        })}
      </div>

      <CustomToolResultsModal
        show={resultsModalOpen}
        onHide={() => setResultsModalOpen(false)}
        run={activeRunDetail}
        loading={resultsLoading}
        error={resultsError}
      />

      <CustomToolHistoryModal
        show={Boolean(historyFor)}
        onHide={() => setHistoryFor(null)}
        toolName={historyFor?.toolName}
        runs={historyFor?.stepRuns || []}
        onOpenRun={(scanId) => {
          setHistoryFor(null);
          openRunDetail(scanId);
        }}
      />

      <AppModal
        show={Boolean(configureFor)}
        onHide={() => !configSaving && setConfigureFor(null)}
        title={configureFor ? `Configure ${configureFor.tool.spec?.name || configureFor.tool.slug}` : 'Configure'}
        size="md"
        footer={
          <div className="d-flex gap-2">
            <Button
              tier="primary"
              size="md"
              busy={configSaving}
              busyLabel="Saving..."
              onClick={handleSaveStepConfig}
            >
              Save for this step
            </Button>
            <Button tier="link" size="md" disabled={configSaving} onClick={() => setConfigureFor(null)}>
              Cancel
            </Button>
          </div>
        }
      >
        {configureFor && (
          <div className="d-flex flex-column gap-3">
            <p className="af-ct-muted">
              Settings are saved on this workflow step, not on the tool itself.
            </p>
            {configError && <Callout tone="danger" compact>{configError}</Callout>}
            <OwnToolSettings
              tool={configureFor.tool}
              settings={configValues}
              onChange={(key, val) => setConfigValues((prev) => ({ ...prev, [key]: val }))}
            />
          </div>
        )}
      </AppModal>
    </>
  );
}
