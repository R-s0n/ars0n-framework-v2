import React, { useMemo, useState } from 'react';
import { Button, InlineConfirm, MetricGrid, StatusPill } from '../../components/ui';
import { useNow } from '../../scan/useNow';
import { AUTO_SCAN_STEP_TOOL } from '../../utils/autoScanConstants';
import {
  formatCount,
  formatElapsedClock,
  formatExactTime,
  formatRelativeTime,
} from '../../utils/formatters';
import { useWorkspace } from '../WorkspaceContext';
import { WORKFLOWS, headlineOf } from '../sections';

function statusPillProps(autoScan, nowMs) {
  const st = autoScan?.status || 'idle';
  if (st === 'running' || st === 'pausing') {
    const elapsed = autoScan?.startedAt ? Math.max(0, nowMs - autoScan.startedAt) : null;
    return {
      status: 'running',
      suffix: elapsed !== null ? formatElapsedClock(elapsed) : undefined,
    };
  }
  if (st === 'paused' || st === 'resuming') return { status: 'paused' };
  if (st === 'cancelling') return { status: 'cancelling' };
  if (st === 'completed') return { status: 'completed' };
  if (st === 'cancelled') return { status: 'cancelled' };
  if (st === 'failed') return { status: 'failed' };
  return { status: 'not_run' };
}

function sectionHeadlineString(sectionId, ws) {
  const sec = WORKFLOWS.wildcard.sections.find((s) => s.id === sectionId);
  if (!sec) return null;
  const hl = headlineOf(sec, ws);
  if (hl.value === null || hl.value === undefined) return null;
  return `${formatCount(hl.value)} ${hl.unit}`.trim();
}

/**
 * Full-width Wildcard Auto scan panel on the Overview pane (BUILD-SPEC 1.11.4).
 * Grouped by section (one row per Wildcard section, only the running section expanded by default).
 */
export default function AutoScanPanel({ autoScan: autoScanProp = null, ws: wsProp = null }) {
  const ctxWs = useWorkspace();
  const ws = wsProp || ctxWs || {};
  const autoScan = autoScanProp || ws.autoScan;

  const status = autoScan?.status || 'idle';
  const isLive = status === 'running' || status === 'pausing' || status === 'cancelling';
  const isPaused = status === 'paused' || status === 'resuming';
  const nowMs = useNow('second', isLive || Boolean(autoScan?.startedAt));

  const [expandedMap, setExpandedMap] = useState({});
  const [confirmCancelOpen, setConfirmCancelOpen] = useState(false);

  const sections = useMemo(
    () => (Array.isArray(autoScan?.sections) ? autoScan.sections : []),
    [autoScan?.sections]
  );

  if (!autoScan) return null;

  const pillProps = statusPillProps(autoScan, nowMs);
  const subs = autoScan.limits?.subdomains || { value: 0, max: 2500, over: false };
  const live = autoScan.limits?.liveServers || { value: 0, max: 500, over: false };
  const secTotal = String(autoScan.sectionCount || WORKFLOWS.wildcard.sections.length).padStart(2, '0');

  const metrics = [
    {
      key: 'started',
      label: 'Started',
      value: autoScan.startedAt ? formatRelativeTime(autoScan.startedAt, nowMs) : null,
      title: autoScan.startedAt ? formatExactTime(autoScan.startedAt) : undefined,
      emptyReason: 'Not started',
    },
    {
      key: 'section',
      label: 'Current section',
      value: autoScan.sectionIndex ? `${autoScan.sectionIndex} of ${secTotal}` : null,
    },
    {
      key: 'subdomains',
      label: 'Consolidated subdomains',
      value: typeof subs.value === 'number' ? subs.value : 0,
      of: subs.max,
      tone: isPaused && subs.over ? 'warning' : undefined,
      sub: isPaused && subs.over ? 'Over limit' : undefined,
    },
    {
      key: 'live',
      label: 'Live web servers',
      value: typeof live.value === 'number' ? live.value : 0,
      of: live.max,
      tone: isPaused && live.over ? 'warning' : undefined,
      sub: isPaused && live.over ? 'Over limit' : undefined,
    },
  ];

  const isSectionExpanded = (sec) => {
    if (Object.prototype.hasOwnProperty.call(expandedMap, sec.sectionId)) {
      return Boolean(expandedMap[sec.sectionId]);
    }
    return sec.state === 'current';
  };

  const toggleSection = (sec) => {
    const next = !isSectionExpanded(sec);
    setExpandedMap((prev) => ({ ...prev, [sec.sectionId]: next }));
  };

  const buildSectionMeta = (sec) => {
    if (sec.state === 'skipped') {
      return sec.skipText || 'Skipped: disabled in configuration';
    }
    const hlText = sectionHeadlineString(sec.sectionId, ws);
    if (sec.state === 'current') {
      const parts = [`${sec.stepsDone} of ${sec.stepsEnabled} done`];
      if (hlText) parts.push(`${hlText} so far`);
      if (autoScan.startedAt) parts.push(formatElapsedClock(Math.max(0, nowMs - autoScan.startedAt)));
      return parts.join(' \u00b7 ');
    }
    if (sec.state === 'done' || sec.state === 'partial') {
      const parts = [`${sec.stepsDone} of ${sec.stepsEnabled} done`];
      if (sec.state === 'partial' && sec.failedCount > 0) {
        parts.push(`${sec.failedCount} failed`);
      }
      if (hlText) parts.push(hlText);
      return parts.join(' \u00b7 ');
    }
    return `Queued \u00b7 ${sec.stepsEnabled} ${sec.stepsEnabled === 1 ? 'step' : 'steps'}`;
  };

  const cancelStepText = autoScan.label
    ? `Auto scan stops after the current step, ${autoScan.label}.`
    : 'Auto scan stops after the current step.';

  return (
    <section className="af-autoscan-panel is-wide" aria-label="Auto scan">
      <div className="af-autoscan-panel-head">
        <div className="af-autoscan-panel-copy">
          <h2>Auto scan</h2>
          <p className="af-autoscan-panel-desc">
            Runs the whole Wildcard methodology in order and stops at your limits.
          </p>
        </div>
        <StatusPill {...pillProps} />
      </div>

      <MetricGrid metrics={metrics} variant="card" />

      {sections.length > 0 && (
        <ol className="af-autoscan-steps" aria-label="Auto scan by section">
          {sections.map((sec) => {
            const expanded = isSectionExpanded(sec);
            const isCurrent = sec.state === 'current';
            const stateWord =
              sec.state === 'done'
                ? 'Done'
                : sec.state === 'partial'
                  ? 'Partial'
                  : sec.state === 'current'
                    ? 'Running'
                    : sec.state === 'skipped'
                      ? 'Skipped'
                      : 'Queued';

            return (
              <li
                key={sec.sectionId}
                className={`af-autoscan-step${isCurrent ? ' is-current' : ''}`}
                aria-current={isCurrent ? 'step' : undefined}
              >
                <div className="af-autoscan-step-row">
                  <span className={`af-step-circle is-${sec.state}`}>
                    {sec.state === 'done' && <i className="bi bi-check" aria-hidden="true" />}
                    {sec.state === 'partial' && <i className="bi bi-exclamation" aria-hidden="true" />}
                    {sec.state === 'current' && <span className="af-rail-spin" aria-hidden="true" />}
                    <span className="visually-hidden">{stateWord}</span>
                  </span>

                  <div className="af-autoscan-step-main">
                    <span className="af-autoscan-step-name">
                      <span className="af-rail-idx">{sec.index}</span>
                      <span>{sec.title}</span>
                    </span>
                    <span className="af-autoscan-step-meta">{buildSectionMeta(sec)}</span>
                  </div>

                  <Button
                    tier="ghost"
                    size="sm"
                    className="af-autoscan-expand-btn"
                    aria-expanded={expanded}
                    aria-label={`Show the steps of ${sec.title}`}
                    onClick={() => toggleSection(sec)}
                  >
                    <i
                      className={`bi ${expanded ? 'bi-chevron-up' : 'bi-chevron-down'}`}
                      aria-hidden="true"
                    />
                  </Button>
                </div>

                {expanded && Array.isArray(sec.steps) && sec.steps.length > 0 && (
                  <ol className="af-autoscan-substeps">
                    {sec.steps.map((step, sIdx) => {
                      const toolLabel = AUTO_SCAN_STEP_TOOL[step.key] || step.label || step.key;
                      const stepMeta =
                        step.state === 'skipped'
                          ? step.skipText || 'Skipped: disabled in configuration'
                          : step.state === 'done'
                            ? 'Done'
                            : step.state === 'current'
                              ? 'Running'
                              : 'Queued';
                      return (
                        <li key={step.key} className={`af-autoscan-substep is-${step.state}`}>
                          <span className={`af-step-circle is-${step.state}`}>
                            {step.state === 'done' ? (
                              <i className="bi bi-check" aria-hidden="true" />
                            ) : (
                              <span aria-hidden="true">{sIdx + 1}</span>
                            )}
                          </span>
                          <div className="af-autoscan-step-main">
                            <span className="af-autoscan-substep-name">{toolLabel}</span>
                            <span className="af-autoscan-step-meta">{stepMeta}</span>
                          </div>
                        </li>
                      );
                    })}
                  </ol>
                )}
              </li>
            );
          })}
        </ol>
      )}

      <div className="af-autoscan-panel-actions">
        {(status === 'idle' || status === 'completed' || status === 'cancelled' || status === 'failed') && (
          <Button tier="primary" size="md" onClick={autoScan.actions?.start}>
            Auto scan
          </Button>
        )}

        {(status === 'running' || status === 'pausing') && (
          <>
            <Button tier="primary" size="md" busy busyLabel="Auto scanning…" disabled>
              Auto scan
            </Button>
            <Button
              tier="secondary"
              size="md"
              busy={status === 'pausing'}
              busyLabel="Pausing…"
              onClick={autoScan.actions?.pause}
            >
              Pause
            </Button>
          </>
        )}

        {(status === 'paused' || status === 'resuming') && (
          <Button
            tier="primary"
            size="md"
            busy={status === 'resuming'}
            busyLabel="Resuming…"
            onClick={autoScan.actions?.resume}
          >
            Resume
          </Button>
        )}

        {status === 'cancelling' && (
          <Button tier="primary" size="md" busy busyLabel="Auto scanning…" disabled>
            Auto scan
          </Button>
        )}

        <Button tier="secondary" size="md" onClick={autoScan.actions?.openHistory}>
          History
        </Button>
        <Button tier="secondary" size="md" onClick={autoScan.actions?.openConfigure}>
          Configure
        </Button>

        {(status === 'running' || status === 'pausing' || status === 'paused' || status === 'resuming') && (
          <Button tier="link" size="md" onClick={() => setConfirmCancelOpen(true)}>
            Cancel
          </Button>
        )}
      </div>

      <InlineConfirm
        open={confirmCancelOpen}
        tone="danger"
        title="Cancel Auto scan?"
        body={`${cancelStepText} Results found so far are kept.`}
        confirmLabel="Cancel Auto scan"
        cancelLabel="Keep running"
        onCancel={() => setConfirmCancelOpen(false)}
        onConfirm={() => {
          setConfirmCancelOpen(false);
          autoScan.actions?.cancel?.();
        }}
      />

      <p className="af-autoscan-panel-hint">
        Limits come from Configure. When a limit is reached the run pauses and says which one; Resume continues from the next step.
      </p>
    </section>
  );
}
