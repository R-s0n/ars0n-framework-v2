import React, { useEffect, useId, useState } from 'react';
import { Button, StatusPill, confirmDialog } from '../components/ui';
import { targetTypeById } from '../data/targetTypes';
import { formatCount, formatElapsedClock } from '../utils/formatters';

function formatShortElapsed(ms) {
  if (!ms || ms < 0) return '0s';
  const totalSec = Math.floor(ms / 1000);
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${String(s).padStart(2, '0')}s`;
  return `${s}s`;
}

function formatRoughAgo(tsMs, nowMs) {
  if (!tsMs) return '';
  const diffSec = Math.max(0, Math.floor((nowMs - tsMs) / 1000));
  if (diffSec < 45) return 'just now';
  const mins = Math.round(diffSec / 60);
  if (mins === 1) return '1 minute ago';
  return `${mins} minutes ago`;
}

/**
 * 56px sticky TargetBar under the toolbar (BUILD-SPEC 1.7).
 */
export default function TargetBar({
  targetsLoaded = true,
  activeTarget = null,
  hasTargets = false,
  view = 'workspace',
  autoScan = null,
  isWildfireRunning = false,
  onSwitchTarget,
  onAddTarget,
  showAutoScanHistoryAndConfigure = true,
}) {
  const [nowMs, setNowMs] = useState(() => Date.now());
  const disabledReasonId = useId();

  const autoStatus = autoScan?.status || 'idle';
  const autoRunning = autoStatus === 'running' || autoStatus === 'pausing';

  useEffect(() => {
    if (!autoRunning && autoStatus !== 'completed' && autoStatus !== 'cancelled' && autoStatus !== 'failed') {
      return undefined;
    }
    setNowMs(Date.now());
    const interval = setInterval(() => setNowMs(Date.now()), autoRunning ? 1000 : 30000);
    return () => clearInterval(interval);
  }, [autoRunning, autoStatus]);

  if (!targetsLoaded) {
    return (
      <div className="af-targetbar" aria-label="Scope target">
        <div className="af-skel af-targetbar-skel" aria-hidden="true" />
      </div>
    );
  }

  if (!hasTargets || !activeTarget) {
    return (
      <div className="af-targetbar" aria-label="Scope target">
        <span className="af-targetbar-empty">No scope target yet</span>
        <span className="af-tb-spacer" />
        <Button tier="secondary" size="lg" onClick={onAddTarget}>
          Add scope target
        </Button>
      </div>
    );
  }

  const typeRec = targetTypeById(activeTarget.type);
  const typeTag = typeRec?.tag || activeTarget.type;
  const hasAutoScan = Boolean(typeRec?.hasAutoScan);
  const isTargetsView = view === 'targets';

  let switchDisabledReason = '';
  if (autoStatus === 'running' || autoStatus === 'pausing' || autoStatus === 'cancelling') {
    switchDisabledReason = 'Auto scan is running on this target. Pause or cancel it to switch targets.';
  } else if (isWildfireRunning) {
    switchDisabledReason = 'Wildfire is moving through your targets. Cancel Wildfire to switch targets.';
  }
  const switchDisabled = Boolean(switchDisabledReason);

  const handleSwitcherClick = (e) => {
    if (switchDisabled) {
      e.preventDefault();
      return;
    }
    onSwitchTarget?.();
  };

  const handleCancelAutoScan = async () => {
    const stepText = autoScan?.label
      ? `Auto scan stops after the current step, ${autoScan.label}.`
      : 'Auto scan stops after the current step.';
    const ok = await confirmDialog({
      title: 'Cancel Auto scan?',
      message: `${stepText} Results found so far are kept.`,
      confirmLabel: 'Cancel Auto scan',
      cancelText: 'Keep running',
      variant: 'danger',
    });
    if (ok) {
      autoScan?.actions?.cancel?.();
    }
  };

  const buildLimitPauseText = () => {
    const subs = autoScan?.limits?.subdomains;
    const live = autoScan?.limits?.liveServers;
    const parts = [];
    if (subs?.over) {
      parts.push(`consolidated subdomains ${formatCount(subs.value)} / ${formatCount(subs.max)}`);
    }
    if (live?.over) {
      parts.push(`live web servers ${formatCount(live.value)} / ${formatCount(live.max)}`);
    }
    const secIdx = autoScan?.sectionIndex || '01';
    const secTotal = String(autoScan?.sectionCount || 9).padStart(2, '0');
    return `Limit reached: ${parts.join(', ')} · after section ${secIdx} of ${secTotal}`;
  };

  const elapsedMs = autoScan?.startedAt ? Math.max(0, nowMs - autoScan.startedAt) : null;
  const durationMs =
    autoScan?.startedAt && autoScan?.endedAt
      ? Math.max(0, autoScan.endedAt - autoScan.startedAt)
      : null;

  const showAutoStrip = hasAutoScan && autoStatus !== 'idle';

  return (
    <div className="af-targetbar" aria-label="Scope target">
      <div className="af-targetbar-left">
        <button
          type="button"
          className="af-target-switch"
          aria-label={`Switch scope target, current ${activeTarget.scope_target}`}
          aria-expanded={isTargetsView}
          aria-disabled={switchDisabled ? 'true' : undefined}
          aria-describedby={switchDisabled ? disabledReasonId : undefined}
          title={switchDisabledReason || activeTarget.scope_target}
          onClick={handleSwitcherClick}
        >
          <span className="af-type-tag">{typeTag}</span>
          <span className="af-target-switch-name" title={activeTarget.scope_target}>
            {activeTarget.scope_target}
          </span>
          <i
            className={`bi ${isTargetsView ? 'bi-chevron-up' : 'bi-chevron-down'} af-target-switch-chev`}
            aria-hidden="true"
          />
        </button>

        {switchDisabled && (
          <span id={disabledReasonId} className="visually-hidden">
            {switchDisabledReason}
          </span>
        )}

        {activeTarget.visibility === 'restricted' && (
          <span
            className="af-badge"
            title="Restricted target: creator, invited collaborators and admins"
          >
            Restricted
          </span>
        )}

        {activeTarget.type === 'URL' && activeTarget.scope_target && (
          <a
            className="af-tb-btn af-tb-icon-btn"
            href={activeTarget.scope_target}
            target="_blank"
            rel="noopener noreferrer"
            aria-label="Open the target in a new tab"
            title="Open target URL"
          >
            <i className="bi bi-box-arrow-up-right" aria-hidden="true" />
          </a>
        )}

        {isTargetsView && (
          <span className="af-targetbar-hint">
            Choosing a target from the list makes it active and returns to the workspace.
          </span>
        )}
      </div>

      {showAutoStrip && (
        <div className="af-autoscan-strip">
          {(autoStatus === 'running' || autoStatus === 'pausing') && (
            <>
              <span className="af-autoscan-pill af-autoscan-pill--running">
                <span className="af-tb-spin" aria-hidden="true" />
                <span>
                  Auto scan{elapsedMs !== null ? ` · ${formatElapsedClock(elapsedMs)}` : ''}
                </span>
              </span>
              <span className="af-autoscan-text">
                {autoStatus === 'pausing' ? 'Pausing…' : autoScan?.label || 'Starting…'}
              </span>
              <div
                className="af-autoscan-bar"
                role="progressbar"
                aria-label="Auto scan progress"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={autoScan?.percent ?? 0}
              >
                <span style={{ width: `${autoScan?.percent ?? 0}%` }} />
              </div>
            </>
          )}

          {(autoStatus === 'paused' || autoStatus === 'resuming') && (
            <>
              <StatusPill status="paused" label="Paused" />
              <span className="af-autoscan-text">
                {autoStatus === 'resuming'
                  ? 'Resuming…'
                  : autoScan?.pausedReason === 'limit'
                    ? buildLimitPauseText()
                    : autoScan?.label
                      ? `Paused at ${autoScan.label.replace(/^Section/, 'section')}`
                      : 'Paused'}
              </span>
            </>
          )}

          {autoStatus === 'cancelling' && (
            <>
              <StatusPill status="warning" label="Cancelling…" />
              <div
                className="af-autoscan-bar af-autoscan-bar--warning"
                role="progressbar"
                aria-label="Auto scan progress"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={autoScan?.percent ?? 0}
              >
                <span style={{ width: `${autoScan?.percent ?? 0}%` }} />
              </div>
            </>
          )}

          {(autoStatus === 'completed' || autoStatus === 'cancelled' || autoStatus === 'failed') && (
            <>
              <StatusPill
                status={
                  autoStatus === 'completed'
                    ? 'success'
                    : autoStatus === 'failed'
                      ? 'error'
                      : 'cancelled'
                }
                label={
                  autoStatus === 'completed'
                    ? 'Completed'
                    : autoStatus === 'failed'
                      ? 'Failed'
                      : 'Cancelled'
                }
              />
              <span className="af-autoscan-text">
                {[
                  durationMs !== null ? formatShortElapsed(durationMs) : null,
                  autoScan?.endedAt ? formatRoughAgo(autoScan.endedAt, nowMs) : null,
                ]
                  .filter(Boolean)
                  .join(' · ')}
              </span>
            </>
          )}
        </div>
      )}

      <div className="af-targetbar-right">
        {hasAutoScan && autoScan && (
          <>
            <div className="af-autoscan-actions">
              {(autoStatus === 'idle' ||
                autoStatus === 'completed' ||
                autoStatus === 'cancelled' ||
                autoStatus === 'failed') && (
                <Button tier="primary" size="lg" onClick={autoScan.actions.start}>
                  Auto scan
                </Button>
              )}

              {(autoStatus === 'running' || autoStatus === 'pausing') && (
                <>
                  <Button
                    tier="primary"
                    size="lg"
                    busy
                    busyLabel="Auto scanning…"
                    disabled
                  >
                    Auto scan
                  </Button>
                  <Button
                    tier="secondary"
                    size="lg"
                    busy={autoStatus === 'pausing'}
                    busyLabel="Pausing…"
                    onClick={autoScan.actions.pause}
                  >
                    Pause
                  </Button>
                </>
              )}

              {(autoStatus === 'paused' || autoStatus === 'resuming') && (
                <>
                  <Button
                    tier="primary"
                    size="lg"
                    busy={autoStatus === 'resuming'}
                    busyLabel="Resuming…"
                    onClick={autoScan.actions.resume}
                  >
                    Resume
                  </Button>
                  {autoScan.pausedReason === 'limit' && autoStatus === 'paused' && (
                    <Button tier="secondary" size="lg" onClick={autoScan.actions.openConfigure}>
                      Configure limits
                    </Button>
                  )}
                </>
              )}

              {autoStatus === 'cancelling' && (
                <Button tier="primary" size="lg" busy busyLabel="Auto scanning…" disabled>
                  Auto scan
                </Button>
              )}

              {showAutoScanHistoryAndConfigure && (
                <>
                  <Button tier="secondary" size="lg" onClick={autoScan.actions.openHistory}>
                    History
                  </Button>
                  <Button tier="secondary" size="lg" onClick={autoScan.actions.openConfigure}>
                    Configure
                  </Button>
                </>
              )}

              {(autoStatus === 'running' ||
                autoStatus === 'pausing' ||
                autoStatus === 'paused' ||
                autoStatus === 'resuming') && (
                <Button tier="link" size="lg" onClick={handleCancelAutoScan}>
                  Cancel
                </Button>
              )}
            </div>

            <span className="af-targetbar-divider" aria-hidden="true" />
          </>
        )}

        <Button tier="secondary" size="lg" onClick={onAddTarget}>
          Add scope target
        </Button>
      </div>
    </div>
  );
}
