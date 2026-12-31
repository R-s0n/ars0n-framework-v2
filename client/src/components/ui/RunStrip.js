import React, { useState } from 'react';
import Button from './Button';
import Callout from './Callout';
import TimeAgo from './TimeAgo';
import { TOOL_NAMES, cancelDiscards } from '../../data/toolNames';
import { useOptionalHelpPanel } from '../../contexts/HelpPanelContext';
import { useElapsed } from '../../scan/useScanState';
import {
  countOf,
  formatCount,
  formatDuration,
  formatElapsedClock,
  formatExactTime,
  formatPercent,
  formatProgress,
  formatSize,
} from '../../utils/formatters';

function formatDownloadPair(doneBytes, totalBytes) {
  const total = Number(totalBytes);
  const done = Number(doneBytes ?? 0);
  if (!Number.isFinite(total) || total <= 0) return '-';
  if (total >= 1_000_000_000) {
    const d = (Math.max(0, done) / 1_000_000_000).toFixed(1);
    const t = (total / 1_000_000_000).toFixed(1);
    return `${d} of ${t} GB`;
  }
  const d = Math.round(Math.max(0, done) / 1_000_000);
  const t = Math.max(1, Math.round(total / 1_000_000));
  return `${formatCount(d)} of ${formatCount(t)} MB`;
}

function buildSurvivalText(scan, toolKey) {
  const stop = scan?.stop;
  if (stop?.results === 'nothing_stored') return 'Nothing was stored';
  if (stop?.results === 'discarded') return 'Results from this run were discarded';
  if (typeof stop?.keptCount === 'number') {
    const noun = scan?.resultNoun || 'results';
    return `${countOf(stop.keptCount, noun)} kept`;
  }
  if (stop?.results === 'kept') return 'Results found so far are kept';
  if (cancelDiscards(toolKey)) return 'Results from this run were discarded';
  return 'Results found so far are kept';
}

function buildCancelledLine(scan, toolKey) {
  const stop = scan?.stop;
  if (stop?.actor === 'declined') {
    return { text: 'You declined', suffix: 'Nothing ran' };
  }
  if (stop?.actor === 'no_answer') {
    return { text: 'No answer in 10 minutes', suffix: 'Nothing ran' };
  }

  const durText = scan?.durationMs ? formatDuration(scan.durationMs) : null;
  const afterDur = durText && durText !== '-' ? ` after ${durText}` : '';
  let who = '';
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
  } else {
    who = 'Cancelled';
  }

  const survived = buildSurvivalText(scan, toolKey);
  return { text: who, suffix: survived, showTimeAgo: !stop && !afterDur && Boolean(scan?.finishedAt) };
}

function DetailsWell({ scan, detail }) {
  const facts = [];
  if (scan?.runId) facts.push({ label: 'Run ID', value: String(scan.runId) });
  if (scan?.startedAt) facts.push({ label: 'Started', value: formatExactTime(scan.startedAt) });
  if (scan?.error?.command) facts.push({ label: 'Command', value: String(scan.error.command) });
  if (scan?.error?.exitCode !== undefined && scan?.error?.exitCode !== null) {
    facts.push({ label: 'Exit code', value: String(scan.error.exitCode) });
  }

  return (
    <div className="af-well">
      {facts.length > 0 && (
        <dl className="af-well-facts">
          {facts.map((f) => (
            <React.Fragment key={f.label}>
              <dt>{f.label}</dt>
              <dd>{f.value}</dd>
            </React.Fragment>
          ))}
        </dl>
      )}
      {detail && <div>{detail}</div>}
    </div>
  );
}

/**
 * Single 13px status/progress strip + optional 4px bar (BUILD-SPEC 2.6).
 * The only place on a card where live progress, failures, setup reasons, and Cancel appear.
 */
export default function RunStrip({
  scan = null,
  toolKey = null,
  variant = 'card',
  name = '',
  idleText = 'Not run yet',
  disabledReason = null,
  turnedOff = null,
  canTurnOn = true,
  onTurnOn = null,
  install = null,
  approval = null,
  deprecation = null,
  onCancel = null,
  extraRunning = null,
  hideCancel = false,
  className = '',
}) {
  const [detailsOpen, setDetailsOpen] = useState(false);
  const helpPanel = useOptionalHelpPanel();
  const elapsedMs = useElapsed(scan);
  const effectiveToolKey = toolKey || scan?.toolKey || '';
  const toolRecord = TOOL_NAMES[effectiveToolKey] || null;
  const displayName = name || scan?.name || toolRecord?.name || 'Scan';
  const status = scan?.status || 'not_run';

  const deprecationRow = deprecation ? (
    <div className="af-run-note is-warning">
      <span>Deprecated: use {deprecation.replacement} instead.</span>
      {deprecation.onSwitch && (
        <Button tier="link" size="sm" onClick={deprecation.onSwitch}>
          Switch
        </Button>
      )}
    </div>
  ) : null;

  // 1. Turned off state (2.4.8, 2.6)
  if (turnedOff) {
    const scopeLine =
      turnedOff === 'everywhere'
        ? 'Turned off for every target.'
        : 'Turned off for this target.';
    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <div className="af-run-line">
          <span>{scopeLine}</span>
          {canTurnOn && onTurnOn && (
            <Button tier="link" size="sm" onClick={onTurnOn}>
              Turn on
            </Button>
          )}
        </div>
      </div>
    );
  }

  // 2. Contribution install states (Not installed / Downloading, 2.4.4, 2.6)
  if (install?.state === 'missing') {
    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <div className="af-run-line">
          <span>Tool image not downloaded ({formatSize(install.sizeBytes)}).</span>
        </div>
      </div>
    );
  }
  if (install?.state === 'downloading') {
    const pct = formatPercent(install.doneBytes || 0, install.sizeBytes || 0) ?? 0;
    const text = `Downloading image ${formatDownloadPair(install.doneBytes, install.sizeBytes)}`;
    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <div className="af-run-line">
          <span>{text}</span>
          {!hideCancel && install.onCancel && (
            <Button
              tier="link"
              size="sm"
              className="af-run-cancel"
              onClick={install.onCancel}
            >
              Cancel
            </Button>
          )}
        </div>
        <div
          className="af-bar"
          role="progressbar"
          aria-label={`${displayName} image download progress`}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={pct}
          aria-valuetext={text}
        >
          <span style={{ width: `${pct}%` }} />
        </div>
      </div>
    );
  }

  // 3. Approval gate (Waiting for your OK, 2.4.4, 2.6)
  if (approval) {
    const starter = approval.startedBy === 'auto-scan' ? 'Auto scan' : 'AI agent';
    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <div className="af-run-line">
          <span>Waiting for your OK. Started by {starter}.</span>
          <span className="af-run-approval-actions">
            <Button tier="primary" size="sm" onClick={approval.onApprove}>
              Approve
            </Button>
            <Button tier="secondary" size="sm" onClick={approval.onDecline}>
              Decline
            </Button>
          </span>
        </div>
        {approval.reachLine && <div className="af-run-reach">{approval.reachLine}</div>}
      </div>
    );
  }

  // 4. Start failed (POST rejected, 2.6)
  if (scan?.startError) {
    const errSummary = scan.startError.summary || `${displayName} didn't start.`;
    const errDetail = scan.startError.detail || null;
    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <Callout tone="danger" compact>
          <span>Couldn&apos;t start: {errSummary}</span>
          {errDetail && (
            <>
              {' '}
              <Button
                tier="link"
                size="sm"
                aria-expanded={detailsOpen}
                onClick={() => setDetailsOpen((v) => !v)}
              >
                {detailsOpen ? 'Hide details' : 'View details'}
              </Button>
            </>
          )}
        </Callout>
        {detailsOpen && errDetail && <DetailsWell scan={scan} detail={errDetail} />}
      </div>
    );
  }

  // 5. Queued (or queued behind current Auto scan step)
  if (status === 'queued' || (!scan?.isLive && scan?.queuedBehind)) {
    const queueLine = scan?.queuedBehind
      ? `Waiting for ${scan.queuedBehind} to finish`
      : scan?.phase || 'Queued';
    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <div className="af-run-line">
          <span>{queueLine}</span>
        </div>
      </div>
    );
  }

  // 6. Running
  if (status === 'running') {
    const progress = scan?.progress || null;
    const hasTotal = Boolean(progress && typeof progress.total === 'number' && progress.total > 0);
    const hasFound = Boolean(progress && typeof progress.found === 'number' && progress.found >= 0);
    const pct = hasTotal ? (formatPercent(progress.done, progress.total) ?? 0) : null;
    const progressKind = toolRecord?.progress?.kind || 'none';

    let leadText = '';
    if (hasTotal && progress.step) {
      // A scan of several steps counts from 0 in each of them. Without the step that looks like a restart.
      leadText = `${progress.step} \u00b7 ${formatCount(progress.done)} of ${formatCount(progress.total)} done`;
    } else if (hasTotal) {
      leadText = formatProgress(progress);
    } else if (hasFound) {
      leadText = `${formatCount(progress.found)} found so far`;
    } else if (scan?.phase) {
      leadText = scan.phase;
    } else if (progressKind === 'none') {
      leadText = 'Results appear when it finishes';
    } else {
      leadText = 'Running';
    }

    const canShowCancel = !hideCancel && Boolean(onCancel) && Boolean(scan?.canCancel);
    const stepClock = variant === 'step' && elapsedMs !== null ? formatElapsedClock(elapsedMs) : null;

    const barAriaLabel = hasTotal
      ? `${displayName} progress`
      : progressKind === 'none' && !hasFound
        ? `${displayName} progress, no count until it finishes`
        : `${displayName} progress, no total known`;

    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <div className="af-run-line">
          <span>{leadText}</span>
          {scan?.currentItem && (
            <>
              <span className="af-sep" aria-hidden="true" />
              <span className="af-run-item" title={scan.currentItem}>
                {scan.currentItem}
              </span>
            </>
          )}
          {typeof scan?.newCount === 'number' && scan.newCount > 0 && (
            <>
              <span className="af-sep" aria-hidden="true" />
              <span>{formatCount(scan.newCount)} new</span>
            </>
          )}
          {scan?.partOfAutoScan && (
            <>
              <span className="af-sep" aria-hidden="true" />
              <span>Part of Auto scan</span>
            </>
          )}
          {stepClock && (
            <>
              <span className="af-sep" aria-hidden="true" />
              <span className="af-tabular">{stepClock}</span>
            </>
          )}
          {extraRunning}
          {canShowCancel && (
            <Button
              tier="link"
              size="sm"
              className="af-run-cancel"
              aria-label={`Cancel ${displayName}`}
              onClick={onCancel}
            >
              Cancel
            </Button>
          )}
        </div>

        {hasTotal ? (
          <div
            className="af-bar"
            role="progressbar"
            aria-label={barAriaLabel}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={pct}
            aria-valuetext={leadText}
          >
            <span style={{ width: `${pct}%` }} />
          </div>
        ) : (
          <div
            className="af-bar is-indeterminate"
            role="progressbar"
            aria-label={barAriaLabel}
            aria-valuetext="Running, no total known yet"
          >
            <span />
          </div>
        )}
      </div>
    );
  }

  // 7. Cancelling (still neutral bar, no Cancel link)
  if (status === 'cancelling') {
    const inv = toolRecord?.invocation || 'cli';
    const stoppingWhat = inv === 'cli' ? 'Stopping the container.' : 'Stopping the scan.';
    const resultFate = cancelDiscards(effectiveToolKey)
      ? 'Results from this run will be discarded.'
      : 'Results found so far are kept.';
    const progress = scan?.progress;
    const pct =
      progress && typeof progress.total === 'number' && progress.total > 0
        ? (formatPercent(progress.done, progress.total) ?? 30)
        : 30;

    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <div className="af-run-line">
          <span>
            {stoppingWhat} {resultFate}
          </span>
        </div>
        <div
          className="af-bar is-cancelling"
          role="progressbar"
          aria-label={`${displayName} progress, stopping`}
          aria-valuetext="Stopping"
        >
          <span style={{ width: `${pct}%` }} />
        </div>
      </div>
    );
  }

  // 8. Paused (Auto scan / Global scans)
  if (status === 'paused') {
    const progress = scan?.progress;
    const pct =
      progress && typeof progress.total === 'number' && progress.total > 0
        ? (formatPercent(progress.done, progress.total) ?? 30)
        : 30;
    const text = scan?.phase || 'Paused';
    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <div className="af-run-line">
          <span>{text}</span>
        </div>
        <div
          className="af-bar is-paused"
          role="progressbar"
          aria-label={`${displayName} progress, paused`}
          aria-valuetext={text}
        >
          <span style={{ width: `${pct}%` }} />
        </div>
      </div>
    );
  }

  // 9. Completed
  if (status === 'completed') {
    const dur = scan?.durationMs ? formatDuration(scan.durationMs) : null;
    const showDur = dur && dur !== '-';
    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <div className="af-run-line">
          <span>Completed</span>
          {showDur && (
            <>
              <span className="af-sep" aria-hidden="true" />
              <span>{dur}</span>
            </>
          )}
          {scan?.finishedAt && (
            <>
              <span className="af-sep" aria-hidden="true" />
              <TimeAgo value={scan.finishedAt} />
            </>
          )}
        </div>
      </div>
    );
  }

  // 10. Partial
  if (status === 'partial') {
    const reason = (scan?.partialReason || 'some passes failed').replace(/\.$/, '');
    const detail = scan?.error?.detail || null;
    const hasDetails = Boolean(detail || scan?.runId);
    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <Callout tone="warning" compact>
          <span>{scan?.statusLabel || 'Partial data'}: {reason}.</span>
          {hasDetails && (
            <>
              {' '}
              <Button
                tier="link"
                size="sm"
                aria-expanded={detailsOpen}
                onClick={() => setDetailsOpen((v) => !v)}
              >
                {detailsOpen ? 'Hide details' : 'View details'}
              </Button>
            </>
          )}
        </Callout>
        {detailsOpen && hasDetails && <DetailsWell scan={scan} detail={detail} />}
      </div>
    );
  }

  // 11. Cancelled
  if (status === 'cancelled') {
    const info = buildCancelledLine(scan, effectiveToolKey);
    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <div className="af-run-line">
          <span>{info.text}</span>
          {info.showTimeAgo ? (
            <>
              <span className="af-sep" aria-hidden="true" />
              <TimeAgo value={scan.finishedAt} />
            </>
          ) : info.suffix ? (
            <>
              <span className="af-sep" aria-hidden="true" />
              <span>{info.suffix}</span>
            </>
          ) : null}
        </div>
      </div>
    );
  }

  // 12. Failed (including Unrecognized status)
  if (status === 'failed') {
    const isUnrecognized = Boolean(scan?.unrecognized);
    const summary = isUnrecognized
      ? `Unrecognized status "${scan.unrecognized}" from ${displayName}.`
      : (scan?.error?.summary || `${displayName} stopped with an error.`);
    const detail = isUnrecognized
      ? (scan?.error?.detail || `Raw status: ${scan.unrecognized}`)
      : (scan?.error?.detail || null);
    const hasDetails = Boolean(detail || scan?.runId || scan?.startedAt);

    const fixId = scan?.error?.fix || 'scan-generic-error';

    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <Callout tone="danger" compact>
          <span>{summary}</span>
          {hasDetails && (
            <>
              {' '}
              <Button
                tier="link"
                size="sm"
                aria-expanded={detailsOpen}
                onClick={() => setDetailsOpen((v) => !v)}
              >
                {detailsOpen ? 'Hide details' : 'View details'}
              </Button>
            </>
          )}
          {helpPanel && (
            <>
              {' '}
              <Button
                tier="secondary"
                size="sm"
                onClick={() => helpPanel.openErrorFix(fixId, effectiveToolKey)}
              >
                How to fix it
              </Button>
            </>
          )}
        </Callout>
        {detailsOpen && hasDetails && <DetailsWell scan={scan} detail={detail} />}
      </div>
    );
  }

  // 13. Interrupted (plain line, NOT a callout, per BUILD-SPEC 2.6)
  if (status === 'interrupted') {
    const dur = scan?.durationMs ? formatDuration(scan.durationMs) : null;
    const lead =
      dur && dur !== '-'
        ? `Interrupted after ${dur}: the framework restarted`
        : 'Interrupted: the framework restarted while this ran';
    const survived = buildSurvivalText(scan, effectiveToolKey);
    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <div className="af-run-line">
          <span>{lead}</span>
          <span className="af-sep" aria-hidden="true" />
          <span>{survived}</span>
        </div>
      </div>
    );
  }

  // 14. Not run (with optional disabledReason + fix link)
  if (disabledReason) {
    const reasonText = typeof disabledReason === 'string' ? disabledReason : disabledReason.text;
    const reasonLink = typeof disabledReason === 'object' ? disabledReason.link : null;
    const reasonSetup = typeof disabledReason === 'object' && Boolean(disabledReason.setup);
    return (
      <div className={`af-run af-run--${variant} ${className}`.trim()}>
        {deprecationRow}
        <div className="af-run-line">
          <span>{reasonText}</span>
          {reasonLink && (
            <Button
              tier="link"
              size="sm"
              className={reasonSetup ? 'af-setup-link' : ''}
              onClick={reasonLink.onClick}
            >
              {reasonLink.label}
            </Button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className={`af-run af-run--${variant} ${className}`.trim()}>
      {deprecationRow}
      <div className="af-run-line">
        <span>{idleText}</span>
      </div>
    </div>
  );
}
