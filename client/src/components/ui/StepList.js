import React, { useState } from 'react';
import Button from './Button';
import InlineConfirm from './InlineConfirm';
import OverflowMenu from './OverflowMenu';
import { ProgressRing } from './ProgressPrimitives';
import RunStrip from './RunStrip';
import { busyLabelFor } from './ActionBar';
import { toolName } from '../../data/toolNames';
import { getStepText } from '../../data/lessonText';
import { useLessonStepContext } from '../../contexts/LessonStepContext';
import {
  formatFreshDate,
  formatFreshStepBadge,
  isAtLeast24HoursAgo,
} from '../../utils/freshDates';

function deriveStepState(step) {
  if (step.state) return step.state;
  const s = step.scan?.status;
  if (step.action?.disabled && step.disabledReason) return 'disabled';
  if (s === 'running' || s === 'queued' || s === 'cancelling' || s === 'paused') return 'current';
  if (s === 'failed') return 'failed';
  if (s === 'completed' || s === 'partial') return 'done';
  return 'idle';
}

const STEP_KEY_ALIAS_TO_SLUG = {
  'consolidate-network-ranges': 'consolidate',
  'consolidate-company-domains': 'consolidate',
  'consolidate-attack-surface': 'consolidate',
  'consolidate-endpoints': 'consolidate',
  'consolidate-attack-vectors': 'consolidate',
  consolidate: 'consolidate',
};

function resolveLessonStepFor(step, lessonCtx) {
  if (!lessonCtx?.active || !step) return { stepKey: null, stepProg: null };
  if (step.optional) return { stepKey: null, stepProg: null };
  const prefix = `${lessonCtx.workflowKey}/${lessonCtx.sectionId}/`;
  const candidates = [];
  if (step.key) {
    if (String(step.key).includes('/')) candidates.push(step.key);
    candidates.push(prefix + step.key);
    if (STEP_KEY_ALIAS_TO_SLUG[step.key]) {
      candidates.push(prefix + STEP_KEY_ALIAS_TO_SLUG[step.key]);
    }
  }
  if (step.toolKey) {
    candidates.push(prefix + step.toolKey);
  }
  for (const cand of candidates) {
    if (lessonCtx.stepsByKey?.has(cand)) {
      return { stepKey: cand, stepProg: lessonCtx.stepsByKey.get(cand) };
    }
  }
  return { stepKey: null, stepProg: null };
}

function hasPositiveCountInMeta(meta) {
  if (!meta || typeof meta !== 'string') return false;
  const match = meta.match(/\b(\d[\d,]*)\b/);
  if (!match) return false;
  return Number(match[1].replace(/,/g, '')) > 0;
}

/**
 * Pipeline & branching step list.
 * Inside a lesson (LessonStepContext active), renders each inner step directly as a unified
 * lesson step row with server completion, Skip/Bring back, Mark as done (hand steps), and
 * preserved Run again / Cancel / error / view controls.
 */
export default function StepList({
  steps = [],
  variant = 'linear',
  name = '',
  className = '',
}) {
  const [expandedDone, setExpandedDone] = useState(false);
  const lessonCtx = useLessonStepContext();

  if (!Array.isArray(steps) || steps.length === 0) return null;

  if (lessonCtx?.active) {
    let lastNum = 0;
    return (
      <ol
        className={`af-steps af-steps--lesson ${className}`.trim()}
        aria-label={name ? `${name} steps` : undefined}
      >
        {steps.map((step, idx) => {
          const { stepKey, stepProg } = resolveLessonStepFor(step, lessonCtx);
          const stepText = stepKey ? getStepText(stepKey) : null;
          const isLive = Boolean(step.scan?.isLive);
          const busy = Boolean(step.action?.busy ?? step.scan?.isBusy);
          const fallbackState = deriveStepState(step);

          const isDone = stepProg ? stepProg.state === 'done' : fallbackState === 'done';
          const isSkipped = stepProg?.state === 'skipped';
          const isNothing = stepProg?.state === 'nothing';
          const isHand = stepProg?.type === 'hand';
          const isNext = Boolean(
            stepKey && lessonCtx.nextStepKey === stepKey && !isDone && !isSkipped && !isNothing && !isLive
          );
          const isMuted = isSkipped || isNothing;
          const againLabel = isDone && !isLive ? step.action?.againLabel : null;
          const isRunning = isLive && step.scan?.status !== 'paused';

          const actionLabel = step.action?.label || '';
          const actionBusyLabel = step.action?.busyLabel || busyLabelFor(actionLabel);
          const cancelActions = step.cancelActions || null;
          const canCancelStep = isLive && Boolean(step.scan?.canCancel) && Boolean(cancelActions);
          const showRunStrip =
            (isLive && !step.hideRunStripWhenLive) ||
            step.scan?.status === 'failed' ||
            step.scan?.status === 'partial' ||
            Boolean(step.scan?.startError) ||
            (fallbackState === 'disabled' && Boolean(step.disabledReason));

          let displayNum = null;
          if (!step.optional) {
            if (stepProg?.displayNum) {
              displayNum = stepProg.displayNum;
              lastNum = displayNum;
            } else {
              lastNum += 1;
              displayNum = lastNum;
            }
          }
          const resultFound = hasPositiveCountInMeta(step.meta);
          const stepFresh = stepKey ? lessonCtx.assetChanges?.steps?.[stepKey] : null;
          const ranInFreshRound = Boolean(stepFresh) && !isLive;
          const freshHits = (Number(stepFresh?.new) || 0) + (Number(stepFresh?.back) || 0);
          const isStaleDone =
            isDone &&
            !isLive &&
            !ranInFreshRound &&
            Boolean(stepProg?.at) &&
            isAtLeast24HoursAgo(stepProg.at);

          let lineText = '';
          if (isSkipped) {
            lineText = "Skipped. It doesn't count against you.";
          } else if (isNothing) {
            lineText = 'Nothing to test here.';
          } else if (isLive && step.hideRunStripWhenLive) {
            lineText = 'Running...';
          } else if (isDone && ranInFreshRound) {
            lineText = step.meta ? `Just now. ${step.meta}.` : 'Just now.';
          } else if (isStaleDone) {
            const whenStr = formatFreshDate(stepProg.at);
            lineText = step.meta ? `Last run ${whenStr}. ${step.meta}.` : `Last run ${whenStr}.`;
          } else if (isDone && step.meta) {
            lineText = step.meta;
          } else if (step.optional) {
            lineText = `Optional. ${step.meta || ''}`.trim();
          } else {
            lineText = stepText?.line || step.meta || '';
          }

          const menuItems = [];
          if (isDone && !isLive && !isHand && !isStaleDone && !againLabel && step.action && !step.action.disabled) {
            menuItems.push({
              id: 'run-again',
              label: 'Run again',
              onClick: step.action.onClick,
            });
          }
          if (isDone && isHand && stepKey) {
            menuItems.push({
              id: 'undo-done',
              label: 'Mark not done',
              onClick: () => lessonCtx.setMark(stepKey, ''),
            });
          }

          return (
            <li
              key={step.key || idx}
              className={`af-lesson-step-row${isMuted ? ' is-muted' : ''}`}
              aria-current={isNext || isLive ? 'step' : undefined}
            >
              <div className="af-lesson-step-mainline">
                {isRunning ? (
                  <ProgressRing state="running" size={32} label="Running" />
                ) : isDone && !isLive ? (
                  <ProgressRing percent={100} state="done" size={32} label="Done" />
                ) : isMuted || step.optional ? (
                  <span
                    className="af-lesson-step-badge is-muted"
                    aria-label={isSkipped ? 'Skipped' : isNothing ? 'Nothing to do' : 'Optional'}
                  >
                    -
                  </span>
                ) : (
                  <span className={`af-lesson-step-badge${isNext || isLive ? ' is-next' : ''}`}>
                    {displayNum}
                  </span>
                )}

                <div className="af-lesson-step-copy">
                  <div className="af-lesson-step-title-row">
                    <span className="af-lesson-step-title">{step.name}</span>
                  </div>
                  {showRunStrip ? (
                    <RunStrip
                      scan={step.scan}
                      toolKey={step.toolKey}
                      variant="step"
                      name={step.name}
                      disabledReason={fallbackState === 'disabled' ? step.disabledReason : null}
                      hideCancel
                    />
                  ) : (
                    lineText && <p className="af-lesson-step-line">{lineText}</p>
                  )}
                  {isDone && !isLive && resultFound && stepText?.look && (
                    <p className="af-lesson-step-look">
                      <b>Look at:</b> {stepText.look}
                    </p>
                  )}
                </div>

                <div className="af-lesson-step-actions">
                  {ranInFreshRound && (
                    freshHits > 0 ? (
                      <span className="af-fresh-note">
                        {formatFreshStepBadge(stepFresh.new || 0, stepFresh.back || 0)}
                      </span>
                    ) : (
                      <span className="af-fresh-note">Nothing new</span>
                    )
                  )}

                  {stepKey && !isDone && !isLive && !isNothing && !stepProg?.required && (
                    <Button
                      tier="link"
                      size="sm"
                      onClick={() => lessonCtx.setMark(stepKey, isSkipped ? '' : 'skipped')}
                    >
                      {isSkipped ? 'Bring it back' : 'Skip'}
                    </Button>
                  )}

                  {!isSkipped && !step.hideAction && step.action && (!isDone || isHand || isStaleDone || againLabel) && (
                    <Button
                      tier={!isHand && isNext ? 'primary' : 'secondary'}
                      size="md"
                      busy={busy}
                      busyLabel={actionBusyLabel}
                      disabled={Boolean(step.action.disabled)}
                      title={step.action.title}
                      onClick={step.action.onClick}
                    >
                      {againLabel || (isStaleDone ? (isHand ? 'Do it again' : 'Run again') : actionLabel)}
                    </Button>
                  )}

                  {isHand && stepKey && (!isDone || isStaleDone) && !isSkipped && (
                    <Button
                      tier={isNext && !isDone ? 'primary' : 'secondary'}
                      size="md"
                      onClick={() => lessonCtx.setMark(stepKey, 'done')}
                    >
                      Mark as done
                    </Button>
                  )}

                  {step.view && (
                    <Button
                      tier="secondary"
                      size="md"
                      disabled={Boolean(step.view.disabled)}
                      title={step.view.title}
                      onClick={step.view.onClick}
                      {...(step.view.props || {})}
                    >
                      {step.view.label}
                    </Button>
                  )}

                  {canCancelStep && (
                    <Button
                      tier="link"
                      size="sm"
                      aria-label={`Cancel ${step.name}`}
                      disabled={step.scan.status === 'cancelling'}
                      onClick={() => cancelActions.cancel()}
                    >
                      Cancel
                    </Button>
                  )}

                  {menuItems.length > 0 && (
                    <OverflowMenu
                      label={`More actions for ${step.name}`}
                      items={menuItems}
                    />
                  )}
                </div>
              </div>

              {step.body && !isSkipped && (
                <div className="af-lesson-step-extra">{step.body}</div>
              )}

              {canCancelStep && cancelActions.confirmCancelOpen && cancelActions.confirmConfig && (
                <InlineConfirm
                  open
                  tone="danger"
                  className="w-100"
                  title={cancelActions.confirmConfig.title}
                  body={cancelActions.confirmConfig.body}
                  confirmLabel={`Cancel ${String(cancelActions.confirmConfig.confirmLabel || 'scan').replace(/^Cancel\s+/i, '')}`}
                  cancelLabel={cancelActions.confirmConfig.cancelLabel || 'Keep running'}
                  pending={cancelActions.cancelling}
                  error={cancelActions.cancelError}
                  onConfirm={cancelActions.confirmCancel}
                  onCancel={cancelActions.dismissConfirm}
                />
              )}
            </li>
          );
        })}
      </ol>
    );
  }

  const isLinear = variant === 'linear';
  const ListTag = isLinear ? 'ol' : 'ul';

  if (typeof process !== 'undefined' && process.env?.NODE_ENV !== 'production') {
    const primaryCount = steps.filter((s) => s.action?.tier === 'primary').length;
    if (primaryCount > 1) {
      console.warn(`StepList(${name}): ${primaryCount} primary step buttons (max 1 per card).`);
    }
  }

  const annotated = steps.map((step, idx) => ({
    step,
    index: idx + 1,
    state: deriveStepState(step),
  }));

  const shouldCollapseDone = isLinear && steps.length > 4 && !expandedDone;
  const hiddenDone = shouldCollapseDone
    ? annotated.filter((item) => item.state === 'done')
    : [];
  const visibleItems = shouldCollapseDone
    ? annotated.filter((item) => item.state !== 'done')
    : annotated;

  return (
    <ListTag className={`af-steps ${className}`.trim()} aria-label={name ? `${name} steps` : undefined}>
      {hiddenDone.length > 0 && (
        <li className="af-step-collapse-row">
          <Button
            tier="link"
            size="sm"
            aria-expanded="false"
            onClick={() => setExpandedDone(true)}
          >
            {hiddenDone.length} more {hiddenDone.length === 1 ? 'step' : 'steps'} done
          </Button>
        </li>
      )}

      {visibleItems.map(({ step, index, state }) => {
        const isLive = Boolean(step.scan?.isLive);
        const busy = Boolean(step.action?.busy ?? step.scan?.isBusy);
        const actionLabel = step.action?.label || '';
        const actionBusyLabel = step.action?.busyLabel || busyLabelFor(actionLabel);

        const metaPrefixParts = [];
        if (step.optional) metaPrefixParts.push('Optional.');
        if (step.toolKey) metaPrefixParts.push(toolName(step.toolKey));

        let idleMetaText = '';
        if (state === 'disabled' && step.disabledReason) {
          idleMetaText =
            typeof step.disabledReason === 'string'
              ? step.disabledReason
              : step.disabledReason.text || '';
        } else {
          const joined = [
            ...metaPrefixParts,
            step.meta || '',
          ].filter(Boolean);
          idleMetaText = joined.join(' \u00b7 ');
        }

        const cancelActions = step.cancelActions || null;
        const canCancelStep = isLive && Boolean(step.scan?.canCancel) && Boolean(cancelActions);

        return (
          <li
            key={step.key || index}
            className="af-step"
            aria-current={state === 'current' ? 'step' : undefined}
          >
            {isLinear && (
              <span
                className={`af-step-n${
                  state === 'done'
                    ? ' is-done'
                    : state === 'current'
                      ? ' is-now'
                      : state === 'failed'
                        ? ' is-failed'
                        : ''
                }`}
              >
                {state === 'done' ? (
                  <>
                    <i className="bi bi-check-lg" aria-hidden="true" />
                    <span className="visually-hidden">Done</span>
                  </>
                ) : state === 'failed' ? (
                  <>
                    <i className="bi bi-exclamation-lg" aria-hidden="true" />
                    <span className="visually-hidden">Failed</span>
                  </>
                ) : (
                  index
                )}
              </span>
            )}

            <div className="af-step-main">
              <div className="af-step-name">{step.name}</div>
              {isLive || step.scan?.status === 'failed' || step.scan?.status === 'partial' || step.scan?.startError ? (
                <RunStrip
                  scan={step.scan}
                  toolKey={step.toolKey}
                  variant="step"
                  name={step.name}
                  hideCancel
                />
              ) : (
                idleMetaText && <div className="af-step-meta">{idleMetaText}</div>
              )}
            </div>

            <div className="af-step-actions">
              {!step.hideAction && step.action && (
                <Button
                  tier={step.action.tier === 'primary' ? 'primary' : 'secondary'}
                  size="sm"
                  busy={busy}
                  busyLabel={actionBusyLabel}
                  disabled={Boolean(step.action.disabled)}
                  title={step.action.title}
                  onClick={step.action.onClick}
                >
                  {actionLabel}
                </Button>
              )}
              {canCancelStep && (
                <Button
                  tier="link"
                  size="sm"
                  aria-label={`Cancel ${step.name}`}
                  disabled={step.scan.status === 'cancelling'}
                  onClick={() => cancelActions.cancel()}
                >
                  Cancel
                </Button>
              )}
              {step.view && (
                <Button
                  tier="link"
                  size="sm"
                  disabled={Boolean(step.view.disabled)}
                  title={step.view.title}
                  onClick={step.view.onClick}
                  {...(step.view.props || {})}
                >
                  {step.view.label}
                </Button>
              )}
            </div>
            {step.body && <div className="w-100">{step.body}</div>}
            {canCancelStep && cancelActions.confirmCancelOpen && cancelActions.confirmConfig && (
              <InlineConfirm
                open
                tone="danger"
                className="w-100"
                title={cancelActions.confirmConfig.title}
                body={cancelActions.confirmConfig.body}
                confirmLabel={`Cancel ${String(cancelActions.confirmConfig.confirmLabel || 'scan').replace(/^Cancel\s+/i, '')}`}
                cancelLabel={cancelActions.confirmConfig.cancelLabel || 'Keep running'}
                pending={cancelActions.cancelling}
                error={cancelActions.cancelError}
                onConfirm={cancelActions.confirmCancel}
                onCancel={cancelActions.dismissConfirm}
              />
            )}
          </li>
        );
      })}
    </ListTag>
  );
}
