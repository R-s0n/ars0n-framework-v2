import React, { useState } from 'react';
import Button from './Button';
import InlineConfirm from './InlineConfirm';
import RunStrip from './RunStrip';
import { busyLabelFor } from './ActionBar';
import { toolName } from '../../data/toolNames';

function deriveStepState(step) {
  if (step.state) return step.state;
  const s = step.scan?.status;
  if (step.action?.disabled && step.disabledReason) return 'disabled';
  if (s === 'running' || s === 'queued' || s === 'cancelling' || s === 'paused') return 'current';
  if (s === 'failed') return 'failed';
  if (s === 'completed' || s === 'partial') return 'done';
  return 'idle';
}

/**
 * Pipeline & branching step list (BUILD-SPEC 2.7).
 * Linear pipelines render <ol class="af-steps"> with 22px status circles;
 * branching lists render <ul class="af-steps"> without circles.
 * Beyond 4 steps, finished steps collapse into an expandable summary row.
 */
export default function StepList({
  steps = [],
  variant = 'linear',
  name = '',
  className = '',
}) {
  const [expandedDone, setExpandedDone] = useState(false);

  if (!Array.isArray(steps) || steps.length === 0) return null;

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
          idleMetaText = step.disabledReason;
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
              {step.action && (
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
