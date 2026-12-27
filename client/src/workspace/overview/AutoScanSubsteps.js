import React from 'react';
import { AUTO_SCAN_STEP_TOOL } from '../../utils/autoScanConstants';

export const AUTO_SCAN_STATE_WORDS = {
  done: 'Done',
  partial: 'Partial',
  failed: 'Failed',
  current: 'Running',
  skipped: 'Skipped',
  not_reached: 'Not reached',
  included: 'Included',
};

/** The steps of one Auto scan section with their state, for the Overview panel and the history. */
export default function AutoScanSubsteps({ steps, waitingWord = 'Queued' }) {
  return (
    <ol className="af-autoscan-substeps">
      {steps.map((step, sIdx) => (
        <li key={step.key} className={`af-autoscan-substep is-${step.state}`}>
          <span className={`af-step-circle is-${step.state}`}>
            {step.state === 'done' || step.state === 'included' ? (
              <i className="bi bi-check" aria-hidden="true" />
            ) : step.state === 'failed' ? (
              <i className="bi bi-x" aria-hidden="true" />
            ) : (
              <span aria-hidden="true">{sIdx + 1}</span>
            )}
          </span>
          <div className="af-autoscan-step-main">
            <span className="af-autoscan-substep-name">
              {AUTO_SCAN_STEP_TOOL[step.key] || step.label || step.key}
            </span>
            <span className="af-autoscan-step-meta">
              {step.skipText || step.failText || AUTO_SCAN_STATE_WORDS[step.state] || waitingWord}
            </span>
          </div>
        </li>
      ))}
    </ol>
  );
}
