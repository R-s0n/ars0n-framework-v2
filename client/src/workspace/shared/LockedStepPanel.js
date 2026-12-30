import React from 'react';
import { Button } from '../../components/ui';
import { useScanStoreContext } from '../../scan/ScanStateProvider';
import { computeLockedStepCopy } from '../sections/locks';

/**
 * Board 2: Replaces tool cards when a step's required data is absent.
 * Keeps SectionHeader and Pager intact, points at the first runnable provider step,
 * and allows a per-visit override ("Show the tools anyway").
 */
export function LockedStepPanel({
  section,
  workflow,
  ws = {},
  sectionLocks = {},
  onOverride,
  hrefForSection = null,
}) {
  const store = useScanStoreContext();
  const targetName = ws?.activeTarget?.scope_target || 'this target';
  const copy = computeLockedStepCopy({
    section,
    workflow,
    targetName,
    targetData: ws?.targetData || null,
    sectionLocks,
    store,
    ws,
  });

  const ctaHref =
    typeof hrefForSection === 'function'
      ? hrefForSection(copy.ctaSectionId)
      : `#/${workflow?.workflow || ''}/${copy.ctaSectionId}`;

  return (
    <section className="af-lockbox-card" aria-label={copy.heading}>
      <div className="af-lockbox">
        <div className="af-lockbox-ico" aria-hidden="true">
          <i className="bi bi-lock" />
        </div>
        <div className="af-lockbox-main">
          <h2 className="af-lockbox-heading">{copy.heading}</h2>
          <p className="af-lockbox-body">{copy.body}</p>
          <div className="af-lockbox-actions">
            <a className="af-btn af-btn--primary af-btn--lg" href={ctaHref}>
              {copy.ctaLabel}
            </a>
            <Button tier="link" size="lg" onClick={onOverride}>
              Show the tools anyway
            </Button>
          </div>
        </div>
      </div>

      {copy.waitingTools.length > 0 && (
        <div className="af-lockbox-tools">
          <div className="af-lockbox-tools-label">Tools in this step</div>
          <div className="af-token-row">
            {copy.waitingTools.map((toolName) => (
              <span key={toolName} className="af-token">
                {toolName}
              </span>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}

/**
 * Unlock notification banner shown when a dependency flips from no to yes while the user
 * is on the target. Never shown on first load.
 */
export function UnlockBanner({
  workflow,
  unlockedIds = [],
  currentSectionId = null,
  onDismiss = null,
  hrefForSection = null,
}) {
  if (!workflow || !Array.isArray(unlockedIds) || unlockedIds.length === 0) return null;
  const visible = unlockedIds
    .filter((id) => id !== currentSectionId)
    .map((id) => (workflow.sections || []).find((s) => s.id === id))
    .filter(Boolean);

  if (visible.length === 0) return null;

  const first = visible[0];
  const href =
    typeof hrefForSection === 'function'
      ? hrefForSection(first.id)
      : `#/${workflow.workflow}/${first.id}`;

  return (
    <div className="af-unlock-banner" role="status" aria-live="polite">
      <div className="af-unlock-banner-copy">
        <i className="bi bi-unlock" aria-hidden="true" />
        <span>
          {`Unlocked: ${first.title}`}
          {visible.length > 1 ? ` (+${visible.length - 1} more)` : ''}
        </span>
      </div>
      <div className="af-unlock-banner-actions">
        <a className="af-btn af-btn--secondary af-btn--sm" href={href}>
          Open it
        </a>
        {typeof onDismiss === 'function' && (
          <Button
            tier="ghost"
            size="sm"
            aria-label={`Dismiss unlocked notice for ${first.title}`}
            onClick={() => onDismiss(first.id)}
          >
            <i className="bi bi-x" aria-hidden="true" />
          </Button>
        )}
      </div>
    </div>
  );
}

export default LockedStepPanel;
