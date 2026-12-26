import React from 'react';
import { displayIndex, orderSections } from '../workspace/sections/derive';

function formatPagerLabel(target, current, workflowDef) {
  if (!target) return '';
  if (target === 'overview') return 'Overview';

  const groups = workflowDef?.groups || [];
  const currentGroup = current && current !== 'overview' ? current.group : null;
  const crossesGroup =
    groups.length > 0 &&
    currentGroup !== null &&
    target.group !== currentGroup;

  if (crossesGroup) {
    const grp = groups.find((g) => g.id === target.group);
    const grpLabel = grp?.label || target.group;
    return `${grpLabel} \u00b7 ${target.title}`;
  }

  const idx = displayIndex(target, workflowDef);
  return idx ? `${idx} ${target.title}` : target.title;
}

/**
 * Previous / next section pager at the bottom of every workspace pane (BUILD-SPEC 1.10).
 */
export default function Pager({ workflow, sectionId = 'overview' }) {
  if (!workflow) return null;
  const wfKey = workflow.workflow;
  const ordered = orderSections(workflow.sections || []);
  const sequence = ['overview', ...ordered];

  const currentIdx = sectionId === 'overview'
    ? 0
    : sequence.findIndex((item) => item !== 'overview' && item.id === sectionId);

  if (currentIdx < 0) return null;

  const current = sequence[currentIdx];
  const prev = currentIdx > 0 ? sequence[currentIdx - 1] : null;
  const next = currentIdx < sequence.length - 1 ? sequence[currentIdx + 1] : null;

  const hrefFor = (item) =>
    item === 'overview' ? `#/${wfKey}/overview` : `#/${wfKey}/${item.id}`;

  return (
    <nav className="af-pager" aria-label="Section pages">
      {prev ? (
        <a
          className="af-ui-btn af-ui-btn--secondary af-ui-btn--md af-pager-link"
          href={hrefFor(prev)}
        >
          <i className="bi bi-chevron-left" aria-hidden="true" />
          <span>{formatPagerLabel(prev, current, workflow)}</span>
        </a>
      ) : (
        <span />
      )}

      {next ? (
        <a
          className="af-ui-btn af-ui-btn--secondary af-ui-btn--md af-pager-link"
          href={hrefFor(next)}
        >
          <span>{formatPagerLabel(next, current, workflow)}</span>
          <i className="bi bi-chevron-right" aria-hidden="true" />
        </a>
      ) : (
        <span />
      )}
    </nav>
  );
}
