import React, { useMemo } from 'react';
import { Button } from '../components/ui';
import { useOptionalHelpPanel } from '../contexts/HelpPanelContext';
import { useSectionScanSummary } from '../scan/useScanState';
import { formatCount } from '../utils/formatters';
import { displayIndex, parentSection, sectionSummaryParts } from '../workspace/sections/derive';
import CopyText from './CopyText';

/**
 * House pane head for Overview and section panes (BUILD-SPEC 1.9).
 * The Help button opens the persistent right-hand Help panel (Board 8).
 */
export default function SectionHeader({
  section = null,
  workflow,
  ws = {},
  title = '',
  lead = '',
  actions = null,
  isOverview = false,
  needsSetupKeys = null,
  chosenSetupKeys = null,
  isTurnedOff = null,
}) {
  const wfKey = workflow?.workflow || section?.workflow || '';
  const targetLabel = ws?.activeTarget?.scope_target || '';
  const helpPanel = useOptionalHelpPanel();
  const helpOpen = Boolean(helpPanel?.open);

  const extraBusyCount = useMemo(() => {
    if (!section || isOverview) return 0;
    let count = 0;
    for (const job of section.jobs || []) {
      if (typeof job.busy === 'function') {
        const targetSec = typeof job.sectionFor === 'function' ? job.sectionFor(ws) : section.id;
        if (targetSec === section.id && job.busy(ws)) {
          count += 1;
        }
      }
    }
    return count;
  }, [section, isOverview, ws]);

  const sectionKey = !isOverview && section ? `${wfKey}/${section.id}` : '';
  const scanSummary = useSectionScanSummary(sectionKey, {
    extraBusyCount,
    isTurnedOff: isTurnedOff || ws?.isTurnedOff || null,
    needsSetupKeys: needsSetupKeys || ws?.needsSetupTools || null,
    chosenSetupKeys,
    leftOut: section?.offTools || null,
  });

  const idx = !isOverview && section && workflow ? displayIndex(section, workflow) : '';
  const parent = !isOverview && section && workflow ? parentSection(section, workflow) : null;
  const headingText = isOverview ? (title || 'Overview') : (section?.title || title);
  const summaryText = isOverview ? lead : (section?.summary || lead);
  const summaryCountText = !isOverview && typeof section?.summaryCount === 'function'
    ? section.summaryCount(ws)
    : null;

  const resolvedActions = useMemo(() => {
    if (Array.isArray(actions)) return actions;
    if (!isOverview && typeof section?.actions === 'function') {
      return section.actions(ws) || [];
    }
    return [];
  }, [actions, isOverview, section, ws]);

  const hasJobs = !isOverview && section && Array.isArray(section.jobs) && section.jobs.length > 0;
  const showCountLine = !isOverview && section && (
    hasJobs ||
    section.id === 'consolidate-round-2' ||
    section.id === 'consolidate-round-3'
  );

  const countParts = showCountLine ? sectionSummaryParts(section, scanSummary) : [];
  const eligibleVectors = !isOverview && typeof section?.eligibleVectorsCount === 'function'
    ? section.eligibleVectorsCount(ws)
    : null;
  const attackVectorsSection = workflow?.sections?.find((s) => s.id === 'attack-vectors');

  const showHelpButton = !isOverview && Boolean(section) && Boolean(helpPanel);

  return (
    <div className="af-sec-head-wrap">
      <header className="af-sec-head">
        <div className="af-sec-title">
          {parent && (
            <div className="af-sec-parent-crumb">
              <span>Part of </span>
              <a className="af-inline-link" href={`#/${wfKey}/${parent.id}`}>
                {parent.title}
              </a>
            </div>
          )}
          <h1 id="af-section-title" tabIndex={-1}>
            {idx && (
              <span className="af-rail-idx af-sec-idx" aria-hidden="true">
                {idx}
              </span>
            )}
            <span>{headingText}</span>
          </h1>

          {summaryText && (
            <p className="af-sec-lead">
              <CopyText
                text={summaryText}
                workflow={wfKey}
                workflowDef={workflow}
                target={targetLabel}
              />
              {summaryCountText ? ` \u00b7 ${summaryCountText}` : null}
            </p>
          )}

          {showCountLine && countParts.length > 0 && (
            <p className="af-sec-counts">
              <span>
                {countParts.join(' \u00b7 ')}
                {section.kind === 'attack' && typeof eligibleVectors === 'number' && (
                  <>
                    {' \u00b7 '}
                    {formatCount(eligibleVectors)} eligible attack vectors from{' '}
                    <a className="af-inline-link" href="#/url/attack-vectors">
                      {attackVectorsSection?.title || 'Consolidate attack vectors'}
                    </a>
                  </>
                )}
              </span>
              {wfKey === 'wildcard' && (
                <span className="af-sec-order-hint">Card order is the Auto scan order.</span>
              )}
            </p>
          )}
        </div>

        {(resolvedActions.length > 0 || showHelpButton) && (
          <div className="af-sec-actions">
            {resolvedActions.map((act, idxAct) => (
              <Button
                key={act.key || act.label || idxAct}
                tier="secondary"
                size="md"
                onClick={act.onClick}
                disabled={Boolean(act.disabled)}
              >
                {act.label}
              </Button>
            ))}
            {showHelpButton && (
              <Button
                tier="secondary"
                size="md"
                aria-pressed={helpOpen}
                onClick={() => helpPanel.toggleHelp()}
              >
                <i className="bi bi-question-circle" aria-hidden="true" />
                <span>{helpOpen ? 'Hide help' : 'Help'}</span>
              </Button>
            )}
          </div>
        )}
      </header>
    </div>
  );
}
