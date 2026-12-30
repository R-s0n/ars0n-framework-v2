import React, { useMemo } from 'react';
import { Button, ProgressRing } from '../components/ui';
import { useOptionalHelpPanel } from '../contexts/HelpPanelContext';
import { useSectionScanSummary } from '../scan/useScanState';
import { getLessonText } from '../data/lessonText';
import { formatCount } from '../utils/formatters';
import { displayIndex, parentSection, sectionSummaryParts } from '../workspace/sections/derive';
import CopyText from './CopyText';

function workflowTitleLabel(wfKey) {
  if (wfKey === 'company') return 'Company workflow';
  if (wfKey === 'wildcard') return 'Wildcard workflow';
  if (wfKey === 'url') return 'URL workflow';
  return 'Workflow';
}

/**
 * House pane head for Overview and lesson panes (BUILD.md section 5).
 * Shows workflow/lesson breadcrumb, title, plain "why it matters" copy,
 * right-hand 64px progress ring + step count, and the Help toggle button.
 */
export default function SectionHeader({
  section = null,
  workflow,
  ws = {},
  title = '',
  lead = '',
  actions = null,
  isOverview = false,
  lessonProgress = null,
  needsSetupKeys = null,
  chosenSetupKeys = null,
  isTurnedOff = null,
  hrefForSection = null,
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
  const lessonCopy = !isOverview && section ? getLessonText(wfKey, section.id) : null;
  const summaryText = isOverview ? lead : (lessonCopy?.why || section?.summary || lead);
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
  const showLessonRing = !isOverview && Boolean(lessonProgress);

  const hrefFor = (secId) =>
    typeof hrefForSection === 'function' ? hrefForSection(secId) : `#/${wfKey}/${secId}`;

  const ringCountLabel = (() => {
    if (!lessonProgress) return '';
    if (lessonProgress.state === 'skipped') return 'Skipped';
    if (lessonProgress.state === 'nothing') return 'Nothing to do here';
    if (lessonProgress.nested) {
      const n = lessonProgress.nested;
      const counted = Math.max(0, (n.found || 0) - (n.left_out || 0));
      return `${formatCount(n.finished || 0)} of ${formatCount(counted)} finished`;
    }
    return `${lessonProgress.steps_done} of ${lessonProgress.steps_total} ${lessonProgress.steps_total === 1 ? 'step' : 'steps'}`;
  })();

  return (
    <div className="af-sec-head-wrap">
      <header className="af-sec-head">
        <div className="af-sec-title">
          {!isOverview && section && (
            <div className="af-sec-parent-crumb">
              <a className="af-inline-link" href={hrefFor('overview')}>
                {workflow?.customName || workflowTitleLabel(wfKey)}
              </a>
              {idx && (
                <>
                  <span aria-hidden="true"> / </span>
                  <span>{`Lesson ${idx}`}</span>
                </>
              )}
              {parent && (
                <>
                  <span aria-hidden="true"> {'\u00b7'} </span>
                  <span>Part of </span>
                  <a className="af-inline-link" href={hrefFor(parent.id)}>
                    {parent.title}
                  </a>
                </>
              )}
            </div>
          )}

          <h1 id="af-section-title" tabIndex={-1}>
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
                    <a className="af-inline-link" href={hrefFor('attack-vectors')}>
                      {attackVectorsSection?.title || 'Consolidate attack vectors'}
                    </a>
                  </>
                )}
              </span>
              {wfKey === 'wildcard' && (
                <span className="af-sec-order-hint">Step order is the Auto scan order.</span>
              )}
            </p>
          )}
        </div>

        {(showLessonRing || resolvedActions.length > 0 || showHelpButton) && (
          <div className="af-sec-actions">
            {showLessonRing && (
              <div className="af-lesson-head-ring">
                <ProgressRing
                  percent={lessonProgress.percent}
                  state={lessonProgress.locked ? 'locked' : lessonProgress.state}
                  size={64}
                  label={ringCountLabel}
                />
                <span className="af-lesson-head-ring-text">
                  <b className="af-lesson-head-ring-pct">
                    {lessonProgress.state === 'skipped'
                      ? 'Skipped'
                      : lessonProgress.state === 'nothing'
                        ? 'Done'
                        : `${lessonProgress.percent}%`}
                  </b>
                  <span className="af-lesson-head-ring-count">{ringCountLabel}</span>
                </span>
              </div>
            )}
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
