import React, { useState } from 'react';
import Button from './Button';
import { useSectionOffTools } from '../../contexts/SectionOffToolsContext';
import { useLessonStepContext } from '../../contexts/LessonStepContext';

function LoadErrorItem({ err }) {
  const [devOpen, setDevOpen] = useState(false);
  return (
    <div className="af-load-error-item">
      <div className="af-load-error-name">{err.name || err.id}</div>
      <div>
        This tool couldn&apos;t load in this version. Other tools are unaffected.
      </div>
      <div>
        <Button
          tier="link"
          size="sm"
          aria-expanded={devOpen}
          onClick={() => setDevOpen((v) => !v)}
        >
          {devOpen ? 'Hide developer details' : 'Show developer details'}
        </Button>
      </div>
      {devOpen && err.detail && <div className="af-well">{err.detail}</div>}
    </div>
  );
}

/**
 * Section card grid / unified lesson step list with the end-row overflow rule for turned-off
 * tools, tools left out by a custom workflow, and failed-to-load records.
 */
export default function CardGrid({
  sectionKey = '',
  cards = [],
  loadErrors = [],
  className = '',
  children = null,
}) {
  const offInWorkflow = useSectionOffTools();
  const lessonCtx = useLessonStepContext();
  const isLessonMode = Boolean(lessonCtx?.active);
  const [showTurnedOff, setShowTurnedOff] = useState(false);
  const [showLeftOut, setShowLeftOut] = useState(false);
  const [showLoadErrors, setShowLoadErrors] = useState(false);

  const rootClass = `af-cards${isLessonMode ? ' af-cards--lesson' : ''} ${className}`.trim();

  if (!Array.isArray(cards) || (cards.length === 0 && children)) {
    return (
      <div className={rootClass} data-section-grid={sectionKey || undefined}>
        {children}
      </div>
    );
  }

  const activeCards = [];
  const turnedOffCards = [];
  const leftOutCards = [];

  for (const entry of cards) {
    if (!entry) continue;
    if (entry.toolKey && offInWorkflow.has(entry.toolKey)) {
      leftOutCards.push(entry);
    } else if (entry.turnedOff) {
      turnedOffCards.push(entry);
    } else {
      activeCards.push(entry);
    }
  }

  const offCount = turnedOffCards.length;
  const leftOutCount = leftOutCards.length;
  const errCount = Array.isArray(loadErrors) ? loadErrors.length : 0;

  return (
    <div className={rootClass} data-section-grid={sectionKey || undefined}>
      {activeCards.map((entry) => (
        <React.Fragment key={entry.cardKey || entry.toolKey}>
          {entry.element}
        </React.Fragment>
      ))}

      {offCount > 0 && (
        <div className="af-cards-endrow" data-endrow="turned-off">
          <span>
            {offCount} {offCount === 1 ? 'tool' : 'tools'} turned off.
          </span>
          <Button
            tier="link"
            size="sm"
            aria-expanded={showTurnedOff}
            onClick={() => setShowTurnedOff((v) => !v)}
          >
            {showTurnedOff ? 'Hide' : 'Show'}
          </Button>
        </div>
      )}

      {offCount > 0 &&
        showTurnedOff &&
        turnedOffCards.map((entry) => (
          <React.Fragment key={entry.cardKey || entry.toolKey}>
            {entry.element}
          </React.Fragment>
        ))}

      {leftOutCount > 0 && (
        <div className="af-cards-endrow" data-endrow="left-out">
          <span>
            {leftOutCount} {leftOutCount === 1 ? 'tool is' : 'tools are'} not in this workflow.
          </span>
          <Button
            tier="link"
            size="sm"
            aria-expanded={showLeftOut}
            onClick={() => setShowLeftOut((v) => !v)}
          >
            {showLeftOut ? 'Hide' : 'Show'}
          </Button>
        </div>
      )}

      {leftOutCount > 0 &&
        showLeftOut &&
        leftOutCards.map((entry) => (
          <React.Fragment key={entry.cardKey || entry.toolKey}>
            {entry.element}
          </React.Fragment>
        ))}

      {errCount > 0 && (
        <div className="af-cards-endrow is-info" data-endrow="load-errors">
          <span>
            {errCount} {errCount === 1 ? 'tool' : 'tools'} couldn&apos;t load in this version.
          </span>
          <Button
            tier="link"
            size="sm"
            aria-expanded={showLoadErrors}
            onClick={() => setShowLoadErrors((v) => !v)}
          >
            {showLoadErrors ? 'Hide details' : 'Details'}
          </Button>
        </div>
      )}

      {errCount > 0 && showLoadErrors && (
        <div className="af-cards-endrow-details">
          {loadErrors.map((err) => (
            <LoadErrorItem key={err.id || err.name} err={err} />
          ))}
        </div>
      )}
    </div>
  );
}
