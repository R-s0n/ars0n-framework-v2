import React, { useEffect, useMemo, useState } from 'react';
import Button from './Button';
import DocsMarkdown from '../../workspace/docs/DocsMarkdown';
import { loadDocsPage } from '../../workspace/docs/docsClient';

const RING_CIRCUMFERENCE = 62.83;

/**
 * Circular lesson/target progress indicator.
 * Uses shape and icons alongside color so status never relies on color alone.
 */
export function ProgressRing({
  percent = 0,
  state = 'open',
  size = 20,
  label = '',
  className = '',
}) {
  const clamped = Math.max(0, Math.min(100, Number(percent) || 0));
  const isLocked = state === 'locked';
  const isSkipped = state === 'skipped' || state === 'nothing';
  const isDone = !isLocked && !isSkipped && (state === 'done' || clamped >= 100);
  const dashOffset = RING_CIRCUMFERENCE * (1 - clamped / 100);

  const ariaProps = label
    ? { role: 'img', 'aria-label': label }
    : { 'aria-hidden': true };

  // A tool that runs again is not finished, whatever its last run found.
  if (state === 'running') {
    return (
      <svg
        {...ariaProps}
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill="none"
        className={`af-ring af-ring--running ${className}`.trim()}
      >
        <circle cx="12" cy="12" r="10" strokeWidth="3" className="af-ring-track" />
        <path d="M12 2a10 10 0 0 1 10 10" strokeWidth="3" strokeLinecap="round" className="af-ring-turn" />
      </svg>
    );
  }

  if (isDone) {
    return (
      <svg
        {...ariaProps}
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill="none"
        className={`af-ring af-ring--done ${className}`.trim()}
      >
        <circle cx="12" cy="12" r="11.5" className="af-ring-done-fill" />
        <path
          d="M7 12.4l3.4 3.4L17.2 9"
          className="af-ring-check"
          strokeWidth="2.6"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    );
  }

  if (isLocked) {
    return (
      <svg
        {...ariaProps}
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill="none"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
        className={`af-ring af-ring--locked ${className}`.trim()}
      >
        <rect x="6" y="11" width="12" height="9" rx="2" />
        <path d="M8.5 11V8a3.5 3.5 0 0 1 7 0v3" />
      </svg>
    );
  }

  if (isSkipped) {
    return (
      <svg
        {...ariaProps}
        width={size}
        height={size}
        viewBox="0 0 24 24"
        fill="none"
        strokeWidth="2"
        strokeLinecap="round"
        className={`af-ring af-ring--skipped ${className}`.trim()}
      >
        <circle cx="12" cy="12" r="10" strokeDasharray="3 4" />
        <path d="M8 12h8" />
      </svg>
    );
  }

  return (
    <svg
      {...ariaProps}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      className={`af-ring af-ring--open ${className}`.trim()}
    >
      <circle cx="12" cy="12" r="10" strokeWidth="3" className="af-ring-track" />
      <circle
        cx="12"
        cy="12"
        r="10"
        strokeWidth="3"
        strokeDasharray={RING_CIRCUMFERENCE}
        transform="rotate(-90 12 12)"
        className="af-ring-arc"
        style={{
          strokeDashoffset: dashOffset,
          opacity: clamped > 0 ? 1 : 0,
        }}
      />
    </svg>
  );
}

/**
 * Stacked layers icon indicating a nested workflow.
 */
export function NestedLayersIcon({ size = 14, className = '' }) {
  return (
    <svg
      aria-hidden="true"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.1"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={`af-layers-ico ${className}`.trim()}
    >
      <path d="M12 3l9 5-9 5-9-5 9-5z" />
      <path d="M3 13l9 5 9-5" />
    </svg>
  );
}

/**
 * Segmented progress bar (up to 40 segments; falls back to one plain bar above 40).
 */
export function SegmentedBar({
  segments = null,
  percent = 0,
  size = 'md',
  tone = 'default',
  label = '',
  className = '',
}) {
  const list = Array.isArray(segments) && segments.length > 0 && segments.length <= 40
    ? segments
    : [{ w: Math.max(0, Math.min(100, Number(percent) || 0)) }];

  const ariaProps = label
    ? { role: 'img', 'aria-label': label }
    : { 'aria-hidden': true };

  return (
    <span
      {...ariaProps}
      className={`af-segbar af-segbar--${size} af-segbar--${tone} ${className}`.trim()}
    >
      {list.map((seg, idx) => {
        const w = Math.max(0, Math.min(100, Number(seg?.w ?? seg) || 0));
        return (
          <span key={idx} className="af-segbar-track">
            <span className="af-segbar-fill" style={{ width: `${w}%` }} />
          </span>
        );
      })}
    </span>
  );
}

/**
 * Completion panel shown when every counted step in a lesson is done. While one of its tools runs again,
 * the panel says so and still leads on to the next lesson.
 */
export function LessonCompleteBanner({
  running = false,
  message = '',
  nextLabel = '',
  nextHref = '',
  onNext = null,
}) {
  if (!message && !nextLabel) return null;
  return (
    <section role="status" className="af-lesson-complete">
      <div className="af-lesson-complete-copy">
        <h2 className="af-lesson-complete-title">{running ? 'Running again' : 'Lesson complete'}</h2>
        {running ? (
          <p className="af-lesson-complete-msg">You can go on while it runs.</p>
        ) : (
          message && <p className="af-lesson-complete-msg">{message}</p>
        )}
      </div>
      {nextLabel && (
        nextHref && !onNext ? (
          <a href={nextHref} className="af-ui-btn af-ui-btn--primary af-ui-btn--lg af-lesson-complete-btn">
            {nextLabel}
          </a>
        ) : (
          <Button tier="primary" size="lg" onClick={onNext}>
            {nextLabel}
          </Button>
        )
      )}
    </section>
  );
}

/**
 * Parses the "## Questions" section from a workflow lesson Markdown document into
 * [{ question, body }] pairs so there is never a second copy of docs text.
 */
export function parseDocsQuestions(markdown) {
  if (!markdown || typeof markdown !== 'string') return [];
  const norm = markdown.replace(/\r\n/g, '\n');
  const qMatch = norm.match(/^##\s+Questions\s*$/m);
  if (!qMatch || qMatch.index === undefined) return [];

  let section = norm.slice(qMatch.index + qMatch[0].length);
  const nextH2 = section.match(/^##\s+/m);
  if (nextH2 && nextH2.index !== undefined) {
    section = section.slice(0, nextH2.index);
  }

  const out = [];
  const parts = section.split(/^###\s+/m);
  for (let i = 1; i < parts.length; i += 1) {
    const chunk = parts[i];
    const nl = chunk.indexOf('\n');
    if (nl < 0) continue;
    const question = chunk.slice(0, nl).trim();
    const body = chunk.slice(nl + 1).trim();
    if (question && body) {
      out.push({ question, body });
    }
  }
  return out;
}

/**
 * Right-hand "Understand it" Q&A accordion backed by server/docs/workflows/<wf>/<sec>.md.
 * Closed by default, opens one question at a time, and renders answers with DocsMarkdown.
 */
export function UnderstandItPanel({
  workflowKey = '',
  sectionId = '',
  onNavigateDoc = null,
}) {
  const [questions, setQuestions] = useState([]);
  const [openIndex, setOpenIndex] = useState(null);

  const docPath = useMemo(() => {
    if (!workflowKey || !sectionId || sectionId === 'overview') return '';
    return `workflows/${workflowKey}/${sectionId}`;
  }, [workflowKey, sectionId]);

  useEffect(() => {
    setOpenIndex(null);
    if (!docPath) {
      setQuestions([]);
      return undefined;
    }
    let cancelled = false;
    loadDocsPage(docPath)
      .then((data) => {
        if (cancelled) return;
        const parsed = parseDocsQuestions(data?.content || '');
        setQuestions(parsed);
      })
      .catch(() => {
        if (!cancelled) setQuestions([]);
      });
    return () => {
      cancelled = true;
    };
  }, [docPath]);

  if (questions.length === 0) return null;

  return (
    <aside className="af-understand-aside" aria-label="Understand it">
      <h2 className="af-understand-title">Understand it</h2>
      <p className="af-understand-note">Optional reading. It doesn&apos;t change your percentage.</p>
      <div className="af-understand-list">
        {questions.map((item, idx) => {
          const isOpen = openIndex === idx;
          return (
            <div key={item.question} className="af-understand-item">
              <button
                type="button"
                className="af-understand-q"
                aria-expanded={isOpen}
                onClick={() => setOpenIndex((prev) => (prev === idx ? null : idx))}
              >
                <span>{item.question}</span>
                <i
                  className={`bi bi-chevron-${isOpen ? 'up' : 'down'} af-understand-chev`}
                  aria-hidden="true"
                />
              </button>
              {isOpen && (
                <div className="af-understand-a">
                  <DocsMarkdown
                    content={item.body}
                    basePath={docPath}
                    onNavigateDoc={onNavigateDoc}
                  />
                </div>
              )}
            </div>
          );
        })}
      </div>
    </aside>
  );
}
