import React, { lazy, Suspense, useEffect, useState } from 'react';
import { Button } from '../components/ui';
import { inputsFeedsLine } from '../workspace/sections/derive';
import CopyText from './CopyText';

const LearnMoreModal = lazy(() => import('../modals/LearnMoreModal'));

/**
 * Collapsible section help panel rendered directly under SectionHeader (BUILD-SPEC 1.9).
 * Lazily loads SECTION_HELP and lessons on first open so teaching copy stays out of the main chunk.
 */
export default function SectionHelp({ section, workflow, target = '', open }) {
  const [helpData, setHelpData] = useState(null);
  const [lessonsMap, setLessonsMap] = useState(null);
  const [activeLesson, setActiveLesson] = useState(null);

  useEffect(() => {
    if (!open || !section?.helpKey) return;
    let cancelled = false;
    Promise.all([
      import('../data/sectionHelp'),
      import('../data/lessons'),
    ])
      .then(([helpMod, lessonsMod]) => {
        if (cancelled) return;
        setHelpData(helpMod.SECTION_HELP?.[section.helpKey] || null);
        setLessonsMap(lessonsMod.lessons || null);
      })
      .catch(() => {
        if (!cancelled) {
          setHelpData(null);
          setLessonsMap(null);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [open, section?.helpKey]);

  if (!open || !section) return null;

  const { inputs, feeds } = inputsFeedsLine(section, workflow);
  const items = Array.isArray(helpData?.items) ? helpData.items : [];
  const wfKey = workflow?.workflow || section.workflow;

  const renderLinkList = (list) =>
    list.map((sec, idx) => (
      <React.Fragment key={sec.id}>
        {idx > 0 && ', '}
        <a className="af-inline-link" href={`#/${wfKey}/${sec.id}`}>
          {sec.title}
        </a>
      </React.Fragment>
    ));

  return (
    <section
      id={`af-help-${section.id}`}
      className="af-sec-help"
      aria-label={`How ${section.title} works`}
    >
      {section.howItWorks && (
        <p className="af-sec-help-intro">
          <CopyText
            text={section.howItWorks}
            workflow={wfKey}
            workflowDef={workflow}
            target={target}
          />
        </p>
      )}

      {(inputs.length > 0 || feeds.length > 0) && (
        <p className="af-sec-help-flow">
          {inputs.length > 0 && (
            <>
              <strong>Inputs:</strong> {renderLinkList(inputs)}.
            </>
          )}
          {inputs.length > 0 && feeds.length > 0 && ' '}
          {feeds.length > 0 && (
            <>
              <strong>Feeds:</strong> {renderLinkList(feeds)}.
            </>
          )}
        </p>
      )}

      {items.length > 0 && (
        <div className="af-sec-help-qa">
          {items.map((item, idx) => {
            const lesson = item.lessonKey && lessonsMap ? lessonsMap[item.lessonKey] : null;
            return (
              <div key={item.lessonKey || idx} className="af-sec-help-item">
                <h3>{item.question}</h3>
                {(item.answers || []).map((ans, aIdx) => (
                  <p key={aIdx}>{ans}</p>
                ))}
                {lesson && (
                  <Button
                    tier="link"
                    size="sm"
                    onClick={() => setActiveLesson(lesson)}
                  >
                    Learn more
                  </Button>
                )}
              </div>
            );
          })}
        </div>
      )}

      {section.kbArticle && (
        <div className="af-sec-help-kb">
          <a
            className="af-inline-link"
            href={`#/knowledge-base/${section.kbArticle}`}
          >
            Read the full article
          </a>
        </div>
      )}

      {activeLesson && (
        <Suspense fallback={null}>
          <LearnMoreModal
            show={Boolean(activeLesson)}
            handleClose={() => setActiveLesson(null)}
            lesson={activeLesson}
          />
        </Suspense>
      )}
    </section>
  );
}
