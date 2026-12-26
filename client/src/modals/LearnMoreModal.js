import React from 'react';
import { AppModal, Callout } from '../components/ui';

function formatExternalHost(url) {
  if (!url) return '';
  try {
    return new URL(url).hostname;
  } catch {
    return '';
  }
}

export default function LearnMoreModal({ show, handleClose, onHide, lesson }) {
  const closeFn = onHide || handleClose;
  if (!lesson) return null;

  return (
    <AppModal
      show={show}
      onHide={closeFn}
      size="md"
      surface="dialog"
      title={lesson.title || 'Learn more'}
      lead={lesson.overview || undefined}
      closeInFooter
    >
      <div className="af-a10-prose">
        {Array.isArray(lesson.sections) &&
          lesson.sections.map((section, index) => (
            <section key={index} className="af-a5-stack">
              <h3>{section.title}</h3>
              {Array.isArray(section.content) &&
                section.content.map((paragraph, pIndex) => (
                  <p key={pIndex}>{paragraph}</p>
                ))}

              {Array.isArray(section.keyPoints) && section.keyPoints.length > 0 && (
                <div className="af-a5-stack">
                  <strong className="af-a5-card-title">Key points</strong>
                  <ul>
                    {section.keyPoints.map((point, pointIndex) => (
                      <li key={pointIndex}>{point}</li>
                    ))}
                  </ul>
                </div>
              )}

              {Array.isArray(section.examples) && section.examples.length > 0 && (
                <div className="af-a5-stack">
                  <strong className="af-a5-card-title">Examples</strong>
                  <div className="af-a5-card">
                    {section.examples.map((example, exIndex) => (
                      <div key={exIndex} className="af-a5-stack">
                        <pre className="af-a5-well">
                          <code>{example.code}</code>
                        </pre>
                        {example.description && (
                          <span className="af-a5-hint">{example.description}</span>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </section>
          ))}

        {Array.isArray(lesson.practicalTips) && lesson.practicalTips.length > 0 && (
          <Callout tone="info" title="Practical tips">
            <ul className="mb-0">
              {lesson.practicalTips.map((tip, tipIndex) => (
                <li key={tipIndex}>{tip}</li>
              ))}
            </ul>
          </Callout>
        )}

        {Array.isArray(lesson.furtherReading) && lesson.furtherReading.length > 0 && (
          <section className="af-a5-stack">
            <h3>Further reading</h3>
            <ul className="af-a5-stack" style={{ listStyle: 'none', padding: 0, margin: 0 }}>
              {lesson.furtherReading.map((resource, resIndex) => {
                const host = formatExternalHost(resource.url);
                const label = host ? `${resource.title} (${host})` : resource.title;
                return (
                  <li key={resIndex}>
                    <a href={resource.url} target="_blank" rel="noopener noreferrer">
                      {label}
                    </a>
                    {resource.description && (
                      <div className="af-a5-hint">{resource.description}</div>
                    )}
                  </li>
                );
              })}
            </ul>
          </section>
        )}
      </div>
    </AppModal>
  );
}
