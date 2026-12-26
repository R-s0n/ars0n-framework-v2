import React from 'react';
import { Form } from 'react-bootstrap';
import Callout from './Callout';
import { ToolOptionRow, ProvenanceLegend } from '../ToolOptionField';
import { buildSettingsPayload } from '../toolOptionSchema';

function countSetInSection(ctl, keys) {
  const payload = buildSettingsPayload(ctl.options || {}, ctl.values || {});
  return keys.filter((k) => Object.prototype.hasOwnProperty.call(payload, k)).length;
}

/**
 * Generalized SettingsPane for A4 ConfigureToolSheet Options tabs (BUILD-SPEC 3.9.6).
 * Renders either a registry `ctl` (useToolSettings) or declarative `groups` / `children`.
 */
function SettingsPane({
  ctl = null,
  group = null,
  groups = null,
  statusStrip = null,
  probeBanner = null,
  showProvenanceLegend = true,
  children = null,
  className = '',
}) {
  const renderProbeBanner = () => {
    if (!probeBanner || !probeBanner.count) return null;
    const count = Number(probeBanner.count);
    const btnLabel = probeBanner.actionLabel
      || (count === 2 ? 'Apply both suggestions' : `Apply all ${count} suggestions`);
    return (
      <Callout
        tone="info"
        compact
        action={probeBanner.onApplyAll ? { label: btnLabel, onClick: probeBanner.onApplyAll } : null}
      >
        {probeBanner.message
          || `The Routing and WAF probe suggests ${count} ${count === 1 ? 'change' : 'changes'} for this host.`}
      </Callout>
    );
  };

  if (ctl) {
    const sections = group
      ? ctl.sections.filter((s) => s.group === group)
      : ctl.sections;

    return (
      <div className={`af-settings-pane ${className}`.trim()}>
        {statusStrip}
        {renderProbeBanner()}
        {showProvenanceLegend && ctl.hasVocabulary && <ProvenanceLegend meanings={ctl.meanings} />}

        {sections.length === 0 ? (
          <div className="af-settings-empty">
            {group ? 'The server sent no options for this group.' : 'The registry lists no configurable options for this tool.'}
          </div>
        ) : (
          <Form noValidate className="af-settings-form">
            {sections.map((section) => {
              const setInGroup = countSetInSection(ctl, section.keys);
              const isAdvanced = /^advanced$/i.test(section.group);
              const body = (
                <div className="af-settings-grid">
                  {section.keys.map((k) => (
                    <ToolOptionRow key={k} ctl={ctl} optionKey={k} />
                  ))}
                </div>
              );

              if (isAdvanced && !group) {
                return (
                  <details key={section.group} className="af-settings-group af-settings-group-details">
                    <summary className="af-settings-group-head">
                      <span className="af-settings-group-title">{section.group}</span>
                      <span className="af-settings-group-meta">
                        {setInGroup > 0
                          ? `${setInGroup} set`
                          : `${section.keys.length} option${section.keys.length === 1 ? '' : 's'}`}
                      </span>
                    </summary>
                    <div className="af-settings-group-body">{body}</div>
                  </details>
                );
              }

              return (
                <section key={section.group} className="af-settings-group">
                  <header className="af-settings-group-head">
                    <h3 className="af-settings-group-title">{section.group}</h3>
                    <span className="af-settings-group-meta">
                      {setInGroup > 0
                        ? `${setInGroup} set`
                        : `${section.keys.length} option${section.keys.length === 1 ? '' : 's'}`}
                    </span>
                  </header>
                  <div className="af-settings-group-body">{body}</div>
                </section>
              );
            })}
          </Form>
        )}
      </div>
    );
  }

  return (
    <div className={`af-settings-pane ${className}`.trim()}>
      {statusStrip}
      {renderProbeBanner()}
      {Array.isArray(groups) && groups.length > 0 ? (
        <div className="af-settings-form">
          {groups.map((grp) => {
            const metaText = grp.meta
              || (typeof grp.setCount === 'number' && grp.setCount > 0 ? `${grp.setCount} set` : null);
            if (grp.advanced) {
              return (
                <details
                  key={grp.key || grp.title}
                  className="af-settings-group af-settings-group-details"
                  open={Boolean(grp.defaultOpen)}
                >
                  <summary className="af-settings-group-head">
                    <span className="af-settings-group-title">{grp.title}</span>
                    {metaText && <span className="af-settings-group-meta">{metaText}</span>}
                  </summary>
                  <div className="af-settings-group-body">
                    <div className={grp.fullWidth ? 'af-settings-stack' : 'af-settings-grid'}>
                      {grp.content}
                    </div>
                  </div>
                </details>
              );
            }
            return (
              <section key={grp.key || grp.title} className="af-settings-group">
                <header className="af-settings-group-head">
                  <h3 className="af-settings-group-title">{grp.title}</h3>
                  {metaText && <span className="af-settings-group-meta">{metaText}</span>}
                </header>
                <div className="af-settings-group-body">
                  <div className={grp.fullWidth ? 'af-settings-stack' : 'af-settings-grid'}>
                    {grp.content}
                  </div>
                </div>
              </section>
            );
          })}
        </div>
      ) : (
        children
      )}
    </div>
  );
}

export default SettingsPane;
