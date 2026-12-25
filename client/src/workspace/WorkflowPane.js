import React from 'react';
import { useWorkspace } from './WorkspaceContext';
import { getSection, orderSections, displayIndex, headlineOf } from './sections';
import { formatCount } from '../utils/formatters';
import SectionHeader from '../shell/SectionHeader';
import Pager from '../shell/Pager';
import { TARGET_TYPES } from '../data/targetTypes';

function buildOverviewLead(workflow, activeTarget) {
  const ordered = orderSections(workflow.sections || []);
  const typeRec = TARGET_TYPES.find((t) => t.id === workflow.type);
  const typeLabel = typeRec ? typeRec.label : workflow.type;
  const targetName = activeTarget?.scope_target || '';
  const base = `${targetName ? `${targetName} \u00b7 ` : ''}${typeLabel} target \u00b7 ${ordered.length} sections`;
  if (workflow.workflow === 'company') {
    return `${base}. Every number here comes from the section cards; select a row to open its section.`;
  }
  return base;
}

/**
 * Renders either the workflow Overview or one routed section inside the shell pane (BUILD-SPEC 1.15.5).
 * Area 1d replaces the interim overview body with OverviewPane + AutoScanPanel.
 */
export default function WorkflowPane({ workflow, overviewRenderer = null }) {
  const ws = useWorkspace();
  if (!workflow) return null;

  const sectionId = ws.route?.sectionId || 'overview';
  const ordered = orderSections(workflow.sections || []);

  if (sectionId === 'overview') {
    if (typeof overviewRenderer === 'function') {
      return overviewRenderer({ workflow, ws });
    }
    return (
      <div className="af-section-pane" data-section="overview">
        <SectionHeader
          isOverview
          title="Overview"
          lead={buildOverviewLead(workflow, ws.activeTarget)}
          workflow={workflow}
          ws={ws}
        />
        <div className="af-interim-overview-list">
          {ordered.map((sec) => {
            const idx = displayIndex(sec, workflow);
            const hl = headlineOf(sec, ws);
            return (
              <a
                key={sec.id}
                className="af-interim-overview-row"
                href={`#/${workflow.workflow}/${sec.id}`}
              >
                <span className="af-rail-idx">{idx}</span>
                <span className="af-interim-overview-title">{sec.title}</span>
                <span className="af-interim-overview-val">
                  {hl.value !== null ? `${formatCount(hl.value)} ${hl.unit}`.trim() : '-'}
                </span>
              </a>
            );
          })}
        </div>
        <Pager workflow={workflow} sectionId="overview" />
      </div>
    );
  }

  const section = getSection(workflow.workflow, sectionId);
  if (!section) {
    return null;
  }

  const Body = section.Body;

  return (
    <div className="af-section-pane" data-section={section.id}>
      <SectionHeader section={section} workflow={workflow} ws={ws} />
      {Body ? <Body ws={ws} /> : null}
      <Pager workflow={workflow} sectionId={section.id} />
    </div>
  );
}
