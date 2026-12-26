import React from 'react';
import { useWorkspace } from './WorkspaceContext';
import OverviewPane from './overview/OverviewPane';
import SectionHeader from '../shell/SectionHeader';
import Pager from '../shell/Pager';

/**
 * Renders either the workflow Overview or one routed section inside the shell pane (BUILD-SPEC 1.15.5).
 */
export default function WorkflowPane({ workflow, overviewExtra = null }) {
  const ws = useWorkspace();
  if (!workflow) return null;

  const sectionId = ws.route?.sectionId || 'overview';

  if (sectionId === 'overview') {
    return (
      <OverviewPane
        workflow={workflow}
        ws={ws}
        overviewExtra={overviewExtra}
      />
    );
  }

  const section = (workflow.sections || []).find((s) => s.id === sectionId) || null;
  if (!section) {
    return (
      <OverviewPane
        workflow={workflow}
        ws={ws}
        overviewExtra={overviewExtra}
      />
    );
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
