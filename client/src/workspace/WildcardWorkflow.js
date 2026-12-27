import React from 'react';
import WorkflowPane from './WorkflowPane';
import AutoScanPanel from './overview/AutoScanPanel';
import { WORKFLOWS } from './sections';
import { useWorkspace } from './WorkspaceContext';

export default function WildcardWorkflow() {
  const ws = useWorkspace();
  const wf = ws.activeWorkflowDef?.workflow === 'wildcard' ? ws.activeWorkflowDef : WORKFLOWS.wildcard;
  return <WorkflowPane workflow={wf} overviewExtra={<AutoScanPanel />} />;
}
