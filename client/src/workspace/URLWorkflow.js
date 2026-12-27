import React from 'react';
import WorkflowPane from './WorkflowPane';
import { WORKFLOWS } from './sections';
import { useWorkspace } from './WorkspaceContext';

export default function URLWorkflow() {
  const ws = useWorkspace();
  const wf = ws.activeWorkflowDef?.workflow === 'url' ? ws.activeWorkflowDef : WORKFLOWS.url;
  return <WorkflowPane workflow={wf} />;
}
