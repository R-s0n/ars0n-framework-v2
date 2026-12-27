import React from 'react';
import WorkflowPane from './WorkflowPane';
import { WORKFLOWS } from './sections';
import { useWorkspace } from './WorkspaceContext';

export default function CompanyWorkflow() {
  const ws = useWorkspace();
  const wf = ws.activeWorkflowDef?.workflow === 'company' ? ws.activeWorkflowDef : WORKFLOWS.company;
  return <WorkflowPane workflow={wf} />;
}
