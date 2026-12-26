import React from 'react';
import WorkflowPane from './WorkflowPane';
import { WORKFLOWS } from './sections';

export default function CompanyWorkflow() {
  return <WorkflowPane workflow={WORKFLOWS.company} />;
}
