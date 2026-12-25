import React from 'react';
import WorkflowPane from './WorkflowPane';
import { WORKFLOWS } from './sections';

export default function CompanyWorkflow({ overviewRenderer = null }) {
  return <WorkflowPane workflow={WORKFLOWS.company} overviewRenderer={overviewRenderer} />;
}
