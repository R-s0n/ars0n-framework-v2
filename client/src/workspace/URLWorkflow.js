import React from 'react';
import WorkflowPane from './WorkflowPane';
import { WORKFLOWS } from './sections';

export default function URLWorkflow({ overviewRenderer = null }) {
  return <WorkflowPane workflow={WORKFLOWS.url} overviewRenderer={overviewRenderer} />;
}
