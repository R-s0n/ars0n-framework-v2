import React from 'react';
import WorkflowPane from './WorkflowPane';
import { WORKFLOWS } from './sections';

export default function WildcardWorkflow({ overviewRenderer = null }) {
  return <WorkflowPane workflow={WORKFLOWS.wildcard} overviewRenderer={overviewRenderer} />;
}
