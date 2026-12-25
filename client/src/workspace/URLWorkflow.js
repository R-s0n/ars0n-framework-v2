import React from 'react';
import WorkflowPane from './WorkflowPane';
import { WORKFLOWS } from './sections';

export default function URLWorkflow() {
  return <WorkflowPane workflow={WORKFLOWS.url} />;
}
