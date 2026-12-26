import React from 'react';
import WorkflowPane from './WorkflowPane';
import AutoScanPanel from './overview/AutoScanPanel';
import { WORKFLOWS } from './sections';

export default function WildcardWorkflow() {
  return <WorkflowPane workflow={WORKFLOWS.wildcard} overviewExtra={<AutoScanPanel />} />;
}
